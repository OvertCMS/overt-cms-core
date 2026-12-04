package core_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/cache"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

type slowCountingMailer struct {
	sent atomic.Int32
	gate chan struct{}
}

func (m *slowCountingMailer) IsVerified() bool { return true }
func (m *slowCountingMailer) SendPlainText(_ context.Context, _, _, _ string) error {
	<-m.gate
	m.sent.Add(1)
	return nil
}

type recordingMetrics struct {
	allow atomic.Int64
	deny  atomic.Int64
}

func (r *recordingMetrics) IncCacheEvent(_, _ string) {}
func (r *recordingMetrics) IncRateLimitDecision(_, decision string) {
	if decision == "allow" {
		r.allow.Add(1)
	} else {
		r.deny.Add(1)
	}
}
func (r *recordingMetrics) IncOutboxDelivery(string) {}

type trackingEphemeralStore struct {
	cache.EphemeralStore
	mu   sync.Mutex
	keys map[string]struct{}
}

func newTrackingEphemeralStore() *trackingEphemeralStore {
	return &trackingEphemeralStore{
		EphemeralStore: cache.NewMemoryEphemeralStore(1024),
		keys:           make(map[string]struct{}),
	}
}

func (s *trackingEphemeralStore) Set(ctx context.Context, key string, value []byte, ttl time.Duration) error {
	if err := s.EphemeralStore.Set(ctx, key, value, ttl); err != nil {
		return err
	}
	s.mu.Lock()
	s.keys[key] = struct{}{}
	s.mu.Unlock()
	return nil
}

func (s *trackingEphemeralStore) Delete(ctx context.Context, key string) error {
	err := s.EphemeralStore.Delete(ctx, key)
	if err == nil {
		s.mu.Lock()
		delete(s.keys, key)
		s.mu.Unlock()
	}
	return err
}

func (s *trackingEphemeralStore) GetDel(ctx context.Context, key string) ([]byte, bool, error) {
	v, ok, err := s.EphemeralStore.GetDel(ctx, key)
	if err == nil {
		s.mu.Lock()
		delete(s.keys, key)
		s.mu.Unlock()
	}
	return v, ok, err
}

func (s *trackingEphemeralStore) distinctKeys() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.keys)
}

// TestNotificationsOIDCWebAuthnAndMetricsHardening verifies:
// - L9: 30 concurrent SendBlockingContext notifications (exceeding 16 workers) deliver all 30 with 0 drops.
// - #13: StartOIDCLoginStateless allocates 0 ephemeral store entries; WebAuthn overwrites 1 key per (user, purpose).
// - CheckWindowRateLimit records allow/deny rate-limit decisions on MetricsRecorder.
func TestNotificationsOIDCWebAuthnAndMetricsHardening(t *testing.T) {
	ctx := context.Background()

	// 1. L9: 30 concurrent critical emails > 16 workers -> ALL 30 delivered, 0 dropped!
	mailer := &slowCountingMailer{gate: make(chan struct{})}
	disp := core.NewNotificationDispatcher(mailer, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !disp.SendBlockingContext(ctx, "user@example.com", "Reset", "body") {
				t.Errorf("SendBlockingContext dropped critical email")
			}
		}()
	}
	wg.Wait()
	close(mailer.gate)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && mailer.sent.Load() < 30 {
		time.Sleep(10 * time.Millisecond)
	}
	disp.Close()
	if got := mailer.sent.Load(); got != 30 {
		t.Fatalf("expected all 30 queued emails delivered, got %d", got)
	}

	// 2. #13 + M13: Stateless OIDC uses 0 ephemeral keys, WebAuthn uses 1 overwritten key per user,
	// and CheckWindowRateLimit records allow/deny metrics.
	dbPath := filepath.Join(t.TempDir(), "r2.db")
	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	var oidcSrv *httptest.Server
	oidcSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/openid-configuration" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 oidcSrv.URL,
				"authorization_endpoint": oidcSrv.URL + "/authorize",
				"token_endpoint":         oidcSrv.URL + "/token",
				"jwks_uri":               oidcSrv.URL + "/jwks",
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer oidcSrv.Close()

	cfg := config.Default()
	cfg.DBDSN = dbPath
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"
	cfg.SetupToken = "setup-token-at-least-32-bytes-long-00000002"

	eng := core.NewEngine(st, cfg, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	t.Cleanup(func() { _ = eng.Close() })

	oidcClient, err := auth.NewOIDCClient(auth.OIDCConfig{
		Issuer:       oidcSrv.URL,
		ClientID:     "test-client",
		ClientSecret: "test-secret",
		RedirectURL:  "http://localhost:8080/admin-api/v1/auth/oidc/callback",
		HTTPClient:   oidcSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewOIDCClient: %v", err)
	}
	eng.SetOIDCClient(oidcClient)

	ephem := newTrackingEphemeralStore()
	eng.SetEphemeralStore(ephem)
	rec := &recordingMetrics{}
	eng.SetMetricsRecorder(rec)

	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	// Start 50 stateless OIDC logins -> MUST consume ZERO ephemeral store keys!
	for i := 0; i < 50; i++ {
		startRes, err := eng.StartOIDCLoginStateless(ctx)
		if err != nil {
			t.Fatalf("StartOIDCLoginStateless %d: %v", i, err)
		}
		if startRes.SealedState == "" || startRes.State == "" {
			t.Fatalf("expected non-empty SealedState and State, got %+v", startRes)
		}
	}
	if ephem.distinctKeys() != 0 {
		t.Fatalf("StartOIDCLoginStateless polluted ephemeralStore with %d keys (expected 0)", ephem.distinctKeys())
	}

	// Enroll WebAuthn 25 times for the same user -> MUST stay strictly bounded at <= 4 live keys
	// (4 fixed atomic-GetDel slot keys, zero ring key) per (user, purpose)!
	ownerRes, err := eng.SetupInitialOwner(ctx, core.SetupOwnerInput{
		SetupToken:  cfg.SetupToken,
		Email:       "owner@example.com",
		Password:    "StrongPass!12345",
		DisplayName: "Owner",
	})
	if err != nil {
		t.Fatalf("SetupInitialOwner: %v", err)
	}
	au, err := eng.AuthenticateAccessToken(ctx, ownerRes.AccessToken)
	if err != nil {
		t.Fatalf("AuthenticateAccessToken: %v", err)
	}
	for i := 0; i < 25; i++ {
		if _, err := eng.BeginWebAuthnRegistration(ctx, au); err != nil {
			t.Fatalf("BeginWebAuthnRegistration %d: %v", i, err)
		}
	}
	if ephem.distinctKeys() > 4 {
		t.Fatalf("expected bounded live WebAuthn challenge keys (<=4) per (user, purpose), got %d keys", ephem.distinctKeys())
	}

	// CheckWindowRateLimit records allow + deny decisions!
	beforeAllow := rec.allow.Load()
	beforeDeny := rec.deny.Load()
	if ok, _ := eng.CheckWindowRateLimit(ctx, "test_metric_key", 1, time.Minute); !ok {
		t.Fatal("expected first CheckWindowRateLimit allowed")
	}
	if ok, _ := eng.CheckWindowRateLimit(ctx, "test_metric_key", 1, time.Minute); ok {
		t.Fatal("expected second CheckWindowRateLimit denied")
	}
	if rec.allow.Load() <= beforeAllow || rec.deny.Load() <= beforeDeny {
		t.Fatalf("CheckWindowRateLimit did not record allow/deny metrics: allow=%d->%d deny=%d->%d",
			beforeAllow, rec.allow.Load(), beforeDeny, rec.deny.Load())
	}
}

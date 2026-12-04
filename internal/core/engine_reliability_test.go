package core

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func newInternalTestStore(t *testing.T) store.Store {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "engine_reliability.db")
	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return st
}

func newInternalTestEngine(t *testing.T, st store.Store, mutateCfg func(*config.Config)) *Engine {
	t.Helper()
	cfg := config.Default()
	cfg.SetupToken = "test-only-owner-setup-token-0123456789"
	cfg.MediaLocalDir = filepath.Join(t.TempDir(), "media")
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"
	if mutateCfg != nil {
		mutateCfg(&cfg)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	e := NewEngine(st, cfg, logger)
	t.Cleanup(func() { _ = e.Close() })
	return e
}

func TestNewEngineS3FailureDoesNotFallBackToLocal(t *testing.T) {
	ctx := context.Background()
	st := newInternalTestStore(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	badCfg := config.Default()
	badCfg.MediaDriver = config.MediaDriverS3
	badCfg.S3Bucket = "INVALID_BUCKET!!"
	badCfg.S3AccessKeyID = "AKIAEXAMPLE"
	badCfg.S3SecretAccessKey = "secret-key"
	badCfg.MediaLocalDir = filepath.Join(t.TempDir(), "should-not-use")

	// NewEngineWithError must fail closed with an explicit error.
	if eng, err := NewEngineWithError(st, badCfg, logger); err == nil || eng != nil {
		t.Fatalf("expected NewEngineWithError to fail on invalid S3 config, got eng=%v err=%v", eng, err)
	}

	// NewEngine must NOT silently fall back to LocalStorage.
	eng := NewEngine(st, badCfg, logger)
	defer func() { _ = eng.Close() }()
	if eng.MediaStorage() != nil {
		t.Fatalf("expected MediaStorage() == nil on S3 init failure, got driver %q", eng.MediaStorage().Driver())
	}
	if eng.MediaInitError() == nil {
		t.Fatal("expected non-nil MediaInitError() on S3 init failure")
	}
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	_, err := eng.UploadMedia(ctx, "default", domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Owner"}, UploadMediaInput{
		Data:     []byte("fake"),
		Filename: "a.txt",
	})
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when S3 failed to initialize, got %v", err)
	}

	// Valid S3 config initializes S3Storage cleanly.
	goodCfg := config.Default()
	goodCfg.MediaDriver = config.MediaDriverS3
	goodCfg.S3Bucket = "overtcms-media-bucket"
	goodCfg.S3Region = "us-east-1"
	goodCfg.S3Endpoint = "https://s3.us-east-1.amazonaws.com"
	goodCfg.S3AccessKeyID = "AKIAEXAMPLE"
	goodCfg.S3SecretAccessKey = "secret-key"

	goodEng, err := NewEngineWithError(st, goodCfg, logger)
	if err != nil {
		t.Fatalf("expected valid S3 config to succeed, got %v", err)
	}
	defer func() { _ = goodEng.Close() }()
	if goodEng.MediaStorage() == nil || goodEng.MediaStorage().Driver() != config.MediaDriverS3 {
		t.Fatalf("expected s3 driver, got %v", goodEng.MediaStorage())
	}
}

func startFakeSMTPServer(t *testing.T, delay time.Duration) (string, int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake smtp: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				_, _ = io.WriteString(c, "220 localhost ESMTP\r\n")
				reader := bufio.NewReader(c)
				inData := false
				for {
					line, rErr := reader.ReadString('\n')
					if rErr != nil {
						return
					}
					trimmed := strings.TrimRight(line, "\r\n")
					if inData {
						if trimmed == "." {
							inData = false
							if delay > 0 {
								time.Sleep(delay)
							}
							_, _ = io.WriteString(c, "250 OK\r\n")
						}
						continue
					}
					upper := strings.ToUpper(trimmed)
					switch {
					case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
						_, _ = io.WriteString(c, "250 localhost\r\n")
					case strings.HasPrefix(upper, "NOOP"), strings.HasPrefix(upper, "MAIL FROM:"), strings.HasPrefix(upper, "RCPT TO:"), strings.HasPrefix(upper, "RSET"):
						_, _ = io.WriteString(c, "250 OK\r\n")
					case upper == "DATA":
						inData = true
						_, _ = io.WriteString(c, "354 End data with <CR><LF>.<CR><LF>\r\n")
					case upper == "QUIT":
						_, _ = io.WriteString(c, "221 Bye\r\n")
						return
					default:
						_, _ = io.WriteString(c, "250 OK\r\n")
					}
				}
			}(conn)
		}
	}()

	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		_ = ln.Close()
		t.Fatalf("split host port: %v", err)
	}
	port, _ := strconv.Atoi(portStr)
	return host, port, func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func TestEngineCloseVsSendNotificationAsyncNoRaceOrPanic(t *testing.T) {
	ctx := context.Background()
	st := newInternalTestStore(t)
	host, port, stopSMTP := startFakeSMTPServer(t, 15*time.Millisecond)
	defer stopSMTP()

	eng := newInternalTestEngine(t, st, func(cfg *config.Config) {
		cfg.SMTPHost = host
		cfg.SMTPPort = port
		cfg.SMTPFrom = "alerts@example.com"
		cfg.SMTPTLSMode = "none"
	})
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}
	if _, _, err := eng.VerifySMTP(ctx, actor, ""); err != nil {
		t.Fatalf("verify smtp: %v", err)
	}

	// Hammer sendNotificationAsync concurrently with Engine.Close() under -race.
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			for j := 0; j < 5; j++ {
				eng.sendNotificationAsync(context.Background(), "ops@example.com", "Kill Switch Alert", "Notification body")
			}
		}(i)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		<-start
		time.Sleep(5 * time.Millisecond)
		if err := eng.Close(); err != nil {
			t.Errorf("first Close error: %v", err)
		}
		// Calling Close twice must be safe and idempotent.
		if err := eng.Close(); err != nil {
			t.Errorf("second Close error: %v", err)
		}
	}()
	close(start)
	wg.Wait()

	// Post-close sendNotificationAsync must be a clean no-op without panicking.
	eng.sendNotificationAsync(context.Background(), "ops@example.com", "After Close", "Ignored")
}

type hookSiteStore struct {
	store.SiteStore
	onGetBySlug func(ctx context.Context, site *domain.Site)
}

func (h *hookSiteStore) GetBySlug(ctx context.Context, orgID, slug string) (*domain.Site, error) {
	site, err := h.SiteStore.GetBySlug(ctx, orgID, slug)
	if err == nil && site != nil && h.onGetBySlug != nil {
		fn := h.onGetBySlug
		h.onGetBySlug = nil
		fn(ctx, site)
	}
	return site, err
}

type hookStoreWrapper struct {
	store.Store
	sites   store.SiteStore
	ops     store.OperationStore
	apiKeys store.APIKeyStore
}

func (w *hookStoreWrapper) Sites() store.SiteStore {
	if w.sites != nil {
		return w.sites
	}
	return w.Store.Sites()
}

func (w *hookStoreWrapper) Operations() store.OperationStore {
	if w.ops != nil {
		return w.ops
	}
	return w.Store.Operations()
}

func (w *hookStoreWrapper) APIKeys() store.APIKeyStore {
	if w.apiKeys != nil {
		return w.apiKeys
	}
	return w.Store.APIKeys()
}

func TestUpdateSiteKillSwitchPreservationCRLFAndLocaleGuard(t *testing.T) {
	ctx := context.Background()
	baseStore := newInternalTestStore(t)

	siteHook := &hookSiteStore{SiteStore: baseStore.Sites()}
	wrapped := &hookStoreWrapper{Store: baseStore, sites: siteHook}
	eng := newInternalTestEngine(t, wrapped, nil)
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	// 1. Concurrent kill-switch pause between UpdateSite's GetSite and UpdateMetadataSafe MUST NOT be clobbered!
	siteHook.onGetBySlug = func(ctx context.Context, site *domain.Site) {
		changed, err := baseStore.Sites().SetAgentWritesPausedAtomic(ctx, site.ID, true, eng.Now())
		if err != nil || !changed {
			t.Errorf("concurrent SetAgentWritesPausedAtomic failed: changed=%v err=%v", changed, err)
		}
	}
	renamed := "Newsroom Prime"
	updated, err := eng.UpdateSite(ctx, "default", UpdateSiteInput{Name: &renamed})
	if err != nil {
		t.Fatalf("UpdateSite failed: %v", err)
	}
	if updated.Name != renamed {
		t.Fatalf("expected renamed site %q, got %q", renamed, updated.Name)
	}
	if !updated.AgentWritesPaused {
		t.Fatal("SECURITY VIOLATION: UpdateSite clobbered concurrent agent_writes_paused=true back to false!")
	}
	persisted, err := eng.GetSite(ctx, "default")
	if err != nil || !persisted.AgentWritesPaused {
		t.Fatalf("expected persisted agent_writes_paused=true, got %+v err=%v", persisted, err)
	}

	// 2. Reject CR/LF in site.Name to prevent SMTP header injection.
	for _, badName := range []string{"Site\r\nBcc: attacker@evil.test", "Multi\nLine", "Null\x00Byte"} {
		n := badName
		_, err := eng.UpdateSite(ctx, "default", UpdateSiteInput{Name: &n})
		var apiErr *domain.APIError
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnprocessableEntity {
			t.Fatalf("expected 422 for site name %q, got %v", badName, err)
		}
		if len(apiErr.Issues) == 0 || apiErr.Issues[0].Code != "invalid_characters" {
			t.Fatalf("expected invalid_characters issue for %q, got %+v", badName, apiErr.Issues)
		}
	}

	// 3. Reject removing a locale while non-trashed entries exist in that locale; allow after trashing.
	twoLocales := []string{"en", "fr"}
	if _, err := eng.UpdateSite(ctx, "default", UpdateSiteInput{Locales: &twoLocales}); err != nil {
		t.Fatalf("enable fr locale: %v", err)
	}
	if _, err := eng.CreatePostType(ctx, "default", CreatePostTypeInput{
		Slug:         "articles",
		SingularName: "Article",
		PluralName:   "Articles",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
		},
	}); err != nil {
		t.Fatalf("create post type: %v", err)
	}
	human := domain.Actor{Kind: domain.ActorKindUser, ID: "editor-1", Name: "Editor"}
	frEntry, err := eng.CreateEntry(ctx, "default", "articles", human, CreateEntryInput{
		Locale: "fr",
		Data:   map[string]any{"title": "Bonjour"},
	})
	if err != nil {
		t.Fatalf("create fr entry: %v", err)
	}

	onlyEN := []string{"en"}
	_, err = eng.UpdateSite(ctx, "default", UpdateSiteInput{Locales: &onlyEN})
	var locErr *domain.APIError
	if !errors.As(err, &locErr) || locErr.Status != http.StatusConflict || locErr.Code != "locale_in_use" {
		t.Fatalf("expected 409 locale_in_use when removing fr with active entry, got %v", err)
	}

	// Trash the French entry -> removing "fr" now succeeds!
	if _, err := eng.TrashEntry(ctx, "default", "articles", frEntry.Entry.ID, human, TrashEntryInput{
		ExpectedVersion: frEntry.Entry.Version,
	}); err != nil {
		t.Fatalf("trash fr entry: %v", err)
	}
	afterTrash, err := eng.UpdateSite(ctx, "default", UpdateSiteInput{Locales: &onlyEN})
	if err != nil {
		t.Fatalf("expected removing fr after trashing entries to succeed, got %v", err)
	}
	if len(afterTrash.Locales) != 1 || afterTrash.Locales[0] != "en" {
		t.Fatalf("unexpected locales after removal: %v", afterTrash.Locales)
	}
}

type hookOperationStore struct {
	store.OperationStore
	renewCalls       atomic.Int32
	failRenew        atomic.Bool
	renewErrCount    atomic.Int32
	completeFails    atomic.Int32
	completeNotFound atomic.Bool
}

func (h *hookOperationStore) RenewLeaseByID(ctx context.Context, siteID, idempotencyKey, claimID string, ttl time.Duration) (bool, error) {
	return h.RenewLeaseByIDAt(ctx, siteID, idempotencyKey, claimID, time.Time{}, ttl)
}

func (h *hookOperationStore) RenewLeaseByIDAt(ctx context.Context, siteID, idempotencyKey, claimID string, now time.Time, ttl time.Duration) (bool, error) {
	h.renewCalls.Add(1)
	if h.renewErrCount.Add(-1) >= 0 {
		return false, errors.New("transient renewal db blip")
	}
	if h.failRenew.Load() {
		return false, nil
	}
	return h.OperationStore.RenewLeaseByIDAt(ctx, siteID, idempotencyKey, claimID, now, ttl)
}

func (h *hookOperationStore) CompleteWithTTLByID(ctx context.Context, siteID, idempotencyKey, claimID, status string, statusCode int, responseBody json.RawMessage, expiresAt time.Time) error {
	if h.completeNotFound.Load() || h.failRenew.Load() {
		return store.ErrNotFound
	}
	if h.completeFails.Add(-1) >= 0 {
		return errors.New("transient db write error")
	}
	return h.OperationStore.CompleteWithTTLByID(ctx, siteID, idempotencyKey, claimID, status, statusCode, responseBody, expiresAt)
}

func (h *hookOperationStore) CompleteWithDurationByID(ctx context.Context, siteID, idempotencyKey, claimID, status string, statusCode int, responseBody json.RawMessage, now time.Time, ttl time.Duration) error {
	if h.completeNotFound.Load() || h.failRenew.Load() {
		return store.ErrNotFound
	}
	if h.completeFails.Add(-1) >= 0 {
		return errors.New("transient db write error")
	}
	return h.OperationStore.CompleteWithDurationByID(ctx, siteID, idempotencyKey, claimID, status, statusCode, responseBody, now, ttl)
}

func TestExecuteIdempotentLeaseRenewalAndLossCancellation(t *testing.T) {
	ctx := context.Background()
	baseStore := newInternalTestStore(t)
	opHook := &hookOperationStore{OperationStore: baseStore.Operations()}
	wrapped := &hookStoreWrapper{Store: baseStore, ops: opHook}
	eng := newInternalTestEngine(t, wrapped, nil)
	eng.opLeaseTTL = 180 * time.Millisecond
	eng.opLeaseRenewInterval = 40 * time.Millisecond

	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	actor := domain.Actor{Kind: domain.ActorKindAPIKey, ID: "key-1", Name: "Agent"}

	// 1. Slow operation outliving opLeaseTTL (180ms) stays locked via RenewLeaseByID heartbeat!
	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan IdempotentResult, 1)
	errCh := make(chan error, 1)
	go func() {
		res, err := eng.ExecuteIdempotent(ctx, "default", actor, "slow-op-1", http.MethodPost, "/agent/v1/collections/posts/batch", []byte(`{"items":[1]}`), func(execCtx context.Context) (int, any) {
			close(started)
			select {
			case <-release:
				return http.StatusOK, map[string]any{"ok": true}
			case <-execCtx.Done():
				return http.StatusInternalServerError, map[string]any{"canceled": true}
			}
		})
		if err != nil {
			errCh <- err
			return
		}
		done <- res
	}()

	<-started
	// Sleep past original 180ms TTL; heartbeat every 40ms must renew lease so retry still sees 409 operation_in_progress!
	time.Sleep(240 * time.Millisecond)

	_, retryErr := eng.ExecuteIdempotent(ctx, "default", actor, "slow-op-1", http.MethodPost, "/agent/v1/collections/posts/batch", []byte(`{"items":[1]}`), func(ctx context.Context) (int, any) {
		t.Error("duplicate execution must not occur while lease heartbeat is renewing")
		return http.StatusOK, map[string]any{"dup": true}
	})
	var inProgErr *domain.APIError
	if !errors.As(retryErr, &inProgErr) || inProgErr.Code != "operation_in_progress" {
		close(release)
		t.Fatalf("expected 409 operation_in_progress past initial TTL thanks to lease renewal, got %v", retryErr)
	}
	if opHook.renewCalls.Load() < 2 {
		close(release)
		t.Fatalf("expected >= 2 lease renewal calls, got %d", opHook.renewCalls.Load())
	}

	close(release)
	select {
	case err := <-errCh:
		t.Fatalf("slow operation failed: %v", err)
	case res := <-done:
		if res.Status != http.StatusOK || res.Replayed {
			t.Fatalf("unexpected slow operation result: %+v", res)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for slow operation")
	}

	// 2. When lease renewal fails/loses ownership, fn's context MUST be canceled immediately
	// AND ExecuteIdempotent MUST honestly report 409 idempotency_lease_lost rather than success!
	opHook.failRenew.Store(true)
	canceledCh := make(chan bool, 1)
	_, err := eng.ExecuteIdempotent(ctx, "default", actor, "lost-lease-1", http.MethodPost, "/agent/v1/collections/posts/batch", []byte(`{"items":[2]}`), func(execCtx context.Context) (int, any) {
		select {
		case <-execCtx.Done():
			canceledCh <- true
			return http.StatusOK, map[string]any{"late": true}
		case <-time.After(2 * time.Second):
			canceledCh <- false
			return http.StatusOK, map[string]any{"ok": true}
		}
	})
	var leaseLostErr *domain.APIError
	if !errors.As(err, &leaseLostErr) || leaseLostErr.Status != http.StatusConflict || leaseLostErr.Code != "idempotency_lease_lost" {
		t.Fatalf("expected 409 idempotency_lease_lost on lease renewal loss, got %v", err)
	}
	if !<-canceledCh {
		t.Fatal("expected fn context to cancel on lease renewal loss")
	}

	// 3. When CompleteWithDurationByID returns store.ErrNotFound (lease taken over before commit),
	// ExecuteIdempotent MUST return 409 idempotency_lease_lost rather than silently reporting success!
	opHook.failRenew.Store(false)
	opHook.completeNotFound.Store(true)
	_, err = eng.ExecuteIdempotent(ctx, "default", actor, "lost-lease-complete-1", http.MethodPost, "/agent/v1/collections/posts/batch", []byte(`{"items":[3]}`), func(execCtx context.Context) (int, any) {
		return http.StatusCreated, map[string]any{"id": "entry-3"}
	})
	leaseLostErr = nil
	if !errors.As(err, &leaseLostErr) || leaseLostErr.Status != http.StatusConflict || leaseLostErr.Code != "idempotency_lease_lost" {
		t.Fatalf("expected 409 idempotency_lease_lost when CompleteWithDurationByID returns ErrNotFound, got %v", err)
	}

	// 4. Finding #7 (invariant check): A transient DB error during RenewLeaseByIDAt MUST NOT
	// cancel fn, delete the receipt, or cause a retry to double-execute!
	opHook.completeNotFound.Store(false)
	opHook.failRenew.Store(false)
	opHook.renewErrCount.Store(2)
	var execCount atomic.Int32
	res, err := eng.ExecuteIdempotent(ctx, "default", actor, "transient-renew-err-1", http.MethodPost, "/agent/v1/collections/posts/batch", []byte(`{"items":[4]}`), func(execCtx context.Context) (int, any) {
		execCount.Add(1)
		select {
		case <-execCtx.Done():
			return http.StatusInternalServerError, map[string]any{"canceled": true}
		case <-time.After(140 * time.Millisecond):
			return http.StatusCreated, map[string]any{"id": "entry-4"}
		}
	})
	if err != nil || res.Status != http.StatusCreated || res.Replayed {
		t.Fatalf("expected transient renewal error to complete cleanly with 201, got res=%+v err=%v", res, err)
	}
	if execCount.Load() != 1 {
		t.Fatalf("expected fn executed once, got %d", execCount.Load())
	}
	// Retry with same key MUST replay cached receipt and NOT double-execute fn!
	replay, err := eng.ExecuteIdempotent(ctx, "default", actor, "transient-renew-err-1", http.MethodPost, "/agent/v1/collections/posts/batch", []byte(`{"items":[4]}`), func(execCtx context.Context) (int, any) {
		execCount.Add(1)
		return http.StatusCreated, map[string]any{"id": "entry-4-dup"}
	})
	if err != nil || !replay.Replayed || replay.Status != http.StatusCreated {
		t.Fatalf("expected replayed 201 after transient renewal error, got replay=%+v err=%v", replay, err)
	}
	if execCount.Load() != 1 {
		t.Fatalf("DOUBLE EXECUTION DETECTED: fn ran %d times across retry", execCount.Load())
	}
}

type hookAPIKeyStore struct {
	store.APIKeyStore
	touchCalls atomic.Int32
}

func (h *hookAPIKeyStore) TouchLastUsed(ctx context.Context, id string, usedAt time.Time) error {
	h.touchCalls.Add(1)
	return h.APIKeyStore.TouchLastUsed(ctx, id, usedAt)
}

func TestAuthenticateAPIKeyThrottlesTouchLastUsed(t *testing.T) {
	ctx := context.Background()
	baseStore := newInternalTestStore(t)
	keyHook := &hookAPIKeyStore{APIKeyStore: baseStore.APIKeys()}
	wrapped := &hookStoreWrapper{Store: baseStore, apiKeys: keyHook}
	eng := newInternalTestEngine(t, wrapped, nil)

	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	eng.SetClock(func() time.Time { return now })

	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	owner := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}
	created, err := eng.CreateAPIKey(ctx, "default", owner, CreateAPIKeyInput{
		Name:   "Throttled Key",
		Preset: auth.PresetPublicRead,
	})
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}

	// First authentication writes last_used_at.
	if _, err := eng.AuthenticateAPIKey(ctx, created.PlaintextKey, "127.0.0.1"); err != nil {
		t.Fatalf("first auth: %v", err)
	}
	if got := keyHook.touchCalls.Load(); got != 1 {
		t.Fatalf("expected 1 TouchLastUsed call after first auth, got %d", got)
	}

	// Repeated authentications within 1 minute MUST skip TouchLastUsed DB writes!
	now = now.Add(30 * time.Second)
	for i := 0; i < 5; i++ {
		if _, err := eng.AuthenticateAPIKey(ctx, created.PlaintextKey, "127.0.0.1"); err != nil {
			t.Fatalf("sub-minute auth %d: %v", i, err)
		}
	}
	if got := keyHook.touchCalls.Load(); got != 1 {
		t.Fatalf("expected TouchLastUsed throttled within 1m (still 1), got %d", got)
	}

	// Once >= 1 minute has elapsed, TouchLastUsed writes again!
	now = now.Add(31 * time.Second)
	if _, err := eng.AuthenticateAPIKey(ctx, created.PlaintextKey, "127.0.0.1"); err != nil {
		t.Fatalf("post-minute auth: %v", err)
	}
	if got := keyHook.touchCalls.Load(); got != 2 {
		t.Fatalf("expected 2 TouchLastUsed calls after >= 1m, got %d", got)
	}
}

func TestExecuteIdempotentCompleteTransientErrorRetryAndRelease(t *testing.T) {
	ctx := context.Background()
	baseStore := newInternalTestStore(t)
	opHook := &hookOperationStore{OperationStore: baseStore.Operations()}
	wrapped := &hookStoreWrapper{Store: baseStore, ops: opHook}
	eng := newInternalTestEngine(t, wrapped, nil)
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	actor := domain.Actor{Kind: domain.ActorKindAPIKey, ID: "key-1", Name: "Agent"}

	// 1. Single transient DB failure on CompleteWithTTLByID succeeds on retry and caches receipt.
	opHook.completeFails.Store(1)
	res, err := eng.ExecuteIdempotent(ctx, "default", actor, "retry-complete-1", http.MethodPost, "/agent/v1/collections/posts/entries", []byte(`{"a":1}`), func(ctx context.Context) (int, any) {
		return http.StatusCreated, map[string]any{"id": "entry-1"}
	})
	if err != nil || res.Status != http.StatusCreated {
		t.Fatalf("expected first call 201, got res=%+v err=%v", res, err)
	}
	replay, err := eng.ExecuteIdempotent(ctx, "default", actor, "retry-complete-1", http.MethodPost, "/agent/v1/collections/posts/entries", []byte(`{"a":1}`), func(ctx context.Context) (int, any) {
		t.Error("should replay cached receipt after CompleteWithTTLByID retry succeeded")
		return 500, nil
	})
	if err != nil || !replay.Replayed || replay.Status != http.StatusCreated {
		t.Fatalf("expected replayed 201, got replay=%+v err=%v", replay, err)
	}

	// 2. Persistent DB failure across all 3 attempts releases in_progress lock instead of stranding it.
	opHook.completeFails.Store(5)
	_, err = eng.ExecuteIdempotent(ctx, "default", actor, "release-stranded-1", http.MethodPost, "/agent/v1/collections/posts/entries", []byte(`{"a":2}`), func(ctx context.Context) (int, any) {
		return http.StatusCreated, map[string]any{"id": "entry-2"}
	})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	// Lock must have been released (no stranded in_progress row).
	_, getErr := eng.GetOperationForActor(ctx, "default", "release-stranded-1", actor, false)
	var notFoundErr *domain.APIError
	if !errors.As(getErr, &notFoundErr) || notFoundErr.Status != http.StatusNotFound {
		t.Fatalf("expected stranded in_progress claim to be released (404), got %v", getErr)
	}
}

func TestGetOperationFiltersExpiredReceiptsAndUnwrapsMetadata(t *testing.T) {
	ctx := context.Background()
	st := newInternalTestStore(t)
	eng := newInternalTestEngine(t, st, nil)
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	eng.SetClock(func() time.Time { return now })

	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	actor := domain.Actor{Kind: domain.ActorKindAPIKey, ID: "key-1", Name: "Agent"}

	res, err := eng.ExecuteIdempotent(ctx, "default", actor, "preview-idem-1", http.MethodPost, "/agent/v1/collections/posts/entries/e1/preview-token", []byte(`{}`), func(ctx context.Context) (int, any) {
		return http.StatusCreated, IdempotentPayload{
			Headers: map[string]string{"Cache-Control": "no-store", "Pragma": "no-cache"},
			Body:    map[string]any{"token": "pv_supersecret987654", "entryId": "e1"},
		}
	})
	if err != nil || !strings.Contains(string(res.Body), "pv_supersecret987654") {
		t.Fatalf("expected live preview token on first call, got res=%+v err=%v", res, err)
	}

	// Active receipt lookup returns clean unwrapped JSON body with redacted token.
	op, err := eng.GetOperationForActor(ctx, "default", "preview-idem-1", actor, false)
	if err != nil {
		t.Fatalf("GetOperationForActor failed: %v", err)
	}
	bodyStr := string(op.ResponseBody)
	if strings.Contains(bodyStr, "__overtcms_op_meta__") {
		t.Fatalf("operation receipt leaked internal metadata envelope: %s", bodyStr)
	}
	if strings.Contains(bodyStr, "pv_supersecret987654") || !strings.Contains(bodyStr, "[REDACTED_PREVIEW_TOKEN]") {
		t.Fatalf("expected redacted preview token in receipt, got: %s", bodyStr)
	}

	// Advance fake clock past 24h TTL -> GetOperation & GetOperationForActor MUST NOT return expired receipts!
	now = now.Add(DefaultOperationTTL + time.Minute)
	if _, err := eng.GetOperationForActor(ctx, "default", "preview-idem-1", actor, false); err == nil {
		t.Fatal("expected 404 for expired operation in GetOperationForActor(allowAnyActor=false)")
	}
	if _, err := eng.GetOperationForActor(ctx, "default", "preview-idem-1", actor, true); err == nil {
		t.Fatal("expected 404 for expired operation in GetOperationForActor(allowAnyActor=true)")
	}
}

func TestRestoreEntryEnforcesCoreStatusPermissionsAtomically(t *testing.T) {
	ctx := context.Background()
	st := newInternalTestStore(t)
	eng := newInternalTestEngine(t, st, nil)
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	ownerRes, err := eng.SetupInitialOwner(ctx, SetupOwnerInput{
		SetupToken:  eng.Config().SetupToken,
		Email:       "owner@example.com",
		Password:    "OwnerPass#123",
		DisplayName: "Owner",
	})
	if err != nil {
		t.Fatalf("setup owner: %v", err)
	}
	ownerAU, err := eng.AuthenticateAccessToken(ctx, ownerRes.AccessToken)
	if err != nil {
		t.Fatalf("auth owner: %v", err)
	}
	ownerActor := ownerAU.Actor()

	if _, err := eng.CreatePostType(ctx, "default", CreatePostTypeInput{
		Slug:         "articles",
		SingularName: "Article",
		PluralName:   "Articles",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
		},
	}); err != nil {
		t.Fatalf("create post type: %v", err)
	}

	// Create drafter API key (entries:read + entries:write ONLY — no delete or publish scope).
	drafterKey, err := eng.CreateAPIKey(ctx, "default", ownerActor, CreateAPIKeyInput{
		Name:   "Drafter Key",
		Preset: auth.PresetAgentDrafter,
	})
	if err != nil {
		t.Fatalf("create drafter key: %v", err)
	}
	drafterActor := domain.Actor{Kind: domain.ActorKindAPIKey, ID: drafterKey.APIKey.ID, Name: drafterKey.APIKey.Name}
	drafterCtx := WithAPIKey(ctx, drafterKey.APIKey)

	// Create a writer user (lacks CapEntryDelete and CapEntryPublish).
	inv, err := eng.CreateInvitation(ctx, ownerActor, CreateInvitationInput{
		Email: "writer@example.com",
		Role:  auth.RoleWriter,
	})
	if err != nil {
		t.Fatalf("create writer invite: %v", err)
	}
	writerRes, err := eng.AcceptInvitation(ctx, AcceptInvitationInput{
		Token:       inv.InviteToken,
		Password:    "WriterPass#123",
		DisplayName: "Writer",
	})
	if err != nil {
		t.Fatalf("accept writer invite: %v", err)
	}
	writerActor := domain.Actor{Kind: domain.ActorKindUser, ID: writerRes.User.ID, Name: writerRes.User.DisplayName}

	// 1. Trashed entry: RestoreEntry must reject drafter API key (via ctx AND direct actor lookup), writer user, and explicit flag!
	e1, err := eng.CreateEntry(ctx, "default", "articles", writerActor, CreateEntryInput{
		Data: map[string]any{"title": "Trashed Entry"},
	})
	if err != nil {
		t.Fatalf("create e1: %v", err)
	}
	trashed, err := eng.TrashEntry(ctx, "default", "articles", e1.Entry.ID, ownerActor, TrashEntryInput{
		ExpectedVersion: e1.Entry.Version,
	})
	if err != nil {
		t.Fatalf("trash e1: %v", err)
	}

	if _, err := eng.RestoreEntry(drafterCtx, "default", "articles", trashed.ID, drafterActor, RestoreEntryInput{ExpectedVersion: trashed.Version}); err == nil {
		t.Fatal("expected drafter API key to be forbidden from restoring trashed entry")
	}
	// Even without APIKey in ctx (e.g. MCP/direct core call), core loads APIKey by actor.ID and enforces ScopeEntriesDelete!
	if _, err := eng.RestoreEntry(ctx, "default", "articles", trashed.ID, domain.Actor{Kind: domain.ActorKindMCP, ID: drafterKey.APIKey.ID, Name: "MCP"}, RestoreEntryInput{ExpectedVersion: trashed.Version}); err == nil {
		t.Fatal("expected MCP actor without entries:delete to be forbidden from restoring trashed entry")
	}
	if _, err := eng.RestoreEntry(ctx, "default", "articles", trashed.ID, writerActor, RestoreEntryInput{ExpectedVersion: trashed.Version}); err == nil {
		t.Fatal("expected writer user without CapEntryDelete to be forbidden from restoring trashed entry")
	}
	if _, err := eng.RestoreEntry(ctx, "default", "articles", trashed.ID, ownerActor, RestoreEntryInput{ExpectedVersion: trashed.Version, DisallowRestoreTrashed: true}); err == nil {
		t.Fatal("expected DisallowRestoreTrashed=true to reject restoring trashed entry")
	}

	// Owner restores trashed entry cleanly.
	if restored, err := eng.RestoreEntry(ctx, "default", "articles", trashed.ID, ownerActor, RestoreEntryInput{ExpectedVersion: trashed.Version}); err != nil || restored.Status != domain.EntryStatusDraft {
		t.Fatalf("expected owner to restore trashed entry, got %+v err=%v", restored, err)
	}

	// 2. Archived entry: RestoreEntry must reject drafter API key, writer user, and explicit flag!
	e2, err := eng.CreateEntry(ctx, "default", "articles", writerActor, CreateEntryInput{
		Data: map[string]any{"title": "Archived Entry"},
	})
	if err != nil {
		t.Fatalf("create e2: %v", err)
	}
	archived, err := eng.ArchiveEntry(ctx, "default", "articles", e2.Entry.ID, ownerActor, TakedownEntryInput{
		ExpectedVersion: e2.Entry.Version,
	})
	if err != nil {
		t.Fatalf("archive e2: %v", err)
	}

	if _, err := eng.RestoreEntry(drafterCtx, "default", "articles", archived.ID, drafterActor, RestoreEntryInput{ExpectedVersion: archived.Version}); err == nil {
		t.Fatal("expected drafter API key to be forbidden from restoring archived entry")
	}
	if _, err := eng.RestoreEntry(ctx, "default", "articles", archived.ID, writerActor, RestoreEntryInput{ExpectedVersion: archived.Version}); err == nil {
		t.Fatal("expected writer user without CapEntryPublish to be forbidden from restoring archived entry")
	}
	if _, err := eng.RestoreEntry(ctx, "default", "articles", archived.ID, ownerActor, RestoreEntryInput{ExpectedVersion: archived.Version, DisallowRestoreArchived: true}); err == nil {
		t.Fatal("expected DisallowRestoreArchived=true to reject restoring archived entry")
	}

	// Owner restores archived entry cleanly.
	if restored, err := eng.RestoreEntry(ctx, "default", "articles", archived.ID, ownerActor, RestoreEntryInput{ExpectedVersion: archived.Version}); err != nil || restored.Status != domain.EntryStatusDraft {
		t.Fatalf("expected owner to restore archived entry, got %+v err=%v", restored, err)
	}
}

package core

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
	"go.uber.org/goleak"
)

// TestRotateEncryptedSecretsContinuesPastCorruptRowAndUploadTokenPrevKey verifies:
//  1. A single undecryptable TOTP row must NOT abort RotateEncryptedSecrets before rotating
//     remaining healthy TOTP and webhook rows; both partial summary and error are returned.
//  2. Presigned local upload tokens minted under keyV1 still verify under SecretKey=keyV2,
//     PreviousSecretKey=keyV1.
func TestRotateEncryptedSecretsContinuesPastCorruptRowAndUploadTokenPrevKey(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "m8-rotate.db")
	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	const (
		keyV1 = "v1-secret-key-at-least-32-bytes-long-m8001"
		keyV2 = "v2-secret-key-at-least-32-bytes-long-m8002"
	)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	now := time.Date(2026, 7, 2, 12, 0, 0, 0, time.UTC)

	makeEng := func(cur, prev string) *Engine {
		cfg := config.Default()
		cfg.DBDSN = dbPath
		cfg.SecretKey = cur
		cfg.PreviousSecretKey = prev
		cfg.WebhookAllowPrivateIPs = true
		e := NewEngine(st, cfg, logger)
		e.SetClock(func() time.Time { return now })
		t.Cleanup(func() { _ = e.Close() })
		return e
	}

	engV1 := makeEng(keyV1, "")
	org, site, err := engV1.BootstrapDefaultSite(ctx)
	if err != nil {
		t.Fatalf("BootstrapDefaultSite: %v", err)
	}

	// Mint a local upload token under keyV1.
	tokV1 := engV1.signLocalUploadToken(site.ID, "asset-1", 1024, domain.ActorKindAPIKey, "agent", now.Add(5*time.Minute))

	// Create 2 users: user1 has a corrupt/unreadable TOTP ciphertext, user2 has a valid keyV1 ciphertext.
	u1 := &domain.User{
		ID: domain.NewID(), OrganizationID: org.ID, Email: "corrupt@example.com",
		PasswordHash: "unused", DisplayName: "Corrupt", Role: auth.RoleEditor,
		Status: domain.UserStatusActive, CreatedAt: now, UpdatedAt: now,
	}
	u2 := &domain.User{
		ID: domain.NewID(), OrganizationID: org.ID, Email: "healthy@example.com",
		PasswordHash: "unused", DisplayName: "Healthy", Role: auth.RoleEditor,
		Status: domain.UserStatusActive, CreatedAt: now, UpdatedAt: now,
	}
	if err := st.Users().Create(ctx, u1); err != nil {
		t.Fatalf("create u1: %v", err)
	}
	if err := st.Users().Create(ctx, u2); err != nil {
		t.Fatalf("create u2: %v", err)
	}
	if err := st.Users().UpsertMFA(ctx, &domain.UserMFA{
		UserID: u1.ID, TOTPSecretEncrypted: "corrupt-not-valid-ciphertext",
		TOTPState: domain.TOTPStateEnabled, TOTPEnabled: true, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("upsert u1 mfa: %v", err)
	}
	encV1, err := auth.EncryptSecret("JBSWY3DPEHPK3PXP", []byte(keyV1))
	if err != nil {
		t.Fatalf("encrypt u2 totp: %v", err)
	}
	if err := st.Users().UpsertMFA(ctx, &domain.UserMFA{
		UserID: u2.ID, TOTPSecretEncrypted: encV1,
		TOTPState: domain.TOTPStateEnabled, TOTPEnabled: true, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("upsert u2 mfa: %v", err)
	}

	// Create a webhook encrypted under keyV1.
	whEnc, err := auth.EncryptSecret("whsec_test_123", []byte(keyV1))
	if err != nil {
		t.Fatalf("encrypt webhook: %v", err)
	}
	wh := &domain.Webhook{
		ID: domain.NewID(), SiteID: site.ID, Name: "wh1", URL: "https://example.com/hook",
		Events: []string{"entry.published"}, SecretEncrypted: whEnc, Enabled: true,
		CreatedAt: now, UpdatedAt: now,
	}
	if err := st.Webhooks().Create(ctx, wh); err != nil {
		t.Fatalf("create webhook: %v", err)
	}

	// Dual-key engine: SecretKey=keyV2, PreviousSecretKey=keyV1.
	engDual := makeEng(keyV2, keyV1)

	// 1. Verify upload token signed under keyV1 validates under engDual.
	maxBytes, kind, err := engDual.verifyLocalUploadToken(site.ID, "asset-1", tokV1, "agent", now)
	if err != nil || maxBytes != 1024 || kind != domain.ActorKindAPIKey {
		t.Fatalf("upload token signed under PreviousSecretKey failed verification: maxBytes=%d kind=%s err=%v", maxBytes, kind, err)
	}

	// 2. RotateEncryptedSecrets must NOT abort on u1's corrupt row: it must still rotate u2 and wh!
	summary, rotErr := engDual.RotateEncryptedSecrets(ctx)
	if rotErr == nil {
		t.Fatal("expected non-nil error for corrupt TOTP row")
	}
	if summary == nil {
		t.Fatal("expected partial summary alongside row error")
	}
	if summary.FailedCount != 1 {
		t.Fatalf("expected FailedCount=1, got %d (errors=%v)", summary.FailedCount, summary.Errors)
	}
	if summary.TOTPSecretsRotated != 1 {
		t.Fatalf("healthy TOTP row was not rotated after corrupt row: %+v", summary)
	}
	if summary.WebhookSecretsRotated != 1 {
		t.Fatalf("webhook row was not rotated after corrupt TOTP row: %+v", summary)
	}

	// Confirm u2 and wh decrypt under keyV2 alone.
	u2MFA, err := st.Users().GetMFA(ctx, u2.ID)
	if err != nil {
		t.Fatalf("GetMFA u2: %v", err)
	}
	if plain, err := auth.DecryptSecret(u2MFA.TOTPSecretEncrypted, []byte(keyV2)); err != nil || plain != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("u2 TOTP did not decrypt under keyV2: plain=%q err=%v", plain, err)
	}
	whGot, err := st.Webhooks().GetByID(ctx, site.ID, wh.ID)
	if err != nil {
		t.Fatalf("GetByID webhook: %v", err)
	}
	if plain, err := auth.DecryptSecret(whGot.SecretEncrypted, []byte(keyV2)); err != nil || plain != "whsec_test_123" {
		t.Fatalf("webhook secret did not decrypt under keyV2: plain=%q err=%v", plain, err)
	}
}

// TestWebAuthnChallengeRingConcurrentConsumeNeverResurrects verifies WebAuthn ring atomicity:
// concurrent putWebAuthnChallenge and consumeWebAuthnChallenge must never allow a consumed
// challenge to be resurrected and consumed a second time.
func TestWebAuthnChallengeRingConcurrentConsumeNeverResurrects(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	cfg := config.Default()
	cfg.SecretKey = "webauthn-ring-test-secret-key-32-bytes-001"
	e := NewEngine(st, cfg, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	t.Cleanup(func() { _ = e.Close() })

	for iter := 0; iter < 40; iter++ {
		target, err := e.putWebAuthnChallenge(ctx, "user-1", "login")
		if err != nil {
			t.Fatalf("put target: %v", err)
		}
		var (
			wg        sync.WaitGroup
			consumed  atomic.Int32
			startGate = make(chan struct{})
		)
		for g := 0; g < 4; g++ {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-startGate
				if idx%2 == 0 {
					if _, ok := e.consumeWebAuthnChallenge(ctx, "user-1", "login", target); ok {
						consumed.Add(1)
					}
				} else {
					_, _ = e.putWebAuthnChallenge(ctx, "user-1", "login")
				}
			}(g)
		}
		close(startGate)
		wg.Wait()

		// A second consume after the race must NEVER succeed if target was already consumed.
		if _, ok := e.consumeWebAuthnChallenge(ctx, "user-1", "login", target); ok {
			consumed.Add(1)
		}
		if got := consumed.Load(); got != 1 {
			t.Fatalf("iter %d: expected target challenge consumed exactly once, got %d", iter, got)
		}
	}
}

// TestAuthRateLimitSecurityPartitionNoExistenceOracle verifies that when the public LRU
// buckets (pw_reset_email / login_email) are evicted, the security-partition counters
// (pw_reset_user / login_user) still enforce protection WITHOUT leaking account existence
// via 429 vs 200/401 status codes.
func TestAuthRateLimitSecurityPartitionNoExistenceOracle(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake smtp: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, aErr := ln.Accept()
			if aErr != nil {
				return
			}
			go func(c net.Conn) {
				defer func() { _ = c.Close() }()
				_, _ = io.WriteString(c, "220 fake-smtp ready\r\n")
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					line := strings.ToUpper(strings.TrimSpace(sc.Text()))
					switch {
					case strings.HasPrefix(line, "EHLO"), strings.HasPrefix(line, "HELO"):
						_, _ = io.WriteString(c, "250 OK\r\n")
					case strings.HasPrefix(line, "NOOP"):
						_, _ = io.WriteString(c, "250 OK\r\n")
					case strings.HasPrefix(line, "QUIT"):
						_, _ = io.WriteString(c, "221 Bye\r\n")
						return
					default:
						_, _ = io.WriteString(c, "250 OK\r\n")
					}
				}
			}(conn)
		}
	}()
	tcpAddr := ln.Addr().(*net.TCPAddr)

	cfg := config.Default()
	cfg.SecretKey = "oracle-test-secret-key-at-least-32-bytes-01"
	cfg.SetupToken = "oracle-test-setup-token-at-least-32-bytes01"
	cfg.SMTPHost = tcpAddr.IP.String()
	cfg.SMTPPort = tcpAddr.Port
	cfg.SMTPFrom = "noreply@example.com"
	cfg.SMTPTLSMode = "none"
	e := NewEngine(st, cfg, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	t.Cleanup(func() { _ = e.Close() })
	if _, _, err := e.VerifySMTP(ctx, domain.Actor{Kind: domain.ActorKindSystem, ID: "test", Name: "Test"}, ""); err != nil {
		t.Fatalf("VerifySMTP: %v", err)
	}

	var sentEmails atomic.Int32
	e.notifications = newNotificationDispatcher(&stubNotificationSender{
		verified: true,
		sendFn: func(context.Context, string, string, string) error {
			sentEmails.Add(1)
			return nil
		},
	}, slog.New(slog.NewJSONHandler(io.Discard, nil)), 4, 2*time.Second)

	setupRes, err := e.SetupInitialOwner(ctx, SetupOwnerInput{
		Email:       "exists@example.com",
		Password:    "StrongPass!12345",
		DisplayName: "Exists",
		SetupToken:  cfg.SetupToken,
	})
	if err != nil {
		t.Fatalf("SetupInitialOwner: %v", err)
	}

	// Exhaust login_user:<id> directly (simulating public LRU eviction of login_email).
	for i := 0; i < 100; i++ {
		_, _ = e.CheckWindowRateLimit(ctx, "login_user:"+setupRes.User.ID, 100, 5*time.Minute)
	}
	// Login with even the CORRECT password must be denied with 401 invalid_credentials (NOT 429!).
	_, loginErr := e.Login(ctx, LoginInput{
		Email:     "exists@example.com",
		Password:  "StrongPass!12345",
		IPAddress: "203.0.113.10",
	})
	var apiErr *domain.APIError
	if loginErr == nil || !errors.As(loginErr, &apiErr) || apiErr.Status != 401 || apiErr.Code != "invalid_credentials" {
		t.Fatalf("expected uniform 401 invalid_credentials on login_user exhaustion, got %v", loginErr)
	}

	// Exhaust pw_reset_user:<id> directly.
	for i := 0; i < 5; i++ {
		_, _ = e.CheckWindowRateLimit(ctx, "pw_reset_user:"+setupRes.User.ID, 5, 15*time.Minute)
	}
	// RequestPasswordReset must return uniform nil (200 OK) AND send zero emails.
	if err := e.RequestPasswordReset(ctx, RequestPasswordResetInput{
		Email:     "exists@example.com",
		IPAddress: "203.0.113.11",
	}); err != nil {
		t.Fatalf("expected uniform nil (200 OK) on pw_reset_user exhaustion, got %v", err)
	}
	e.notifications.Close()
	if got := sentEmails.Load(); got != 0 {
		t.Fatalf("expected 0 password reset emails sent when pw_reset_user is exhausted, got %d", got)
	}
}

// TestNotificationDispatcherCriticalQueueDrainsOnCloseAndNoStrand verifies:
//  1. Critical jobs burst past worker concurrency are ALL delivered with zero stranding.
//  2. Close() drains queued critical jobs within criticalDrainGrace before returning.
func TestNotificationDispatcherCriticalQueueDrainsOnCloseAndNoStrand(t *testing.T) {
	defer goleak.VerifyNone(t)

	var delivered atomic.Int32
	sender := &stubNotificationSender{
		verified: true,
		sendFn: func(ctx context.Context, to, subject, body string) error {
			time.Sleep(2 * time.Millisecond)
			delivered.Add(1)
			return nil
		},
	}

	d := newNotificationDispatcher(sender, slog.New(slog.NewJSONHandler(io.Discard, nil)), 2, 5*time.Second)

	const total = 20
	for i := 0; i < total; i++ {
		if !d.SendBlockingContext(context.Background(), "reset@example.com", "Reset", "Body") {
			t.Fatalf("critical send %d failed to enqueue", i)
		}
	}

	// Calling Close() immediately while critical jobs are queued must drain them cleanly.
	d.Close()
	if got := delivered.Load(); got != total {
		t.Fatalf("expected all %d queued critical notifications drained on Close, got %d", total, got)
	}

	// Verify Close() logs explicitly when critical jobs are dropped after drain grace expires.
	var logBuf syncedBuffer
	block := make(chan struct{})
	slowSender := &stubNotificationSender{
		verified: true,
		sendFn: func(ctx context.Context, to, subject, body string) error {
			select {
			case <-block:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	}
	d2 := newNotificationDispatcher(slowSender, newTestSlog(&logBuf), 1, 5*time.Second)
	d2.criticalDrainGrace = 15 * time.Millisecond
	if !d2.SendBlockingContext(context.Background(), "a@example.com", "InFlight", "Body") {
		t.Fatal("failed to enqueue in-flight job")
	}
	if !d2.SendBlockingContext(context.Background(), "b@example.com", "Queued", "Body") {
		t.Fatal("failed to enqueue queued job")
	}
	d2.Close()
	close(block)
	if !strings.Contains(logBuf.String(), "dropping queued critical notification email on shutdown") {
		t.Fatalf("expected explicit error log for dropped critical mail on shutdown, got: %s", logBuf.String())
	}
}

// TestWebAuthnChallengeMultiReplicaSharedStoreNoDoubleConsume verifies that two separate
// Engine instances sharing the same EphemeralStore (simulating 2 replicas sharing Redis)
// can never consume the same WebAuthn challenge twice.
func TestWebAuthnChallengeMultiReplicaSharedStoreNoDoubleConsume(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	cfg := config.Default()
	cfg.SecretKey = "webauthn-multinode-test-secret-key-32-bytes"
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	e1 := NewEngine(st, cfg, logger)
	e2 := NewEngine(st, cfg, logger)
	t.Cleanup(func() { _ = e1.Close(); _ = e2.Close() })
	// Share the exact same EphemeralStore across both Engine replicas (bypassing per-process mutex).
	e2.ephemeralStore = e1.ephemeralStore

	for i := 0; i < 60; i++ {
		ch, err := e1.putWebAuthnChallenge(ctx, "user-multi", "login")
		if err != nil {
			t.Fatalf("putWebAuthnChallenge: %v", err)
		}
		var (
			wg        sync.WaitGroup
			consumed  atomic.Int32
			startGate = make(chan struct{})
		)
		for _, eng := range []*Engine{e1, e2, e1, e2} {
			wg.Add(1)
			go func(target *Engine) {
				defer wg.Done()
				<-startGate
				if _, ok := target.consumeWebAuthnChallenge(ctx, "user-multi", "login", ch); ok {
					consumed.Add(1)
				}
			}(eng)
		}
		close(startGate)
		wg.Wait()
		if got := consumed.Load(); got != 1 {
			t.Fatalf("iter %d: multi-replica double-consume regression: consumed=%d want 1", i, got)
		}
	}
}

func TestSetClockNilPreservesMonotonicClockAndInvisiblePasswordsRejected(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	cfg := config.Default()
	cfg.SecretKey = "audit-low-auth-test-secret-key-32-bytes!"
	cfg.SetupToken = "audit-low-auth-setup-token-32-bytes!!!!!"
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	e := NewEngine(st, cfg, logger)
	t.Cleanup(func() { _ = e.Close() })

	// 1. SetClock(nil) restores Go's monotonic clock reading in nowMonotonic().
	e.SetClock(func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) })
	if strings.Contains(e.nowMonotonic().String(), "m=") {
		t.Fatalf("expected custom clock to omit monotonic reading, got %s", e.nowMonotonic().String())
	}
	e.SetClock(nil)
	if !strings.Contains(e.nowMonotonic().String(), "m=") {
		t.Fatalf("expected SetClock(nil) to preserve monotonic reading, got %s", e.nowMonotonic().String())
	}

	// 2. Invisible/whitespace-only passwords rejected across all server-side password entry points.
	badPasswords := []string{
		"        ", // 8 ASCII spaces
		"\u200b\u200b\u200b\u200b\u200b\u200b\u200b\u200b", // 8 ZWSP
		"\u3164\u3164\u3164\u3164\u3164\u3164\u3164\u3164", // 8 Hangul Fillers
	}
	for _, pw := range badPasswords {
		if _, err := e.SetupInitialOwner(ctx, SetupOwnerInput{
			SetupToken: cfg.SetupToken,
			Email:      "owner@example.com",
			Password:   pw,
		}); err == nil {
			t.Fatalf("expected SetupInitialOwner to reject invisible password %q", pw)
		}
	}

	ownerRes, err := e.SetupInitialOwner(ctx, SetupOwnerInput{
		SetupToken:  cfg.SetupToken,
		Email:       "owner@example.com",
		Password:    "StrongPass#1234",
		DisplayName: "Owner",
	})
	if err != nil {
		t.Fatalf("SetupInitialOwner valid: %v", err)
	}
	au := &AuthenticatedUser{User: ownerRes.User, Session: ownerRes.Session}
	for _, pw := range badPasswords {
		if _, err := e.ChangePassword(ctx, au, ChangePasswordInput{
			CurrentPassword: "StrongPass#1234",
			NewPassword:     pw,
		}); err == nil {
			t.Fatalf("expected ChangePassword to reject invisible password %q", pw)
		}
		if _, err := e.ResetPasswordCLI(ctx, ResetPasswordCLIInput{
			Email:    "owner@example.com",
			Password: pw,
		}); err == nil {
			t.Fatalf("expected ResetPasswordCLI to reject invisible password %q", pw)
		}
		if err := e.ConfirmPasswordReset(ctx, ConfirmPasswordResetInput{
			Token:       "dummy-token",
			NewPassword: pw,
		}); err == nil {
			t.Fatalf("expected ConfirmPasswordReset to reject invisible password %q", pw)
		}
	}
	inv, err := e.CreateInvitation(ctx, au.Actor(), CreateInvitationInput{
		Email: "invitee@example.com",
		Role:  auth.RoleEditor,
	})
	if err != nil {
		t.Fatalf("CreateInvitation: %v", err)
	}
	for _, pw := range badPasswords {
		if _, err := e.AcceptInvitation(ctx, AcceptInvitationInput{
			Token:    inv.InviteToken,
			Password: pw,
		}); err == nil {
			t.Fatalf("expected AcceptInvitation to reject invisible password %q", pw)
		}
	}
}

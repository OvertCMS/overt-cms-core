package core_test

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

type fakeSMTPServer struct {
	ln        net.Listener
	mu        sync.Mutex
	msgs      []string
	dataDelay time.Duration
}

func startFakeSMTP(t *testing.T) (*fakeSMTPServer, string, int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake smtp: %v", err)
	}
	s := &fakeSMTPServer{ln: ln}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.handleConn(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return s, host, port
}

func (s *fakeSMTPServer) handleConn(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	write := func(line string) { _, _ = conn.Write([]byte(line + "\r\n")) }
	write("220 fake.local ESMTP")
	inData := false
	var buf strings.Builder
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		trimmed := strings.TrimRight(line, "\r\n")
		if inData {
			if trimmed == "." {
				inData = false
				s.mu.Lock()
				delay := s.dataDelay
				s.mu.Unlock()
				if delay > 0 {
					time.Sleep(delay)
				}
				s.mu.Lock()
				s.msgs = append(s.msgs, buf.String())
				s.mu.Unlock()
				buf.Reset()
				write("250 OK queued")
				continue
			}
			buf.WriteString(trimmed + "\n")
			continue
		}
		upper := strings.ToUpper(trimmed)
		switch {
		case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
			write("250-fake.local")
			write("250 OK")
		case strings.HasPrefix(upper, "NOOP"), strings.HasPrefix(upper, "MAIL FROM:"), strings.HasPrefix(upper, "RCPT TO:"):
			write("250 OK")
		case strings.HasPrefix(upper, "DATA"):
			inData = true
			write("354 End data with <CR><LF>.<CR><LF>")
		case strings.HasPrefix(upper, "QUIT"):
			write("221 Bye")
			return
		default:
			write("250 OK")
		}
	}
}

func (s *fakeSMTPServer) messages() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.msgs))
	copy(out, s.msgs)
	return out
}

func (s *fakeSMTPServer) waitForMessages(t *testing.T, want int, timeout time.Duration) []string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		msgs := s.messages()
		if len(msgs) >= want {
			return msgs
		}
		time.Sleep(10 * time.Millisecond)
	}
	msgs := s.messages()
	t.Fatalf("timed out waiting for %d reset emails, got %d", want, len(msgs))
	return nil
}

func TestPasswordRecoveryEmailFlowAndSessionRevocation(t *testing.T) {
	ctx := context.Background()
	smtpSrv, host, port := startFakeSMTP(t)

	st, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	cfg := config.Default()
	cfg.SetupToken = "test-only-owner-setup-token-0123456789"
	cfg.DBDriver = config.DriverSQLite
	cfg.DBDSN = ":memory:"
	cfg.AdminBaseURL = "https://cms.example.com"
	cfg.SMTPHost = host
	cfg.SMTPPort = port
	cfg.SMTPFrom = "noreply@example.com"
	cfg.SMTPTLSMode = "none"

	engine := core.NewEngine(st, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(func() { _ = engine.Close() })
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	engine.SetClock(func() time.Time { return now })

	setupRes, err := engine.SetupInitialOwner(ctx, core.SetupOwnerInput{
		SetupToken:  engine.Config().SetupToken,
		Email:       "owner@example.com",
		Password:    "InitialPass#123",
		DisplayName: "Owner",
	})
	if err != nil {
		t.Fatalf("setup owner: %v", err)
	}

	// 1. Before SMTP verification, forgot-password returns 503 smtp_not_configured.
	err = engine.RequestPasswordReset(ctx, core.RequestPasswordResetInput{Email: "owner@example.com", IPAddress: "1.2.3.4"})
	assertAuthAPIError(t, err, http.StatusServiceUnavailable, "smtp_not_configured")

	// 2. Verify SMTP handshake -> AuthStatus reports passwordResetEnabled=true.
	if _, _, err := engine.VerifySMTP(ctx, domain.Actor{Kind: domain.ActorKindSystem, ID: "test", Name: "Test"}, ""); err != nil {
		t.Fatalf("VerifySMTP: %v", err)
	}
	stAuth, err := engine.GetAuthStatus(ctx)
	if err != nil || !stAuth.PasswordResetEnabled || !stAuth.SMTPVerified {
		t.Fatalf("expected passwordResetEnabled=true after VerifySMTP, got %+v err=%v", stAuth, err)
	}

	// 3. Unknown email succeeds silently (anti-enumeration) and sends zero emails.
	if err := engine.RequestPasswordReset(ctx, core.RequestPasswordResetInput{Email: "nobody@example.com", IPAddress: "1.2.3.4"}); err != nil {
		t.Fatalf("unknown email should not error: %v", err)
	}
	if len(smtpSrv.messages()) != 0 {
		t.Fatalf("expected 0 emails for unknown address, got %d", len(smtpSrv.messages()))
	}

	// 4. Real user receives reset link & code asynchronously (no SMTP timing oracle).
	smtpSrv.mu.Lock()
	smtpSrv.dataDelay = 150 * time.Millisecond
	smtpSrv.mu.Unlock()

	startReq := time.Now()
	if err := engine.RequestPasswordReset(ctx, core.RequestPasswordResetInput{Email: "owner@example.com", IPAddress: "1.2.3.4"}); err != nil {
		t.Fatalf("RequestPasswordReset: %v", err)
	}
	if elapsed := time.Since(startReq); elapsed >= 120*time.Millisecond {
		t.Fatalf("L2 timing oracle regression: RequestPasswordReset blocked on SMTP delivery (%v)", elapsed)
	}
	msgs := smtpSrv.waitForMessages(t, 1, 3*time.Second)
	smtpSrv.mu.Lock()
	smtpSrv.dataDelay = 0
	smtpSrv.mu.Unlock()
	if len(msgs) != 1 {
		t.Fatalf("expected 1 reset email, got %d", len(msgs))
	}
	re := regexp.MustCompile(`reset-password\?token=([^\s]+)`)
	m := re.FindStringSubmatch(msgs[0])
	if len(m) != 2 {
		t.Fatalf("reset URL missing in email body:\n%s", msgs[0])
	}
	resetToken := m[1]

	// 5. Confirm reset updates password & revokes prior sessions.
	if err := engine.ConfirmPasswordReset(ctx, core.ConfirmPasswordResetInput{
		Token:       resetToken,
		NewPassword: "BrandNewPassword#999",
		IPAddress:   "1.2.3.4",
	}); err != nil {
		t.Fatalf("ConfirmPasswordReset: %v", err)
	}

	// Token cannot be reused.
	err = engine.ConfirmPasswordReset(ctx, core.ConfirmPasswordResetInput{
		Token:       resetToken,
		NewPassword: "AnotherPassword#888",
		IPAddress:   "1.2.3.4",
	})
	assertAuthAPIError(t, err, http.StatusBadRequest, "invalid_reset_token")

	// Previous refresh session is revoked.
	if _, err := engine.RefreshSession(ctx, setupRes.RefreshToken, "1.2.3.4", "test"); err == nil {
		t.Fatal("expected old refresh session to be revoked after password reset")
	}

	// Login works with new password and fails with old password.
	if _, err := engine.Login(ctx, core.LoginInput{Email: "owner@example.com", Password: "InitialPass#123", IPAddress: "1.2.3.4"}); err == nil {
		t.Fatal("expected old password to fail")
	}
	if _, err := engine.Login(ctx, core.LoginInput{Email: "owner@example.com", Password: "BrandNewPassword#999", IPAddress: "1.2.3.4"}); err != nil {
		t.Fatalf("expected new password login to succeed: %v", err)
	}
}

func TestResetPasswordCLIAndAdminResetUserMFA(t *testing.T) {
	ctx := context.Background()
	engine := newTestEngine(t)
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	now := time.Date(2026, 11, 30, 14, 0, 0, 0, time.UTC)
	engine.SetClock(func() time.Time { return now })

	setupRes, err := engine.SetupInitialOwner(ctx, core.SetupOwnerInput{
		SetupToken:  engine.Config().SetupToken,
		Email:       "owner@example.com",
		Password:    "InitialPass#123",
		DisplayName: "Owner",
	})
	if err != nil {
		t.Fatalf("setup owner: %v", err)
	}

	// Enroll TOTP on owner.
	au, err := engine.AuthenticateAccessToken(ctx, setupRes.AccessToken)
	if err != nil {
		t.Fatalf("auth token: %v", err)
	}
	enroll, err := engine.BeginTOTPEnrollment(ctx, au)
	if err != nil {
		t.Fatalf("BeginTOTPEnrollment: %v", err)
	}
	code, err := auth.GenerateTOTPCode(enroll.SecretBase32, now.Unix()/30)
	if err != nil {
		t.Fatalf("GenerateTOTPCode: %v", err)
	}
	if _, err := engine.ConfirmTOTPEnrollment(ctx, au, code); err != nil {
		t.Fatalf("ConfirmTOTPEnrollment: %v", err)
	}

	// CLI break-glass reset with --clear-mfa generates a temp password, clears MFA, and revokes sessions.
	cliRes, err := engine.ResetPasswordCLI(ctx, core.ResetPasswordCLIInput{
		Email:    "owner@example.com",
		ClearMFA: true,
	})
	if err != nil {
		t.Fatalf("ResetPasswordCLI: %v", err)
	}
	if !cliRes.Generated || !strings.HasPrefix(cliRes.Password, "ocms_") || !cliRes.MFACleared || !cliRes.SessionsRevoked {
		t.Fatalf("unexpected CLI reset result: %+v", cliRes)
	}

	// Login with generated temporary password succeeds WITHOUT MFA challenge and recommends password change.
	loginRes, err := engine.Login(ctx, core.LoginInput{
		Email:     "owner@example.com",
		Password:  cliRes.Password,
		IPAddress: "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("login after CLI reset failed: %v", err)
	}
	if loginRes.MFARequired {
		t.Fatal("expected MFA to be cleared after CLI reset --clear-mfa")
	}
	if !loginRes.User.PasswordChangeRecommended {
		t.Fatal("expected PasswordChangeRecommended=true after generated temp password")
	}

	// Invite an editor, enroll MFA on editor, then test AdminResetUserMFA.
	invRes, err := engine.CreateInvitation(ctx, domain.Actor{Kind: domain.ActorKindUser, ID: setupRes.User.ID, Name: "Owner"}, core.CreateInvitationInput{
		Email: "editor@example.com",
		Role:  auth.RoleEditor,
	})
	if err != nil {
		t.Fatalf("CreateInvitation: %v", err)
	}
	edRes, err := engine.AcceptInvitation(ctx, core.AcceptInvitationInput{
		Token:       invRes.InviteToken,
		Password:    "EditorPass#123",
		DisplayName: "Editor",
	})
	if err != nil {
		t.Fatalf("AcceptInvitation: %v", err)
	}
	edAU, err := engine.AuthenticateAccessToken(ctx, edRes.AccessToken)
	if err != nil {
		t.Fatalf("auth editor: %v", err)
	}
	edEnroll, err := engine.BeginTOTPEnrollment(ctx, edAU)
	if err != nil {
		t.Fatalf("editor BeginTOTPEnrollment: %v", err)
	}
	edCode, _ := auth.GenerateTOTPCode(edEnroll.SecretBase32, now.Unix()/30)
	if _, err := engine.ConfirmTOTPEnrollment(ctx, edAU, edCode); err != nil {
		t.Fatalf("editor ConfirmTOTPEnrollment: %v", err)
	}

	if err := engine.AdminResetUserMFA(ctx, domain.Actor{Kind: domain.ActorKindUser, ID: setupRes.User.ID, Name: "Owner"}, edRes.User.ID); err != nil {
		t.Fatalf("AdminResetUserMFA: %v", err)
	}

	// Editor's old session is revoked and next login no longer requires MFA.
	if _, err := engine.RefreshSession(ctx, edRes.RefreshToken, "127.0.0.1", "test"); err == nil {
		t.Fatal("expected editor session revoked after AdminResetUserMFA")
	}
	edLogin, err := engine.Login(ctx, core.LoginInput{Email: "editor@example.com", Password: "EditorPass#123", IPAddress: "127.0.0.1"})
	if err != nil {
		t.Fatalf("editor login after MFA reset: %v", err)
	}
	if edLogin.MFARequired {
		t.Fatalf("expected editor MFA cleared, got MFARequired=true (%v)", edLogin.MFAMethods)
	}
}

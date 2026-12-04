package server_test

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/mailer"
)

type capturedSMTPMessage struct {
	From string
	To   []string
	Data string
}

type testSMTPServer struct {
	ln           net.Listener
	expectedUser string
	expectedPass string

	mu       sync.Mutex
	failAuth bool
	messages []capturedSMTPMessage
}

func startTestSMTPServer(t *testing.T, user, pass string) *testSMTPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen test smtp: %v", err)
	}
	s := &testSMTPServer{
		ln:           ln,
		expectedUser: user,
		expectedPass: pass,
	}
	go s.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *testSMTPServer) HostPort() (string, int) {
	host, portStr, _ := net.SplitHostPort(s.ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return host, port
}

func (s *testSMTPServer) Close() {
	_ = s.ln.Close()
}

func (s *testSMTPServer) SetFailAuth(fail bool) {
	s.mu.Lock()
	s.failAuth = fail
	s.mu.Unlock()
}

func (s *testSMTPServer) Messages() []capturedSMTPMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]capturedSMTPMessage, len(s.messages))
	copy(out, s.messages)
	return out
}

func (s *testSMTPServer) WaitForMessages(t *testing.T, want int, timeout time.Duration) []capturedSMTPMessage {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		msgs := s.Messages()
		if len(msgs) >= want {
			return msgs
		}
		time.Sleep(15 * time.Millisecond)
	}
	msgs := s.Messages()
	t.Fatalf("timed out waiting for %d SMTP messages, got %d", want, len(msgs))
	return nil
}

func (s *testSMTPServer) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *testSMTPServer) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	writeLine := func(line string) {
		_, _ = rw.WriteString(line + "\r\n")
		_ = rw.Flush()
	}

	writeLine("220 test.overtcms.local ESMTP ready")
	authed := s.expectedUser == ""
	var cur capturedSMTPMessage

	for {
		line, err := rw.ReadString('\n')
		if err != nil {
			return
		}
		trimmed := strings.TrimRight(line, "\r\n")
		upper := strings.ToUpper(trimmed)

		switch {
		case strings.HasPrefix(upper, "EHLO ") || strings.HasPrefix(upper, "HELO "):
			writeLine("250-test.overtcms.local")
			if s.expectedUser != "" {
				writeLine("250-AUTH PLAIN")
			}
			writeLine("250 OK")

		case strings.HasPrefix(upper, "AUTH PLAIN"):
			parts := strings.SplitN(trimmed, " ", 3)
			var payload string
			if len(parts) == 3 {
				payload = strings.TrimSpace(parts[2])
			} else {
				writeLine("334 ")
				next, err := rw.ReadString('\n')
				if err != nil {
					return
				}
				payload = strings.TrimRight(next, "\r\n")
			}
			s.mu.Lock()
			forceFail := s.failAuth
			s.mu.Unlock()
			decoded, err := base64.StdEncoding.DecodeString(payload)
			fields := strings.Split(string(decoded), "\x00")
			if !forceFail && err == nil && len(fields) == 3 && fields[1] == s.expectedUser && fields[2] == s.expectedPass {
				authed = true
				writeLine("235 OK")
			} else {
				writeLine("535 5.7.8 Auth failed")
			}

		case upper == "NOOP":
			if !authed {
				writeLine("530 Auth required")
				continue
			}
			writeLine("250 OK")

		case strings.HasPrefix(upper, "MAIL FROM:"):
			if !authed {
				writeLine("530 Auth required")
				continue
			}
			cur = capturedSMTPMessage{
				From: strings.Trim(strings.TrimSpace(trimmed[len("MAIL FROM:"):]), "<>"),
			}
			writeLine("250 OK")

		case strings.HasPrefix(upper, "RCPT TO:"):
			if !authed {
				writeLine("530 Auth required")
				continue
			}
			cur.To = append(cur.To, strings.Trim(strings.TrimSpace(trimmed[len("RCPT TO:"):]), "<>"))
			writeLine("250 OK")

		case upper == "DATA":
			if !authed {
				writeLine("530 Auth required")
				continue
			}
			writeLine("354 Start mail input")
			var buf strings.Builder
			for {
				dline, err := rw.ReadString('\n')
				if err != nil {
					return
				}
				if dline == ".\r\n" || dline == ".\n" {
					break
				}
				buf.WriteString(dline)
			}
			cur.Data = buf.String()
			s.mu.Lock()
			s.messages = append(s.messages, cur)
			s.mu.Unlock()
			writeLine("250 OK")

		case upper == "QUIT":
			writeLine("221 Bye")
			return

		default:
			writeLine("500 unknown command")
		}
	}
}

func TestSMTPVerifyUnconfiguredReturns400(t *testing.T) {
	srv, _ := setupTestServer(t, func(cfg *config.Config) {
		cfg.AuthRequired = true
		cfg.CookieSecure = false
		cfg.SecretKey = "0123456789abcdef0123456789abcdef"
		cfg.Planes = []string{config.PlaneAdmin}
		cfg.AdminBind = "127.0.0.1:0"
	})
	base := "http://" + srv.Addr("admin")

	resp, body := doAuthReq(t, http.MethodPost, base+"/admin-api/v1/auth/setup", map[string]any{
		"setupToken":  "test-only-owner-setup-token-0123456789",
		"email":       "owner@overtcms.test",
		"password":    "SuperSecret#1234",
		"displayName": "Owner",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup expected 201, got %d: %s", resp.StatusCode, body)
	}
	var ownerAuth core.AuthResult
	_ = json.Unmarshal(body, &ownerAuth)
	ownerHdr := map[string]string{"Authorization": "Bearer " + ownerAuth.AccessToken}

	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/system/smtp/verify", map[string]any{}, ownerHdr)
	env := assertCanonicalError(t, resp, body, http.StatusBadRequest)
	if env.Error.Code != "smtp_not_configured" {
		t.Fatalf("expected smtp_not_configured, got %s", env.Error.Code)
	}
	if env.Error.Details == nil || env.Error.Details["smtp"] == nil {
		t.Fatalf("expected details.smtp in error payload, got %+v", env.Error)
	}
}

func TestSMTPVerifyOrgNotificationsAndAlertsEndToEnd(t *testing.T) {
	smtpSrv := startTestSMTPServer(t, "mailer-user", "super-secret-smtp-pass")
	smtpHost, smtpPort := smtpSrv.HostPort()

	srv, engine := setupTestServer(t, func(cfg *config.Config) {
		cfg.AuthRequired = true
		cfg.CookieSecure = false
		cfg.AccessTokenTTL = 1 * time.Hour
		cfg.SecretKey = "0123456789abcdef0123456789abcdef"
		cfg.SMTPHost = smtpHost
		cfg.SMTPPort = smtpPort
		cfg.SMTPUsername = "mailer-user"
		cfg.SMTPPassword = "super-secret-smtp-pass"
		cfg.SMTPFrom = "OvertCMS <noreply@overtcms.test>"
		cfg.SMTPTLSMode = config.SMTPTLSModeNone
		cfg.AdminBaseURL = "https://admin.overtcms.test"
		cfg.Planes = []string{config.PlaneAdmin}
		cfg.AdminBind = "127.0.0.1:0"
	})

	base := "http://" + srv.Addr("admin")
	now := time.Date(2026, 11, 25, 20, 0, 0, 0, time.UTC)
	engine.SetClock(func() time.Time { return now })

	// 1. Setup owner
	resp, body := doAuthReq(t, http.MethodPost, base+"/admin-api/v1/auth/setup", map[string]any{
		"setupToken":  "test-only-owner-setup-token-0123456789",
		"email":       "owner@overtcms.test",
		"password":    "SuperSecret#1234",
		"displayName": "Org Owner",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup owner expected 201, got %d: %s", resp.StatusCode, body)
	}
	var ownerAuth core.AuthResult
	_ = json.Unmarshal(body, &ownerAuth)
	ownerHdr := map[string]string{"Authorization": "Bearer " + ownerAuth.AccessToken}

	// Before verify: /auth/status reports smtpVerified=false
	resp, body = doAuthReq(t, http.MethodGet, base+"/admin-api/v1/auth/status", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("auth status expected 200, got %d: %s", resp.StatusCode, body)
	}
	var authStatus core.AuthStatus
	_ = json.Unmarshal(body, &authStatus)
	if authStatus.SMTPVerified {
		t.Fatalf("expected smtpVerified=false before verification, got %+v", authStatus)
	}

	// 2. Invite an editor BEFORE SMTP is verified -> emailSent=false, 0 emails sent
	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/invitations", map[string]any{
		"email": "editor@overtcms.test",
		"role":  auth.RoleEditor,
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("invite editor expected 201, got %d: %s", resp.StatusCode, body)
	}
	var editorInv core.CreateInvitationResult
	_ = json.Unmarshal(body, &editorInv)
	if editorInv.EmailSent || editorInv.EmailError != "" {
		t.Fatalf("expected unverified SMTP not to send email, got sent=%v err=%q", editorInv.EmailSent, editorInv.EmailError)
	}
	if len(smtpSrv.Messages()) != 0 {
		t.Fatalf("expected 0 SMTP messages before verify, got %d", len(smtpSrv.Messages()))
	}

	// Accept editor invite and confirm editor cannot call /system/smtp/verify
	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/invitations/accept", map[string]any{
		"token":       editorInv.InviteToken,
		"password":    "EditorPass#1234",
		"displayName": "Editor",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("accept editor expected 201, got %d: %s", resp.StatusCode, body)
	}
	var editorAuth core.AuthResult
	_ = json.Unmarshal(body, &editorAuth)
	editorHdr := map[string]string{"Authorization": "Bearer " + editorAuth.AccessToken}

	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/system/smtp/verify", map[string]any{}, editorHdr)
	assertCanonicalError(t, resp, body, http.StatusForbidden)

	// 3. Invalid testEmail returns 400 invalid_email with details.smtp
	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/system/smtp/verify", map[string]any{
		"testEmail": "not-an-email",
	}, ownerHdr)
	env := assertCanonicalError(t, resp, body, http.StatusBadRequest)
	if env.Error.Code != "invalid_email" || env.Error.Details["smtp"] == nil {
		t.Fatalf("expected invalid_email with details.smtp, got %+v", env.Error)
	}

	// 4. Failed SMTP auth returns 422 smtp_verification_failed with details.smtp.lastError
	smtpSrv.SetFailAuth(true)
	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/system/smtp/verify", map[string]any{}, ownerHdr)
	env = assertCanonicalError(t, resp, body, http.StatusUnprocessableEntity)
	if env.Error.Code != "smtp_verification_failed" {
		t.Fatalf("expected smtp_verification_failed, got %s", env.Error.Code)
	}
	if strings.Contains(string(body), "super-secret-smtp-pass") {
		t.Fatalf("SMTP error leaked password: %s", body)
	}
	smtpSrv.SetFailAuth(false)

	// 5. Live SMTP verify with testEmail succeeds -> 200 OK, testEmailSent=true, audit log recorded
	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/system/smtp/verify", map[string]any{
		"testEmail": "ops@overtcms.test",
	}, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("verify smtp expected 200, got %d: %s", resp.StatusCode, body)
	}
	var verifyRes struct {
		Verified      bool          `json:"verified"`
		TestEmailSent bool          `json:"testEmailSent"`
		SMTP          mailer.Status `json:"smtp"`
	}
	if err := json.Unmarshal(body, &verifyRes); err != nil {
		t.Fatalf("unmarshal verify res: %v", err)
	}
	if !verifyRes.Verified || !verifyRes.TestEmailSent || !verifyRes.SMTP.Verified || verifyRes.SMTP.VerifiedAt == nil {
		t.Fatalf("unexpected verify response: %+v", verifyRes)
	}
	if strings.Contains(string(body), "super-secret-smtp-pass") {
		t.Fatalf("verify response leaked password: %s", body)
	}

	// /auth/status now reports smtpVerified=true
	resp, body = doAuthReq(t, http.MethodGet, base+"/admin-api/v1/auth/status", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("auth/status expected 200, got %d: %s", resp.StatusCode, body)
	}
	_ = json.Unmarshal(body, &authStatus)
	if !authStatus.SMTPVerified {
		t.Fatalf("expected smtpVerified=true after verification, got %+v", authStatus)
	}

	// Verify audit log system.smtp_verified exists
	resp, body = doAuthReq(t, http.MethodGet, base+"/admin-api/v1/audit-logs?action=system.smtp_verified", nil, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("audit logs expected 200, got %d: %s", resp.StatusCode, body)
	}
	var auditRes core.ListAuditLogsResult
	_ = json.Unmarshal(body, &auditRes)
	if len(auditRes.Logs) == 0 {
		t.Fatalf("expected system.smtp_verified audit log entry")
	}

	// 6. Invite an admin while SMTP is verified -> emailSent=true with invite URL + token
	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/invitations", map[string]any{
		"email": "admin@overtcms.test",
		"role":  auth.RoleAdmin,
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("invite admin expected 201, got %d: %s", resp.StatusCode, body)
	}
	var adminInv core.CreateInvitationResult
	_ = json.Unmarshal(body, &adminInv)
	if !adminInv.EmailSent || adminInv.EmailError != "" {
		t.Fatalf("expected invitation emailSent=true, got sent=%v err=%q", adminInv.EmailSent, adminInv.EmailError)
	}
	msgs := smtpSrv.WaitForMessages(t, 2, 2*time.Second)
	inviteMsg := msgs[1]
	if len(inviteMsg.To) != 1 || inviteMsg.To[0] != "admin@overtcms.test" {
		t.Fatalf("unexpected invite recipient: %+v", inviteMsg.To)
	}
	if !strings.Contains(inviteMsg.Data, "https://admin.overtcms.test/accept-invite?token="+adminInv.InviteToken) {
		t.Fatalf("expected invite URL in email body:\n%s", inviteMsg.Data)
	}
	if !strings.Contains(inviteMsg.Data, adminInv.InviteToken) {
		t.Fatalf("expected invite token in email body:\n%s", inviteMsg.Data)
	}

	// Accept admin invite so we have 2 privileged users (owner + admin) + 1 editor
	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/invitations/accept", map[string]any{
		"token":       adminInv.InviteToken,
		"password":    "AdminPass#1234",
		"displayName": "Workspace Admin",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("accept admin expected 201, got %d: %s", resp.StatusCode, body)
	}

	// 7. Organization notification settings: default all true, updatable WITHOUT Step-Up MFA
	resp, body = doAuthReq(t, http.MethodGet, base+"/admin-api/v1/organization", nil, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get org expected 200, got %d: %s", resp.StatusCode, body)
	}
	var orgWrap struct {
		Organization domain.Organization `json:"organization"`
	}
	_ = json.Unmarshal(body, &orgWrap)
	if !orgWrap.Organization.Notifications.SendInvitations ||
		!orgWrap.Organization.Notifications.SecurityAlerts ||
		!orgWrap.Organization.Notifications.AgentKillSwitchAlerts {
		t.Fatalf("expected all notification flags default true, got %+v", orgWrap.Organization.Notifications)
	}

	// Enroll Owner in TOTP -> triggers security alert email!
	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/auth/mfa/totp/enroll", nil, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("totp enroll expected 200, got %d: %s", resp.StatusCode, body)
	}
	var enrollRes auth.TOTPEnrollment
	_ = json.Unmarshal(body, &enrollRes)
	totpCode, _ := auth.GenerateTOTPCode(enrollRes.SecretBase32, now.Unix()/30)
	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/auth/mfa/totp/confirm", map[string]any{
		"code": totpCode,
	}, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("totp confirm expected 200, got %d: %s", resp.StatusCode, body)
	}
	msgs = smtpSrv.WaitForMessages(t, 3, 2*time.Second)
	if !strings.Contains(msgs[2].Data, "Two-factor authentication enabled on your OvertCMS account") {
		t.Fatalf("expected TOTP security alert email, got:\n%s", msgs[2].Data)
	}

	// Advance clock past StepUpMFATTL (15m): updating org notifications WITHOUT mfaPolicy must NOT require Step-Up MFA!
	now = now.Add(20 * time.Minute)
	resp, body = doAuthReq(t, http.MethodPatch, base+"/admin-api/v1/organization", map[string]any{
		"notifications": map[string]any{
			"sendInvitations":       false,
			"securityAlerts":        true,
			"agentKillSwitchAlerts": true,
		},
	}, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("patch org notifications expected 200 without step-up MFA, got %d: %s", resp.StatusCode, body)
	}
	_ = json.Unmarshal(body, &orgWrap)
	if orgWrap.Organization.Notifications.SendInvitations {
		t.Fatalf("expected sendInvitations=false after update, got %+v", orgWrap.Organization.Notifications)
	}

	// With sendInvitations=false, creating an invitation does NOT send an email
	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/invitations", map[string]any{
		"email": "writer-muted@overtcms.test",
		"role":  auth.RoleWriter,
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("invite muted expected 201, got %d: %s", resp.StatusCode, body)
	}
	var mutedInv core.CreateInvitationResult
	_ = json.Unmarshal(body, &mutedInv)
	if mutedInv.EmailSent {
		t.Fatalf("expected emailSent=false when sendInvitations=false")
	}

	// 8. Kill switch pause notifies active owner + admin ONLY (2 emails, NOT editor)
	beforeKillCount := len(smtpSrv.Messages())
	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/sites/default/agent-writes/pause", nil, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pause agent writes expected 200, got %d: %s", resp.StatusCode, body)
	}
	msgs = smtpSrv.WaitForMessages(t, beforeKillCount+2, 2*time.Second)
	recipients := map[string]bool{}
	for _, m := range msgs[beforeKillCount:] {
		if !strings.Contains(m.Data, "AI Agent writes paused on site") {
			t.Fatalf("expected kill-switch paused subject, got:\n%s", m.Data)
		}
		for _, to := range m.To {
			recipients[to] = true
		}
	}
	if !recipients["owner@overtcms.test"] || !recipients["admin@overtcms.test"] || recipients["editor@overtcms.test"] {
		t.Fatalf("expected kill-switch alert for owner and admin only, got %+v", recipients)
	}

	// 9. Logout-all sends security alert to editor
	beforeLogoutCount := len(smtpSrv.Messages())
	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/auth/logout-all", nil, editorHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout-all expected 200, got %d: %s", resp.StatusCode, body)
	}
	msgs = smtpSrv.WaitForMessages(t, beforeLogoutCount+1, 2*time.Second)
	if !strings.Contains(msgs[beforeLogoutCount].Data, "Signed out of all devices on your OvertCMS account") {
		t.Fatalf("expected logout-all security alert, got:\n%s", msgs[beforeLogoutCount].Data)
	}

	// 10. Re-enable sendInvitations, stop SMTP server -> CreateInvitation still succeeds (201) with emailError!
	resp, body = doAuthReq(t, http.MethodPatch, base+"/admin-api/v1/organization", map[string]any{
		"notifications": map[string]any{
			"sendInvitations":       true,
			"securityAlerts":        true,
			"agentKillSwitchAlerts": true,
		},
	}, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("re-enable notifications expected 200, got %d: %s", resp.StatusCode, body)
	}
	smtpSrv.Close()

	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/invitations", map[string]any{
		"email": "outage-invite@overtcms.test",
		"role":  auth.RoleWriter,
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("invite during SMTP outage must still return 201, got %d: %s", resp.StatusCode, body)
	}
	var outageInv core.CreateInvitationResult
	_ = json.Unmarshal(body, &outageInv)
	if outageInv.EmailSent || outageInv.EmailError == "" {
		t.Fatalf("expected emailSent=false and non-empty emailError during SMTP outage, got sent=%v err=%q", outageInv.EmailSent, outageInv.EmailError)
	}
}

func TestInvitationOneTimeAcceptanceAndConcurrency(t *testing.T) {
	srv, engine := setupTestServer(t, func(cfg *config.Config) {
		cfg.AuthRequired = true
		cfg.CookieSecure = false
		cfg.AccessTokenTTL = 1 * time.Hour
		cfg.SecretKey = "0123456789abcdef0123456789abcdef"
		cfg.Planes = []string{config.PlaneAdmin}
		cfg.AdminBind = "127.0.0.1:0"
	})
	base := "http://" + srv.Addr("admin")
	now := time.Date(2026, 11, 25, 21, 0, 0, 0, time.UTC)
	engine.SetClock(func() time.Time { return now })

	// 1. Bootstrap owner
	resp, body := doAuthReq(t, http.MethodPost, base+"/admin-api/v1/auth/setup", map[string]any{
		"setupToken":  "test-only-owner-setup-token-0123456789",
		"email":       "owner@overtcms.test",
		"password":    "SuperSecret#1234",
		"displayName": "Owner",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup owner expected 201, got %d: %s", resp.StatusCode, body)
	}
	var ownerAuth core.AuthResult
	_ = json.Unmarshal(body, &ownerAuth)
	ownerHdr := map[string]string{"Authorization": "Bearer " + ownerAuth.AccessToken}

	// 2. Create invitation, accept it, then disable the accepted user, then replay the SAME token -> 409 invitation_already_accepted
	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/invitations", map[string]any{
		"email": "one-time@overtcms.test",
		"role":  auth.RoleWriter,
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create invitation expected 201, got %d: %s", resp.StatusCode, body)
	}
	var inv1 core.CreateInvitationResult
	_ = json.Unmarshal(body, &inv1)

	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/invitations/accept", map[string]any{
		"token":       inv1.InviteToken,
		"password":    "WriterPass#1234",
		"displayName": "One Time Writer",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("accept invitation expected 201, got %d: %s", resp.StatusCode, body)
	}
	var acceptedAuth core.AuthResult
	_ = json.Unmarshal(body, &acceptedAuth)

	// Disable the accepted user
	resp, body = doAuthReq(t, http.MethodPatch, base+"/admin-api/v1/users/"+acceptedAuth.User.ID+"/role", map[string]any{
		"status": domain.UserStatusDisabled,
	}, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("disable user expected 200, got %d: %s", resp.StatusCode, body)
	}

	// Re-submitting the already-accepted invitation token MUST return 409 invitation_already_accepted
	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/invitations/accept", map[string]any{
		"token":       inv1.InviteToken,
		"password":    "AnotherPass#1234",
		"displayName": "Replay Attempt",
	}, nil)
	env := assertCanonicalError(t, resp, body, http.StatusConflict)
	if env.Error.Code != "invitation_already_accepted" {
		t.Fatalf("expected 409 invitation_already_accepted after user disabled, got %s", env.Error.Code)
	}

	// 3. Concurrent acceptance of the same invitation token: strictly 1 winner!
	resp, body = doAuthReq(t, http.MethodPost, base+"/admin-api/v1/invitations", map[string]any{
		"email": "race-invite@overtcms.test",
		"role":  auth.RoleEditor,
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create concurrent invitation expected 201, got %d: %s", resp.StatusCode, body)
	}
	var inv2 core.CreateInvitationResult
	_ = json.Unmarshal(body, &inv2)

	const workers = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	statuses := make([]int, workers)
	codes := make([]string, workers)

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			r, b := doAuthReq(t, http.MethodPost, base+"/admin-api/v1/invitations/accept", map[string]any{
				"token":       inv2.InviteToken,
				"password":    "RacePass#1234",
				"displayName": "Race User",
			}, nil)
			statuses[idx] = r.StatusCode
			if r.StatusCode != http.StatusCreated {
				var e domain.ErrorEnvelope
				if err := json.Unmarshal(b, &e); err == nil && e.Error != nil {
					codes[idx] = e.Error.Code
				}
			}
		}(i)
	}
	close(start)
	wg.Wait()

	winners := 0
	for i := 0; i < workers; i++ {
		switch statuses[i] {
		case http.StatusCreated:
			winners++
		case http.StatusConflict:
			if codes[i] != "invitation_already_accepted" && codes[i] != "user_already_exists" {
				t.Fatalf("worker %d expected invitation_already_accepted conflict code, got %q", i, codes[i])
			}
		default:
			t.Fatalf("worker %d unexpected status %d (code %q)", i, statuses[i], codes[i])
		}
	}
	if winners != 1 {
		t.Fatalf("expected strictly 1 winner for concurrent invitation acceptance, got %d (statuses=%v)", winners, statuses)
	}
}

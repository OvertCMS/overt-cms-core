package mailer

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"
)

type capturedMail struct {
	From string
	To   []string
	Data string
}

type fakeSMTPServer struct {
	ln           net.Listener
	requireAuth  bool
	expectedUser string
	expectedPass string
	rejectRcpt   string

	mu       sync.Mutex
	commands []string
	messages []capturedMail
}

func startFakeSMTPServer(t *testing.T, requireAuth bool, user, pass string) *fakeSMTPServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake smtp: %v", err)
	}
	s := &fakeSMTPServer{
		ln:           ln,
		requireAuth:  requireAuth,
		expectedUser: user,
		expectedPass: pass,
	}
	go s.serve()
	t.Cleanup(func() {
		_ = ln.Close()
	})
	return s
}

func (s *fakeSMTPServer) HostPort() (string, int) {
	host, portStr, _ := net.SplitHostPort(s.ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	return host, port
}

func (s *fakeSMTPServer) Commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.commands))
	copy(out, s.commands)
	return out
}

func (s *fakeSMTPServer) Messages() []capturedMail {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]capturedMail, len(s.messages))
	copy(out, s.messages)
	return out
}

func (s *fakeSMTPServer) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handleConn(conn)
	}
}

func (s *fakeSMTPServer) recordCommand(cmd string) {
	s.mu.Lock()
	s.commands = append(s.commands, cmd)
	s.mu.Unlock()
}

func (s *fakeSMTPServer) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	writeLine := func(line string) {
		_, _ = rw.WriteString(line + "\r\n")
		_ = rw.Flush()
	}

	writeLine("220 fake.overtcms.local ESMTP ready")

	authed := !s.requireAuth
	var cur capturedMail

	for {
		line, err := rw.ReadString('\n')
		if err != nil {
			return
		}
		trimmed := strings.TrimRight(line, "\r\n")
		upper := strings.ToUpper(trimmed)

		switch {
		case strings.HasPrefix(upper, "EHLO ") || strings.HasPrefix(upper, "HELO "):
			s.recordCommand("EHLO")
			writeLine("250-fake.overtcms.local")
			if s.requireAuth {
				writeLine("250-AUTH PLAIN")
			}
			writeLine("250 OK")

		case strings.HasPrefix(upper, "AUTH PLAIN"):
			s.recordCommand("AUTH")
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
			decoded, err := base64.StdEncoding.DecodeString(payload)
			if err != nil {
				writeLine("535 5.7.8 Invalid auth encoding")
				continue
			}
			// Format: \x00username\x00password
			fields := strings.Split(string(decoded), "\x00")
			if len(fields) == 3 && fields[1] == s.expectedUser && fields[2] == s.expectedPass {
				authed = true
				writeLine("235 2.7.0 Authentication successful")
			} else {
				writeLine("535 5.7.8 Authentication credentials invalid")
			}

		case upper == "NOOP":
			s.recordCommand("NOOP")
			if !authed {
				writeLine("530 5.7.0 Authentication required")
				continue
			}
			writeLine("250 OK")

		case strings.HasPrefix(upper, "MAIL FROM:"):
			s.recordCommand("MAIL")
			if !authed {
				writeLine("530 5.7.0 Authentication required")
				continue
			}
			cur = capturedMail{
				From: strings.Trim(strings.TrimSpace(trimmed[len("MAIL FROM:"):]), "<>"),
			}
			writeLine("250 OK")

		case strings.HasPrefix(upper, "RCPT TO:"):
			s.recordCommand("RCPT")
			if !authed {
				writeLine("530 5.7.0 Authentication required")
				continue
			}
			rcpt := strings.Trim(strings.TrimSpace(trimmed[len("RCPT TO:"):]), "<>")
			if s.rejectRcpt != "" && strings.EqualFold(rcpt, s.rejectRcpt) {
				writeLine("550 5.1.1 User unknown")
				continue
			}
			cur.To = append(cur.To, rcpt)
			writeLine("250 OK")

		case upper == "DATA":
			s.recordCommand("DATA")
			if !authed {
				writeLine("530 5.7.0 Authentication required")
				continue
			}
			writeLine("354 End data with <CR><LF>.<CR><LF>")
			var dataBuf strings.Builder
			for {
				dline, err := rw.ReadString('\n')
				if err != nil {
					return
				}
				if dline == ".\r\n" || dline == ".\n" {
					break
				}
				dataBuf.WriteString(dline)
			}
			cur.Data = dataBuf.String()
			s.mu.Lock()
			s.messages = append(s.messages, cur)
			s.mu.Unlock()
			writeLine("250 OK queued")

		case upper == "RSET":
			cur = capturedMail{}
			writeLine("250 OK")

		case upper == "QUIT":
			s.recordCommand("QUIT")
			writeLine("221 Bye")
			return

		default:
			writeLine(fmt.Sprintf("500 unrecognized command: %s", trimmed))
		}
	}
}

func TestSMTPUnconfiguredState(t *testing.T) {
	m := New(Config{})
	if m.Configured() {
		t.Fatal("expected Configured() to be false")
	}
	if m.IsVerified() {
		t.Fatal("expected IsVerified() to be false")
	}
	st := m.Status()
	if st.Configured || st.Verified || st.HasAuth || st.Host != "" {
		t.Fatalf("unexpected unconfigured status: %+v", st)
	}
	if err := m.Verify(context.Background(), ""); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("expected ErrNotConfigured on Verify, got %v", err)
	}
	if err := m.SendPlainText(context.Background(), "user@example.com", "Hi", "Body"); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("expected ErrNotConfigured on SendPlainText, got %v", err)
	}
}

func TestSMTPVerifyHandshakeAndTestEmail(t *testing.T) {
	srv := startFakeSMTPServer(t, true, "smtp-user", "smtp-secret-pass")
	host, port := srv.HostPort()

	m := New(Config{
		Host:     host,
		Port:     port,
		Username: "smtp-user",
		Password: "smtp-secret-pass",
		From:     "OvertCMS <noreply@overtcms.test>",
		TLSMode:  TLSModeNone,
	})

	if !m.Configured() {
		t.Fatal("expected mailer to be configured")
	}
	if m.IsVerified() {
		t.Fatal("expected mailer to start unverified")
	}
	// Sending before verify must fail fast with ErrNotVerified
	if err := m.SendPlainText(context.Background(), "alice@example.com", "Hello", "Body"); !errors.Is(err, ErrNotVerified) {
		t.Fatalf("expected ErrNotVerified before Verify, got %v", err)
	}

	// 1. Verify handshake only (EHLO + AUTH + NOOP + QUIT)
	if err := m.Verify(context.Background(), ""); err != nil {
		t.Fatalf("Verify handshake failed: %v", err)
	}
	if !m.IsVerified() {
		t.Fatal("expected mailer to be verified after Verify")
	}
	st := m.Status()
	if !st.Configured || !st.Verified || st.VerifiedAt == nil || st.LastError != "" || !st.HasAuth {
		t.Fatalf("unexpected verified status: %+v", st)
	}
	cmds := strings.Join(srv.Commands(), ",")
	for _, want := range []string{"EHLO", "AUTH", "NOOP", "QUIT"} {
		if !strings.Contains(cmds, want) {
			t.Fatalf("expected command %q in %q", want, cmds)
		}
	}
	if len(srv.Messages()) != 0 {
		t.Fatalf("expected 0 messages for handshake-only verify, got %d", len(srv.Messages()))
	}

	// 2. Verify with test email delivery
	if err := m.Verify(context.Background(), "ops@overtcms.test"); err != nil {
		t.Fatalf("Verify with test email failed: %v", err)
	}
	msgs := srv.Messages()
	if len(msgs) != 1 {
		t.Fatalf("expected 1 verification email, got %d", len(msgs))
	}
	if msgs[0].From != "noreply@overtcms.test" {
		t.Fatalf("unexpected MAIL FROM: %q", msgs[0].From)
	}
	if len(msgs[0].To) != 1 || msgs[0].To[0] != "ops@overtcms.test" {
		t.Fatalf("unexpected RCPT TO: %+v", msgs[0].To)
	}
	for _, want := range []string{
		"Subject: OvertCMS SMTP Verification\r\n",
		"Content-Type: text/plain; charset=UTF-8\r\n",
		"MIME-Version: 1.0\r\n",
		"Auto-Submitted: auto-generated\r\n",
	} {
		if !strings.Contains(msgs[0].Data, want) {
			t.Fatalf("expected header %q in verification email:\n%s", want, msgs[0].Data)
		}
	}

	// 3. SendPlainText formats RFC 5322 plain-text with CRLF line endings
	if err := m.SendPlainText(context.Background(), "bob@overtcms.test", "Welcome to OvertCMS", "Line 1\nLine 2\n"); err != nil {
		t.Fatalf("SendPlainText failed: %v", err)
	}
	msgs = srv.Messages()
	if len(msgs) != 2 {
		t.Fatalf("expected 2 total messages, got %d", len(msgs))
	}
	sent := msgs[1].Data
	if !strings.Contains(sent, "To: <bob@overtcms.test>\r\n") {
		t.Fatalf("expected formatted To header in:\n%s", sent)
	}
	if !strings.Contains(sent, "\r\n\r\nLine 1\r\nLine 2\r\n") {
		t.Fatalf("expected CRLF-normalized body in:\n%s", sent)
	}
}

func TestSMTPAuthFailureMarksUnverified(t *testing.T) {
	srv := startFakeSMTPServer(t, true, "smtp-user", "correct-password")
	host, port := srv.HostPort()

	m := New(Config{
		Host:     host,
		Port:     port,
		Username: "smtp-user",
		Password: "wrong-password",
		From:     "noreply@overtcms.test",
		TLSMode:  TLSModeNone,
	})

	err := m.Verify(context.Background(), "")
	if err == nil {
		t.Fatal("expected auth failure error, got nil")
	}
	if m.IsVerified() {
		t.Fatal("expected IsVerified() to remain false on auth failure")
	}
	st := m.Status()
	if st.Verified || st.LastError == "" {
		t.Fatalf("expected unverified status with lastError, got %+v", st)
	}
	if !strings.Contains(st.LastError, "authentication") {
		t.Fatalf("expected authentication error in lastError, got %q", st.LastError)
	}
}

func TestSMTPHeaderInjectionPrevented(t *testing.T) {
	srv := startFakeSMTPServer(t, false, "", "")
	host, port := srv.HostPort()

	m := New(Config{
		Host:    host,
		Port:    port,
		From:    "noreply@overtcms.test",
		TLSMode: TLSModeNone,
	})
	if err := m.Verify(context.Background(), ""); err != nil {
		t.Fatalf("Verify failed: %v", err)
	}

	if err := m.SendPlainText(context.Background(), "victim@example.com\r\nBcc: attacker@evil.test", "Normal", "Body"); !errors.Is(err, ErrHeaderInjection) {
		t.Fatalf("expected ErrHeaderInjection for CR/LF in To, got %v", err)
	}
	if err := m.SendPlainText(context.Background(), "victim@example.com", "Hello\r\nBcc: attacker@evil.test", "Body"); !errors.Is(err, ErrHeaderInjection) {
		t.Fatalf("expected ErrHeaderInjection for CR/LF in Subject, got %v", err)
	}
	if err := m.SendPlainText(context.Background(), "victim@example.com", "Hello\nInjected: yes", "Body"); !errors.Is(err, ErrHeaderInjection) {
		t.Fatalf("expected ErrHeaderInjection for LF in Subject, got %v", err)
	}
	if err := m.Verify(context.Background(), "bad\r\n@example.com"); !errors.Is(err, ErrInvalidEmail) {
		t.Fatalf("expected ErrInvalidEmail for CR/LF in Verify testEmail, got %v", err)
	}
	if len(srv.Messages()) != 0 {
		t.Fatalf("expected 0 messages sent on rejected header injection attempts, got %d", len(srv.Messages()))
	}
}

func TestSMTPStartTLSRequiredFailsOnPlainServer(t *testing.T) {
	srv := startFakeSMTPServer(t, false, "", "")
	host, port := srv.HostPort()

	m := New(Config{
		Host:    host,
		Port:    port,
		From:    "noreply@overtcms.test",
		TLSMode: TLSModeStartTLS,
	})
	err := m.Verify(context.Background(), "")
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("expected STARTTLS unsupported error, got %v", err)
	}
	if m.IsVerified() {
		t.Fatal("expected unverified after STARTTLS failure")
	}
}

func TestSMTPVerifyConcurrentAndBouncedRecipientKeepsRelayVerified(t *testing.T) {
	srv := startFakeSMTPServer(t, true, "smtp-user", "smtp-secret-pass")
	srv.rejectRcpt = "bounced@invalid.test"
	host, port := srv.HostPort()

	m := New(Config{
		Host:     host,
		Port:     port,
		Username: "smtp-user",
		Password: "smtp-secret-pass",
		From:     "OvertCMS <noreply@overtcms.test>",
		TLSMode:  TLSModeNone,
	})

	// Initial handshake verification succeeds.
	if err := m.Verify(context.Background(), ""); err != nil {
		t.Fatalf("Verify handshake failed: %v", err)
	}
	if !m.IsVerified() {
		t.Fatal("expected verified after handshake")
	}

	// Bounced test recipient returns error WITHOUT marking the healthy SMTP relay unverified!
	if err := m.Verify(context.Background(), "bounced@invalid.test"); err == nil {
		t.Fatal("expected error for bounced testEmail recipient")
	}
	if !m.IsVerified() {
		t.Fatal("expected already-verified SMTP relay to remain verified when only testEmail recipient bounced")
	}

	// Concurrent Verify calls are serialized cleanly without data races.
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx%2 == 0 {
				_ = m.Verify(context.Background(), "")
			} else {
				_ = m.Verify(context.Background(), "ops@overtcms.test")
			}
		}(i)
	}
	wg.Wait()
	if !m.IsVerified() {
		t.Fatal("expected mailer to remain verified after concurrent Verify calls")
	}
}

func TestMailerDialContextCancellationZeroLeaks(t *testing.T) {
	baseline := goleak.IgnoreCurrent()
	defer goleak.VerifyNone(t, baseline)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	var srvWG sync.WaitGroup
	srvWG.Add(1)
	go func() {
		defer srvWG.Done()
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		// Stall intentionally without sending SMTP banner until client closes connection.
		buf := make([]byte, 1)
		_, _ = conn.Read(buf)
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	m := New(Config{
		Host:    host,
		Port:    port,
		From:    "noreply@overtcms.test",
		TLSMode: TLSModeNone,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	start := time.Now()
	err = m.Verify(ctx, "")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected Verify to fail when stalled SMTP server exceeds ctx deadline")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("expected Verify to abort promptly on ctx cancellation, took %v", elapsed)
	}

	_ = ln.Close()
	srvWG.Wait()
}

func TestSMTPSelfHealingVerificationAndSendClearsLastError(t *testing.T) {
	// 1. Reserve an ephemeral port, then close it so initial Verify fails (boot-time relay blip).
	tmpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	host, portStr, _ := net.SplitHostPort(tmpLn.Addr().String())
	port, _ := strconv.Atoi(portStr)
	_ = tmpLn.Close()

	m := New(Config{
		Host:    host,
		Port:    port,
		From:    "noreply@overtcms.test",
		TLSMode: TLSModeNone,
	})
	m.reverifyCooldown = 30 * time.Millisecond

	if err := m.Verify(context.Background(), ""); err == nil {
		t.Fatal("expected initial Verify to fail while SMTP relay is down")
	}
	if m.IsVerified() {
		t.Fatal("expected IsVerified() == false during cooldown while relay is down")
	}
	if st := m.Status(); st.Verified || st.LastError == "" {
		t.Fatalf("expected unverified status with LastError, got %+v", st)
	}

	// 2. Start a healthy fake SMTP server on the exact same port to simulate relay recovery.
	recoveredLn, err := net.Listen("tcp", net.JoinHostPort(host, portStr))
	if err != nil {
		t.Skipf("could not rebind ephemeral port %s:%s (%v); skipping recovery rebind", host, portStr, err)
	}
	srv := &fakeSMTPServer{ln: recoveredLn}
	go srv.serve()
	t.Cleanup(func() { _ = recoveredLn.Close() })

	// Wait past the reverifyCooldown -> IsVerified() lazily re-verifies and self-heals!
	time.Sleep(50 * time.Millisecond)
	if !m.IsVerified() {
		t.Fatalf("expected IsVerified() to lazily re-verify and self-heal after relay recovery, status=%+v", m.Status())
	}
	if st := m.Status(); !st.Verified || st.LastError != "" || st.VerifiedAt == nil {
		t.Fatalf("expected clean verified status after self-heal, got %+v", st)
	}

	// 3. Even if lastError was set earlier (e.g., from a bounced test recipient), successful
	// SendPlainText keeps verified=true and clears lastError.
	m.mu.Lock()
	m.lastError = "previous transient bounce"
	m.mu.Unlock()

	if err := m.SendPlainText(context.Background(), "alice@overtcms.test", "Recovered", "Hello after recovery"); err != nil {
		t.Fatalf("SendPlainText after recovery failed: %v", err)
	}
	if st := m.Status(); !st.Verified || st.LastError != "" {
		t.Fatalf("expected SendPlainText success to mark verified=true and clear lastError, got %+v", st)
	}
	if len(srv.Messages()) != 1 {
		t.Fatalf("expected 1 delivered message, got %d", len(srv.Messages()))
	}
}

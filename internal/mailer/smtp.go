package mailer

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	TLSModeAuto     = "auto"
	TLSModeStartTLS = "starttls"
	TLSModeTLS      = "tls"
	TLSModeNone     = "none"

	defaultSMTPPort         = 587
	defaultSMTPTimeout      = 10 * time.Second
	defaultReverifyCooldown = 30 * time.Second
	defaultReverifyTimeout  = 3 * time.Second
)

var (
	// ErrNotConfigured is returned when SMTP host or sender address is not configured.
	ErrNotConfigured = errors.New("mailer: SMTP is not configured")
	// ErrNotVerified is returned when attempting to send email before live SMTP verification succeeds.
	ErrNotVerified = errors.New("mailer: SMTP is not verified")
	// ErrInvalidEmail is returned when a recipient or sender address fails RFC 5322 validation.
	ErrInvalidEmail = errors.New("mailer: invalid email address")
	// ErrHeaderInjection is returned when an email header value contains CR or LF characters.
	ErrHeaderInjection = errors.New("mailer: header value contains CR or LF")
)

// Config holds SMTP connection and sender settings.
type Config struct {
	Host     string
	Port     int
	Username string
	Password string
	From     string
	TLSMode  string
}

// Status reports strictly non-secret SMTP configuration and live verification state.
type Status struct {
	Configured bool       `json:"configured"`
	Verified   bool       `json:"verified"`
	VerifiedAt *time.Time `json:"verifiedAt,omitempty"`
	LastError  string     `json:"lastError,omitempty"`
	Host       string     `json:"host,omitempty"`
	Port       int        `json:"port,omitempty"`
	From       string     `json:"from,omitempty"`
	TLSMode    string     `json:"tlsMode,omitempty"`
	HasAuth    bool       `json:"hasAuth"`
}

// Mailer is a pure-Go, zero-dependency plain-text SMTP client with guarded verification state.
type Mailer struct {
	cfg              Config
	tlsConfig        *tls.Config
	reverifyCooldown time.Duration
	lazyProbe        func() bool

	verifyMu         sync.Mutex
	mu               sync.RWMutex
	verified         bool
	verifyAttempted  bool
	verifiedAt       *time.Time
	lastVerifyFailAt time.Time
	lastError        string
}

// New constructs a Mailer from cfg. If Host or From is empty, the mailer is unconfigured.
func New(cfg Config) *Mailer {
	normalized := Config{
		Host:     strings.TrimSpace(cfg.Host),
		Port:     cfg.Port,
		Username: strings.TrimSpace(cfg.Username),
		Password: cfg.Password,
		From:     strings.TrimSpace(cfg.From),
		TLSMode:  strings.ToLower(strings.TrimSpace(cfg.TLSMode)),
	}
	if normalized.Port <= 0 {
		normalized.Port = defaultSMTPPort
	}
	if normalized.TLSMode == "" {
		normalized.TLSMode = TLSModeAuto
	}
	m := &Mailer{
		cfg: normalized,
	}
	m.lazyProbe = func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), defaultReverifyTimeout)
		defer cancel()
		return m.tryLazyReverify(ctx)
	}
	return m
}

// Configured reports whether both SMTP host and sender address are set.
func (m *Mailer) Configured() bool {
	if m == nil {
		return false
	}
	return m.cfg.Host != "" && m.cfg.From != ""
}

// IsVerified reports whether SMTP is configured and has passed live verification.
// If a prior verification failed (for example, a boot-time SMTP relay blip) and the
// re-verification cooldown has elapsed, IsVerified lazily re-probes the relay so
// outbound email self-heals automatically without a process restart.
func (m *Mailer) IsVerified() bool {
	if !m.Configured() {
		return false
	}
	m.mu.RLock()
	verified := m.verified
	attempted := m.verifyAttempted
	lastFail := m.lastVerifyFailAt
	cooldown := m.reverifyCooldown
	m.mu.RUnlock()
	if verified {
		return true
	}
	if !attempted {
		return false
	}
	if cooldown <= 0 {
		cooldown = defaultReverifyCooldown
	}
	if !lastFail.IsZero() && time.Since(lastFail) < cooldown {
		return false
	}
	if m.lazyProbe != nil {
		return m.lazyProbe()
	}
	return false
}

func (m *Mailer) tryLazyReverify(ctx context.Context) bool {
	if !m.Configured() {
		return false
	}
	m.mu.RLock()
	verified := m.verified
	attempted := m.verifyAttempted
	lastFail := m.lastVerifyFailAt
	cooldown := m.reverifyCooldown
	m.mu.RUnlock()
	if verified {
		return true
	}
	if !attempted {
		return false
	}
	if cooldown <= 0 {
		cooldown = defaultReverifyCooldown
	}
	if !lastFail.IsZero() && time.Since(lastFail) < cooldown {
		return false
	}
	if !m.verifyMu.TryLock() {
		m.mu.RLock()
		v := m.verified
		m.mu.RUnlock()
		return v
	}
	defer m.verifyMu.Unlock()

	m.mu.RLock()
	if m.verified {
		m.mu.RUnlock()
		return true
	}
	if !m.lastVerifyFailAt.IsZero() && time.Since(m.lastVerifyFailAt) < cooldown {
		m.mu.RUnlock()
		return false
	}
	m.mu.RUnlock()

	return m.verifyLocked(ctx, nil) == nil
}

// Status returns a strictly non-secret snapshot of the mailer's configuration and verification state.
func (m *Mailer) Status() Status {
	if m == nil {
		return Status{}
	}
	configured := m.Configured()
	m.mu.RLock()
	verified := configured && m.verified
	var verifiedAt *time.Time
	if m.verifiedAt != nil {
		t := *m.verifiedAt
		verifiedAt = &t
	}
	lastErr := m.lastError
	m.mu.RUnlock()

	st := Status{
		Configured: configured,
		Verified:   verified,
		VerifiedAt: verifiedAt,
		LastError:  lastErr,
	}
	if configured {
		st.Host = m.cfg.Host
		st.Port = m.cfg.Port
		st.From = m.cfg.From
		st.TLSMode = m.cfg.TLSMode
		st.HasAuth = m.cfg.Username != ""
	}
	return st
}

// Verify connects to the configured SMTP server, negotiates TLS and optional authentication,
// and executes NOOP (and optionally sends a real plain-text test email when testEmail != "").
// Verification calls are serialized so concurrent checks cannot race on verification state.
// A recipient-specific bounce during testEmail delivery after a healthy EHLO+AUTH+NOOP does
// not un-verify an already-verified SMTP relay.
func (m *Mailer) Verify(ctx context.Context, testEmail string) error {
	if !m.Configured() {
		return ErrNotConfigured
	}

	testEmail = strings.TrimSpace(testEmail)
	var toAddr *mail.Address
	if testEmail != "" {
		var err error
		toAddr, err = parseStrictAddress(testEmail)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidEmail, err)
		}
	}

	m.verifyMu.Lock()
	defer m.verifyMu.Unlock()
	return m.verifyLocked(ctx, toAddr)
}

func (m *Mailer) verifyLocked(ctx context.Context, toAddr *mail.Address) error {
	fromAddr, err := parseStrictAddress(m.cfg.From)
	if err != nil {
		m.recordFailure(err)
		return err
	}

	opCtx, cancel := withBoundedTimeout(ctx, defaultSMTPTimeout)
	defer cancel()

	client, cleanup, err := m.dialAndAuthenticate(opCtx)
	if err != nil {
		m.recordFailure(err)
		return err
	}
	defer cleanup()

	if err := client.Noop(); err != nil {
		noopErr := fmt.Errorf("SMTP NOOP failed: %w", err)
		m.recordFailure(noopErr)
		return noopErr
	}

	if toAddr != nil {
		subject := "OvertCMS SMTP Verification"
		body := "This is a verification email from OvertCMS confirming that outbound SMTP delivery is configured and working.\n"
		if err := sendWithClient(client, fromAddr, toAddr, subject, body, time.Now().UTC()); err != nil {
			m.mu.Lock()
			m.verifyAttempted = true
			if !m.verified {
				m.lastError = err.Error()
				m.lastVerifyFailAt = time.Now().UTC()
			}
			m.mu.Unlock()
			return err
		}
	}

	_ = client.Quit()

	now := time.Now().UTC()
	m.mu.Lock()
	m.verified = true
	m.verifyAttempted = true
	m.verifiedAt = &now
	m.lastVerifyFailAt = time.Time{}
	m.lastError = ""
	m.mu.Unlock()
	return nil
}

// SendPlainText sends a strictly plain-text UTF-8 RFC 5322 email.
// It refuses to send unless SMTP has been configured and verified via Verify
// (or lazily re-verified after a transient verification failure).
func (m *Mailer) SendPlainText(ctx context.Context, to, subject, body string) error {
	if !m.Configured() {
		return ErrNotConfigured
	}
	if !m.tryLazyReverify(ctx) {
		return ErrNotVerified
	}

	if hasCRLF(m.cfg.From) || hasCRLF(to) || hasCRLF(subject) {
		return ErrHeaderInjection
	}

	fromAddr, err := parseStrictAddress(m.cfg.From)
	if err != nil {
		return fmt.Errorf("invalid configured sender address: %w", err)
	}
	toAddr, err := parseStrictAddress(to)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidEmail, err)
	}

	opCtx, cancel := withBoundedTimeout(ctx, defaultSMTPTimeout)
	defer cancel()

	client, cleanup, err := m.dialAndAuthenticate(opCtx)
	if err != nil {
		return err
	}
	defer cleanup()

	if err := sendWithClient(client, fromAddr, toAddr, subject, body, time.Now().UTC()); err != nil {
		return err
	}
	_ = client.Quit()

	now := time.Now().UTC()
	m.mu.Lock()
	m.verified = true
	m.verifyAttempted = true
	m.verifiedAt = &now
	m.lastVerifyFailAt = time.Time{}
	m.lastError = ""
	m.mu.Unlock()
	return nil
}

func (m *Mailer) recordFailure(err error) {
	m.mu.Lock()
	m.verified = false
	m.verifyAttempted = true
	m.lastVerifyFailAt = time.Now().UTC()
	m.lastError = err.Error()
	m.mu.Unlock()
}

func (m *Mailer) effectiveTLSConfig() *tls.Config {
	if m.tlsConfig != nil {
		cfg := m.tlsConfig.Clone()
		if cfg.ServerName == "" {
			cfg.ServerName = m.cfg.Host
		}
		if cfg.MinVersion == 0 {
			cfg.MinVersion = tls.VersionTLS12
		}
		return cfg
	}
	return &tls.Config{
		ServerName: m.cfg.Host,
		MinVersion: tls.VersionTLS12,
	}
}

func (m *Mailer) dialAndAuthenticate(ctx context.Context) (*smtp.Client, func(), error) {
	addr := net.JoinHostPort(m.cfg.Host, strconv.Itoa(m.cfg.Port))
	dialer := &net.Dialer{Timeout: defaultSMTPTimeout}

	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("SMTP dial %s failed: %w", addr, err)
	}

	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		deadline = time.Now().Add(defaultSMTPTimeout)
	}
	_ = rawConn.SetDeadline(deadline)

	stopCancel := context.AfterFunc(ctx, func() {
		_ = rawConn.SetDeadline(time.Now())
	})
	var closeOnce sync.Once
	cleanup := func() {
		closeOnce.Do(func() {
			stopCancel()
			_ = rawConn.Close()
		})
	}

	useImplicitTLS := m.cfg.TLSMode == TLSModeTLS || (m.cfg.TLSMode == TLSModeAuto && m.cfg.Port == 465)

	conn := rawConn
	if useImplicitTLS {
		tlsConn := tls.Client(rawConn, m.effectiveTLSConfig())
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			cleanup()
			return nil, nil, fmt.Errorf("SMTP TLS handshake failed: %w", err)
		}
		conn = tlsConn
	}

	client, err := smtp.NewClient(conn, m.cfg.Host)
	if err != nil {
		cleanup()
		return nil, nil, fmt.Errorf("SMTP client init failed: %w", err)
	}

	if err := client.Hello("localhost"); err != nil {
		_ = client.Close()
		cleanup()
		return nil, nil, fmt.Errorf("SMTP EHLO failed: %w", err)
	}

	if !useImplicitTLS {
		switch m.cfg.TLSMode {
		case TLSModeStartTLS:
			ok, _ := client.Extension("STARTTLS")
			if !ok {
				_ = client.Close()
				cleanup()
				return nil, nil, errors.New("SMTP server does not support STARTTLS")
			}
			if err := client.StartTLS(m.effectiveTLSConfig()); err != nil {
				_ = client.Close()
				cleanup()
				return nil, nil, fmt.Errorf("SMTP STARTTLS failed: %w", err)
			}
		case TLSModeAuto:
			if ok, _ := client.Extension("STARTTLS"); ok {
				if err := client.StartTLS(m.effectiveTLSConfig()); err != nil {
					_ = client.Close()
					cleanup()
					return nil, nil, fmt.Errorf("SMTP STARTTLS failed: %w", err)
				}
			} else if !isLoopbackHost(m.cfg.Host) {
				// Fail closed on non-loopback relays to prevent on-path STARTTLS stripping downgrades.
				// Use TLSModeNone explicitly only for trusted plaintext relays.
				_ = client.Close()
				cleanup()
				return nil, nil, errors.New("SMTP server does not support STARTTLS (use TLSModeNone only for trusted plaintext relays)")
			}
		case TLSModeNone:
			// Explicitly plaintext (e.g., local Mailhog/test server).
		default:
			_ = client.Close()
			cleanup()
			return nil, nil, fmt.Errorf("unsupported SMTP TLS mode %q", m.cfg.TLSMode)
		}
	}

	if m.cfg.Username != "" {
		var authImpl smtp.Auth
		if m.cfg.TLSMode == TLSModeNone || isLoopbackHost(m.cfg.Host) {
			authImpl = &plainAuthAllowInsecure{
				username: m.cfg.Username,
				password: m.cfg.Password,
				host:     m.cfg.Host,
			}
		} else {
			authImpl = smtp.PlainAuth("", m.cfg.Username, m.cfg.Password, m.cfg.Host)
		}
		if err := client.Auth(authImpl); err != nil {
			_ = client.Close()
			cleanup()
			return nil, nil, fmt.Errorf("SMTP authentication failed: %w", err)
		}
	}

	fullCleanup := func() {
		_ = client.Close()
		cleanup()
	}
	return client, fullCleanup, nil
}

func sendWithClient(client *smtp.Client, from, to *mail.Address, subject, body string, now time.Time) error {
	msg, err := formatPlainTextMessage(from, to, subject, body, now)
	if err != nil {
		return err
	}
	if err := client.Mail(from.Address); err != nil {
		return fmt.Errorf("SMTP MAIL FROM failed: %w", err)
	}
	if err := client.Rcpt(to.Address); err != nil {
		return fmt.Errorf("SMTP RCPT TO failed: %w", err)
	}
	wc, err := client.Data()
	if err != nil {
		return fmt.Errorf("SMTP DATA failed: %w", err)
	}
	if _, err := wc.Write(msg); err != nil {
		_ = wc.Close()
		return fmt.Errorf("SMTP write message failed: %w", err)
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("SMTP finalize message failed: %w", err)
	}
	return nil
}

func formatPlainTextMessage(from, to *mail.Address, subject, body string, now time.Time) ([]byte, error) {
	if from == nil || to == nil {
		return nil, ErrInvalidEmail
	}
	fromHdr := from.String()
	toHdr := to.String()
	subject = strings.TrimSpace(subject)
	if hasCRLF(fromHdr) || hasCRLF(toHdr) || hasCRLF(subject) {
		return nil, ErrHeaderInjection
	}

	encodedSubject := mime.QEncoding.Encode("utf-8", subject)
	if hasCRLF(encodedSubject) {
		return nil, ErrHeaderInjection
	}

	normalizedBody := normalizeCRLF(body)

	var sb strings.Builder
	sb.WriteString("From: ")
	sb.WriteString(fromHdr)
	sb.WriteString("\r\n")
	sb.WriteString("To: ")
	sb.WriteString(toHdr)
	sb.WriteString("\r\n")
	sb.WriteString("Subject: ")
	sb.WriteString(encodedSubject)
	sb.WriteString("\r\n")
	sb.WriteString("Date: ")
	sb.WriteString(now.UTC().Format(time.RFC1123Z))
	sb.WriteString("\r\n")
	sb.WriteString("MIME-Version: 1.0\r\n")
	sb.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	sb.WriteString("Auto-Submitted: auto-generated\r\n")
	sb.WriteString("\r\n")
	sb.WriteString(normalizedBody)
	if !strings.HasSuffix(normalizedBody, "\r\n") {
		sb.WriteString("\r\n")
	}
	return []byte(sb.String()), nil
}

func normalizeCRLF(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	return strings.ReplaceAll(s, "\n", "\r\n")
}

func hasCRLF(s string) bool {
	return strings.ContainsAny(s, "\r\n")
}

func parseStrictAddress(raw string) (*mail.Address, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("email address is required")
	}
	if hasCRLF(trimmed) {
		return nil, ErrHeaderInjection
	}
	addr, err := mail.ParseAddress(trimmed)
	if err != nil {
		return nil, err
	}
	if addr == nil || strings.TrimSpace(addr.Address) == "" || !strings.Contains(addr.Address, "@") {
		return nil, fmt.Errorf("invalid email address %q", raw)
	}
	if hasCRLF(addr.Name) || hasCRLF(addr.Address) {
		return nil, ErrHeaderInjection
	}
	return addr, nil
}

func withBoundedTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= d {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, d)
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" || h == "127.0.0.1" || h == "::1" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

// plainAuthAllowInsecure implements SMTP PLAIN authentication when TLSMode == "none"
// or the target host is loopback. Strict TLS modes on non-loopback hosts always use smtp.PlainAuth.
type plainAuthAllowInsecure struct {
	username string
	password string
	host     string
}

func (a *plainAuthAllowInsecure) Start(server *smtp.ServerInfo) (string, []byte, error) {
	if server.Name != a.host {
		return "", nil, errors.New("wrong host name")
	}
	resp := []byte("\x00" + a.username + "\x00" + a.password)
	return "PLAIN", resp, nil
}

func (a *plainAuthAllowInsecure) Next(fromServer []byte, more bool) ([]byte, error) {
	if more {
		return nil, errors.New("unexpected server challenge")
	}
	return nil, nil
}

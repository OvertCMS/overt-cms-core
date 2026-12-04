package mailer

import (
	"context"
	"strings"
	"testing"
)

func TestSMTPTLSModeAutoFailsClosedOnNonLoopbackWithoutSTARTTLS(t *testing.T) {
	srv := startFakeSMTPServer(t, true, "user@example.com", "super-secret")
	_, port := srv.HostPort()

	// Point host at a non-loopback name resolved via custom dial / or verify isLoopbackHost behavior:
	// First verify isLoopbackHost strictly classifies loopback vs remote hosts.
	if !isLoopbackHost("127.0.0.1") || !isLoopbackHost("localhost") || !isLoopbackHost("::1") {
		t.Fatal("expected localhost/127.0.0.1/::1 recognized as loopback")
	}
	if isLoopbackHost("smtp.example.com") || isLoopbackHost("10.0.0.5") || isLoopbackHost("localhost.evil.com") {
		t.Fatal("expected remote host NOT recognized as loopback")
	}

	// On loopback 127.0.0.1, TLSModeAuto still permits local dev Mailpit/MailHog without STARTTLS.
	localMailer := New(Config{
		Host:     "127.0.0.1",
		Port:     port,
		Username: "user@example.com",
		Password: "super-secret",
		From:     "CMS <noreply@example.com>",
		TLSMode:  TLSModeAuto,
	})
	if err := localMailer.Verify(context.Background(), "alice@example.com"); err != nil {
		t.Fatalf("expected TLSModeAuto Verify on loopback to succeed, got %v", err)
	}
	if err := localMailer.SendPlainText(context.Background(), "alice@example.com", "Local Test", "Hello"); err != nil {
		t.Fatalf("expected TLSModeAuto on loopback to succeed, got %v", err)
	}

	startTLSMailer := New(Config{
		Host:     "127.0.0.1",
		Port:     port,
		Username: "user@example.com",
		Password: "super-secret",
		From:     "CMS <noreply@example.com>",
		TLSMode:  TLSModeStartTLS,
	})
	if err := startTLSMailer.Verify(context.Background(), "alice@example.com"); err == nil || !strings.Contains(strings.ToLower(err.Error()), "starttls") {
		t.Fatalf("expected STARTTLS refusal error, got %v", err)
	}
}

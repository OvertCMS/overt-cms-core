package server_test

import (
	"bytes"
	"context"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/server"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func startServerCapturingLogs(t *testing.T, modifyCfg func(*config.Config)) string {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "authwarn.db")
	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	cfg := config.Default()
	cfg.DBDSN = dbPath
	cfg.Bind = "127.0.0.1:0"
	cfg.SecretKey = "test-secret-key-auth-disabled-warning-0123456789"
	modifyCfg(&cfg)

	logs := &syncBuffer{}
	logger := slog.New(slog.NewJSONHandler(logs, nil))
	eng := core.NewEngine(st, cfg, logger)
	t.Cleanup(func() { _ = eng.Close() })
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	srv, err := server.New(eng, cfg, logger)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	shutdownCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	return logs.String()
}

func TestServerLogsLoudWarningWhenAuthDisabled(t *testing.T) {
	out := startServerCapturingLogs(t, func(c *config.Config) { c.AuthRequired = false })
	if !strings.Contains(out, `"msg":"AUTHENTICATION_DISABLED"`) {
		t.Fatalf("expected AUTHENTICATION_DISABLED log line, got:\n%s", out)
	}
	if !strings.Contains(out, `"level":"ERROR"`) {
		t.Fatalf("expected warning at ERROR level, got:\n%s", out)
	}
}

func TestServerDoesNotWarnWhenAuthRequired(t *testing.T) {
	out := startServerCapturingLogs(t, func(c *config.Config) { c.AuthRequired = true })
	if strings.Contains(out, "AUTHENTICATION_DISABLED") {
		t.Fatalf("did not expect auth-disabled warning when auth is required, got:\n%s", out)
	}
}

func TestServerDoesNotWarnForDeliveryOnlyListener(t *testing.T) {
	out := startServerCapturingLogs(t, func(c *config.Config) {
		c.AuthRequired = false
		c.Planes = []string{config.PlaneDelivery}
	})
	if strings.Contains(out, "AUTHENTICATION_DISABLED") {
		t.Fatalf("did not expect auth-disabled warning for a delivery-only server, got:\n%s", out)
	}
}

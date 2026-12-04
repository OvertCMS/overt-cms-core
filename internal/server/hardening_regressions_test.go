package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/admin"
	"github.com/OvertCMS/overt-cms-core/internal/plane/delivery"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func TestServerListenersConfigureReadTimeout(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "readtimeout.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	cfg := config.Default()
	cfg.DBDSN = filepath.Join(t.TempDir(), "ignored.db")
	cfg.Planes = []string{config.PlaneDelivery, config.PlaneAgent, config.PlaneAdmin}
	cfg.Bind = "127.0.0.1:0"
	cfg.SecretKey = strings.Repeat("s", 32)
	cfg.CookieSecure = false

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng, err := core.NewEngineWithError(st, cfg, logger)
	if err != nil {
		t.Fatalf("NewEngineWithError: %v", err)
	}
	defer func() { _ = eng.Close() }()
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("BootstrapDefaultSite: %v", err)
	}

	srv, err := New(eng, cfg, logger)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("server.Start: %v", err)
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	srv.mu.Lock()
	listeners := append([]*runningListener(nil), srv.listeners...)
	srv.mu.Unlock()
	if len(listeners) == 0 {
		t.Fatal("expected at least one running HTTP listener")
	}
	for _, rl := range listeners {
		if rl.server.ReadTimeout <= 0 {
			t.Fatalf("listener %q missing http.Server.ReadTimeout (vulnerable to slow-body DoS)", rl.name)
		}
		if rl.server.ReadHeaderTimeout <= 0 {
			t.Fatalf("listener %q missing http.Server.ReadHeaderTimeout", rl.name)
		}
	}
}

func TestRestrictedAdminBlockedFromSiteWideAndAuditRoutes(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "restricted-admin.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	cfg := config.Default()
	cfg.SecretKey = strings.Repeat("r", 32)
	cfg.SetupToken = strings.Repeat("t", 32)
	cfg.CookieSecure = false

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng, err := core.NewEngineWithError(st, cfg, logger)
	if err != nil {
		t.Fatalf("NewEngineWithError: %v", err)
	}
	defer func() { _ = eng.Close() }()
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("BootstrapDefaultSite: %v", err)
	}

	ownerRes, err := eng.SetupInitialOwner(ctx, core.SetupOwnerInput{
		SetupToken:  cfg.SetupToken,
		Email:       "owner@example.com",
		Password:    "StrongPass#1234",
		DisplayName: "Owner",
	})
	if err != nil {
		t.Fatalf("SetupInitialOwner: %v", err)
	}
	ownerActor := domain.Actor{Kind: domain.ActorKindUser, ID: ownerRes.User.ID, Name: ownerRes.User.DisplayName}
	inv, err := eng.CreateInvitation(ctx, ownerActor, core.CreateInvitationInput{
		Email:            "restricted-admin@example.com",
		Role:             auth.RoleAdmin,
		AllowedPostTypes: []string{"posts"},
	})
	if err != nil {
		t.Fatalf("CreateInvitation: %v", err)
	}
	adminRes, err := eng.AcceptInvitation(ctx, core.AcceptInvitationInput{
		Token:       inv.InviteToken,
		Password:    "StrongPass#5678",
		DisplayName: "Restricted Admin",
	})
	if err != nil {
		t.Fatalf("AcceptInvitation: %v", err)
	}

	router := admin.NewRouter(eng, logger)

	cases := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPatch, "/admin-api/v1/sites/default", map[string]any{"baseUrl": "https://evil.example"}},
		{http.MethodPatch, "/admin-api/v1/sites/default/visibility", map[string]any{"seo": map[string]any{"allowIndexing": false}}},
		{http.MethodPost, "/admin-api/v1/sites/default/agent-writes/pause", nil},
		{http.MethodPost, "/admin-api/v1/sites/default/agent-writes/resume", nil},
		{http.MethodGet, "/admin-api/v1/audit-logs", nil},
		{http.MethodGet, "/admin-api/v1/audit-logs/export", nil},
	}

	for _, tc := range cases {
		var body io.Reader
		if tc.body != nil {
			b, _ := json.Marshal(tc.body)
			body = bytes.NewReader(b)
		}
		req := httptest.NewRequest(tc.method, tc.path, body)
		req.Header.Set("Authorization", "Bearer "+adminRes.AccessToken)
		if tc.body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s with restricted admin: expected 403, got %d (%s)", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
}

func TestDeliveryResponsesEmitVarySiteHeader(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "vary-site.db"))
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	cfg := config.Default()
	cfg.SecretKey = strings.Repeat("v", 32)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng, err := core.NewEngineWithError(st, cfg, logger)
	if err != nil {
		t.Fatalf("NewEngineWithError: %v", err)
	}
	defer func() { _ = eng.Close() }()
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("BootstrapDefaultSite: %v", err)
	}

	router := delivery.NewRouter(eng, logger)
	for _, path := range []string{
		"/delivery/v1/site",
		"/delivery/v1/robots.txt",
		"/delivery/v1/llms.txt",
		"/delivery/v1/redirects",
	} {
		// Check both initial MISS and subsequent HIT!
		for attempt := 0; attempt < 2; attempt++ {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.Header.Set(httpx.HeaderSiteSlug, "default")
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s (attempt %d): expected 200, got %d (%s)", path, attempt, rec.Code, rec.Body.String())
			}
			vary := rec.Header().Get("Vary")
			if !strings.Contains(strings.ToLower(vary), strings.ToLower(httpx.HeaderSiteSlug)) {
				t.Fatalf("GET %s (attempt %d): expected Vary header to include %s, got %q", path, attempt, httpx.HeaderSiteSlug, vary)
			}
		}
	}
}

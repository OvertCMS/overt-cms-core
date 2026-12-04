package httpx_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

// permissionHelpers runs every principal-dependent permission helper against r and returns
// one error per helper, keyed by name.
func permissionHelpers(r *http.Request) map[string]error {
	return map[string]error{
		"CheckAgentScope":      httpx.CheckAgentScope(r, auth.ScopeEntriesWrite),
		"CheckAgentPostType":   httpx.CheckAgentPostType(r, "posts", "write"),
		"CheckAdminCapability": httpx.CheckAdminCapability(r, auth.CapSiteManage),
		"CheckAdminPostType":   httpx.CheckAdminPostType(r, "posts"),
	}
}

func newFailClosedEngine(t *testing.T, mutate func(*config.Config)) *core.Engine {
	t.Helper()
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
	cfg.SecretKey = "test-secret-key-httpx-fail-closed-0123456789abcdef"
	if mutate != nil {
		mutate(&cfg)
	}
	engine := core.NewEngine(st, cfg, nil)
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	return engine
}

func TestPermissionHelpersFailClosedWithoutPrincipal(t *testing.T) {
	// A request that never passed through plane auth middleware (e.g. a protected route
	// accidentally mounted outside the authenticated group) must be refused, not allowed.
	req := httptest.NewRequest(http.MethodPost, "/agent/v1/collections/posts/entries", nil)
	for name, err := range permissionHelpers(req) {
		if err == nil {
			t.Fatalf("%s: expected refusal without principal, got nil", name)
		}
		var apiErr *domain.APIError
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnauthorized || apiErr.Code != "unauthorized" {
			t.Fatalf("%s: expected 401 unauthorized, got %#v", name, err)
		}
	}

	engine := newFailClosedEngine(t, nil)
	if _, err := httpx.CheckAdminCanEditEntry(req, engine, engine.DefaultSiteSlug(), "posts", "anything", ""); err == nil {
		t.Fatal("CheckAdminCanEditEntry: expected refusal without principal, got nil")
	}
}

func TestPermissionHelpersAllowAnonymousOnlyWhenMiddlewareAdmits(t *testing.T) {
	cases := []struct {
		name       string
		mutate     func(*config.Config)
		middleware func(*core.Engine) func(http.Handler) http.Handler
		path       string
		wantAllow  bool
	}{
		{
			name:       "agent plane with auth disabled admits anonymous",
			mutate:     func(c *config.Config) { c.AuthRequired = false },
			middleware: httpx.RequireAgentAPIKey,
			path:       "/agent/v1/collections/posts/entries",
			wantAllow:  true,
		},
		{
			name:       "admin plane with auth disabled admits anonymous",
			mutate:     func(c *config.Config) { c.AuthRequired = false },
			middleware: httpx.RequireAdminUser,
			path:       "/admin-api/v1/sites/default/collections/posts/entries",
			wantAllow:  true,
		},
		{
			name:       "public delivery admits anonymous readers",
			mutate:     func(c *config.Config) { c.DeliveryRequireAPIKey = false },
			middleware: httpx.OptionalDeliveryAPIKey,
			path:       "/delivery/v1/posts",
			wantAllow:  true,
		},
		{
			name:       "agent plane with auth required rejects before handler",
			mutate:     func(c *config.Config) { c.AuthRequired = true },
			middleware: httpx.RequireAgentAPIKey,
			path:       "/agent/v1/collections/posts/entries",
			wantAllow:  false,
		},
		{
			name:       "admin plane with auth required rejects before handler",
			mutate:     func(c *config.Config) { c.AuthRequired = true },
			middleware: httpx.RequireAdminUser,
			path:       "/admin-api/v1/sites/default/collections/posts/entries",
			wantAllow:  false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			engine := newFailClosedEngine(t, tc.mutate)
			reached := false
			var helperErrs map[string]error
			h := tc.middleware(engine)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached = true
				helperErrs = permissionHelpers(r)
				w.WriteHeader(http.StatusOK)
			}))
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))

			if !tc.wantAllow {
				if reached || rec.Code != http.StatusUnauthorized {
					t.Fatalf("expected 401 before handler, got code=%d reached=%v", rec.Code, reached)
				}
				return
			}
			if !reached {
				t.Fatalf("expected handler to be reached, got %d: %s", rec.Code, rec.Body.String())
			}
			for name, err := range helperErrs {
				if err != nil {
					t.Fatalf("%s: expected anonymous access to be allowed, got %v", name, err)
				}
			}
		})
	}
}

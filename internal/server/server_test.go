package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/media"
	"github.com/OvertCMS/overt-cms-core/internal/plane/agent"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
	"github.com/OvertCMS/overt-cms-core/internal/server"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func setupTestServer(t *testing.T, modifyCfg func(*config.Config)) (*server.Server, *core.Engine) {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "server.db")

	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	cfg := config.Default()
	cfg.SetupToken = "test-only-owner-setup-token-0123456789"
	cfg.DBDSN = dbPath
	cfg.AuthRequired = false
	if modifyCfg != nil {
		modifyCfg(&cfg)
	}

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	engine := core.NewEngine(st, cfg, logger)
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap default site: %v", err)
	}

	srv, err := server.New(engine, cfg, logger)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("start server: %v", err)
	}
	t.Cleanup(func() {
		http.DefaultClient.CloseIdleConnections()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			t.Errorf("shutdown server: %v", err)
		}
	})

	return srv, engine
}

func doReq(t *testing.T, method, url string, body any) (*http.Response, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request %s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, data
}

func assertCanonicalError(t *testing.T, resp *http.Response, body []byte, wantStatus int) domain.ErrorEnvelope {
	t.Helper()
	if resp.StatusCode != wantStatus {
		t.Fatalf("expected status %d, got %d (body: %s)", wantStatus, resp.StatusCode, string(body))
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Fatalf("expected json content-type, got %q", ct)
	}
	if resp.Header.Get(httpx.HeaderRequestID) == "" {
		t.Fatal("expected X-Request-ID response header")
	}
	var env domain.ErrorEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatalf("unmarshal error envelope: %v (body: %s)", err, string(body))
	}
	if env.Error == nil {
		t.Fatalf("expected non-nil error object in envelope: %s", string(body))
	}
	if wantStatus >= 400 && wantStatus < 500 && env.Error.Applied {
		t.Fatalf("expected applied:false for 4xx response, got %s", string(body))
	}
	return env
}

func TestThreePlaneSplitIsolation(t *testing.T) {
	srv, _ := setupTestServer(t, func(cfg *config.Config) {
		cfg.Planes = []string{config.PlaneDelivery, config.PlaneAgent, config.PlaneAdmin, config.PlaneWorker}
		cfg.DeliveryBind = "127.0.0.1:0"
		cfg.AgentBind = "127.0.0.1:0"
		cfg.AdminBind = "127.0.0.1:0"
	})

	deliveryBase := "http://" + srv.Addr("delivery")
	agentBase := "http://" + srv.Addr("agent")
	adminBase := "http://" + srv.Addr("admin")

	if srv.Addr("delivery") == "" || srv.Addr("agent") == "" || srv.Addr("admin") == "" {
		t.Fatalf("expected all 3 split listeners bound, got %+v", srv.Addrs())
	}
	if srv.Addr("combined") != "" {
		t.Fatalf("expected no combined listener in full 3-plane split mode, got %q", srv.Addr("combined"))
	}

	// --- 1. Delivery Plane Isolation ---
	t.Run("DeliveryPlane", func(t *testing.T) {
		resp, body := doReq(t, http.MethodGet, deliveryBase+"/healthz", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("delivery /healthz expected 200, got %d: %s", resp.StatusCode, body)
		}
		resp, body = doReq(t, http.MethodGet, deliveryBase+"/readyz", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("delivery /readyz expected 200, got %d: %s", resp.StatusCode, body)
		}

		resp, body = doReq(t, http.MethodGet, deliveryBase+"/delivery/v1/site", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("delivery /delivery/v1/site expected 200, got %d: %s", resp.StatusCode, body)
		}
		var siteMap map[string]any
		if err := json.Unmarshal(body, &siteMap); err != nil {
			t.Fatalf("unmarshal delivery site: %v", err)
		}
		for _, forbidden := range []string{"id", "organizationId", "instruction", "agentWritesPaused"} {
			if _, exists := siteMap[forbidden]; exists {
				t.Fatalf("delivery site leaked forbidden field %q: %s", forbidden, body)
			}
		}
		for _, required := range []string{"slug", "name", "baseUrl", "defaultLocale", "locales"} {
			if _, exists := siteMap[required]; !exists {
				t.Fatalf("delivery site missing required field %q: %s", required, body)
			}
		}

		// Cross-plane routes MUST return 404.
		for _, path := range []string{
			"/admin-api/v1/sites",
			"/admin-api/v1/sites/default",
			"/agent/v1/health",
			"/.well-known/agent-cms.json",
		} {
			resp, body := doReq(t, http.MethodGet, deliveryBase+path, nil)
			assertCanonicalError(t, resp, body, http.StatusNotFound)
		}

		// Write methods on delivery site MUST return 405 (or 404).
		for _, method := range []string{http.MethodPost, http.MethodPatch, http.MethodDelete} {
			resp, body := doReq(t, method, deliveryBase+"/delivery/v1/site", map[string]any{"name": "hack"})
			if resp.StatusCode != http.StatusMethodNotAllowed && resp.StatusCode != http.StatusNotFound {
				t.Fatalf("expected 405 or 404 for %s /delivery/v1/site, got %d", method, resp.StatusCode)
			}
			assertCanonicalError(t, resp, body, resp.StatusCode)
		}
	})

	// --- 2. Agent Plane Isolation ---
	t.Run("AgentPlane", func(t *testing.T) {
		resp, body := doReq(t, http.MethodGet, agentBase+"/.well-known/agent-cms.json", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("agent discovery expected 200, got %d: %s", resp.StatusCode, body)
		}
		var disc map[string]any
		if err := json.Unmarshal(body, &disc); err != nil {
			t.Fatalf("unmarshal discovery: %v", err)
		}
		for _, key := range []string{"protocolVersion", "capabilities", "endpoints", "schemaFingerprint"} {
			if _, ok := disc[key]; !ok {
				t.Fatalf("discovery missing key %q: %s", key, body)
			}
		}

		resp, body = doReq(t, http.MethodGet, agentBase+"/agent/v1/health", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("agent health expected 200, got %d: %s", resp.StatusCode, body)
		}
		var health map[string]any
		if err := json.Unmarshal(body, &health); err != nil {
			t.Fatalf("unmarshal agent health: %v", err)
		}
		if paused, ok := health["agentWritesPaused"].(bool); !ok || paused {
			t.Fatalf("expected agentWritesPaused=false, got %v", health["agentWritesPaused"])
		}

		// Cross-plane routes MUST return 404.
		for _, path := range []string{"/admin-api/v1/sites", "/delivery/v1/site"} {
			resp, body := doReq(t, http.MethodGet, agentBase+path, nil)
			assertCanonicalError(t, resp, body, http.StatusNotFound)
		}
	})

	// --- 3. Admin Plane Isolation & Mutations ---
	t.Run("AdminPlane", func(t *testing.T) {
		resp, body := doReq(t, http.MethodGet, adminBase+"/admin-api/v1/sites", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("admin list sites expected 200, got %d: %s", resp.StatusCode, body)
		}

		resp, body = doReq(t, http.MethodGet, adminBase+"/admin-api/v1/sites/default", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("admin get default site expected 200, got %d: %s", resp.StatusCode, body)
		}

		// Validation error on instruction > 8000 runes and invalid timezone.
		resp, body = doReq(t, http.MethodPatch, adminBase+"/admin-api/v1/sites/default", map[string]any{
			"instruction": strings.Repeat("z", 8001),
			"timezone":    "Mars/Phobos",
		})
		env := assertCanonicalError(t, resp, body, http.StatusUnprocessableEntity)
		if len(env.Error.Issues) != 2 {
			t.Fatalf("expected 2 validation issues, got %d: %+v", len(env.Error.Issues), env.Error.Issues)
		}

		// Valid PATCH updates site settings and propagates to Agent & Delivery cleanly.
		resp, body = doReq(t, http.MethodPatch, adminBase+"/admin-api/v1/sites/default", map[string]any{
			"name":              "Global Newsroom",
			"baseUrl":           "https://newsroom.example.com",
			"timezone":          "America/New_York",
			"locales":           []string{"en", "es"},
			"defaultLocale":     "en",
			"instruction":       "Follow AP style strictly.",
			"agentWritesPaused": true,
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("admin patch site expected 200, got %d: %s", resp.StatusCode, body)
		}

		// Verify Agent plane sees agentWritesPaused=true.
		resp, body = doReq(t, http.MethodGet, agentBase+"/agent/v1/health", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("agent health after patch expected 200, got %d", resp.StatusCode)
		}
		var agentHealth map[string]any
		_ = json.Unmarshal(body, &agentHealth)
		if agentHealth["agentWritesPaused"] != true {
			t.Fatalf("expected agentWritesPaused=true after admin patch, got %v", agentHealth["agentWritesPaused"])
		}

		// Verify Delivery plane reflects updated name/locales and STILL hides instruction/agentWritesPaused.
		resp, body = doReq(t, http.MethodGet, deliveryBase+"/delivery/v1/site", nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("delivery site after patch expected 200, got %d", resp.StatusCode)
		}
		var delSite map[string]any
		_ = json.Unmarshal(body, &delSite)
		if delSite["name"] != "Global Newsroom" {
			t.Fatalf("expected delivery name 'Global Newsroom', got %v", delSite["name"])
		}
		if _, leaked := delSite["instruction"]; leaked {
			t.Fatal("delivery plane leaked instruction after patch")
		}
		if _, leaked := delSite["agentWritesPaused"]; leaked {
			t.Fatal("delivery plane leaked agentWritesPaused after patch")
		}

		// Cross-plane routes MUST return 404 on Admin listener.
		for _, path := range []string{"/delivery/v1/site", "/.well-known/agent-cms.json", "/agent/v1/health"} {
			resp, body := doReq(t, http.MethodGet, adminBase+path, nil)
			assertCanonicalError(t, resp, body, http.StatusNotFound)
		}
	})
}

func TestCombinedModeDeliveryOnly(t *testing.T) {
	srv, _ := setupTestServer(t, func(cfg *config.Config) {
		cfg.Planes = []string{config.PlaneDelivery}
		cfg.Bind = "127.0.0.1:0"
	})

	base := "http://" + srv.Addr("combined")
	if srv.Addr("combined") == "" {
		t.Fatal("expected combined listener to be bound")
	}

	resp, body := doReq(t, http.MethodGet, base+"/delivery/v1/site", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /delivery/v1/site, got %d: %s", resp.StatusCode, body)
	}

	for _, path := range []string{
		"/admin-api/v1/sites",
		"/agent/v1/health",
		"/.well-known/agent-cms.json",
	} {
		resp, body := doReq(t, http.MethodGet, base+path, nil)
		assertCanonicalError(t, resp, body, http.StatusNotFound)
	}
}

func TestCombinedModeAllPlanes(t *testing.T) {
	srv, _ := setupTestServer(t, func(cfg *config.Config) {
		cfg.Planes = []string{config.PlaneDelivery, config.PlaneAgent, config.PlaneAdmin, config.PlaneWorker}
		cfg.Bind = "127.0.0.1:0"
	})

	base := "http://" + srv.Addr("combined")
	for _, path := range []string{
		"/healthz",
		"/readyz",
		"/delivery/v1/site",
		"/.well-known/agent-cms.json",
		"/agent/v1/health",
		"/admin-api/v1/sites",
	} {
		resp, body := doReq(t, http.MethodGet, base+path, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on %s in combined mode, got %d: %s", path, resp.StatusCode, body)
		}
	}
}

func TestPanicRecoveryAndRequestID(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	r := httpx.NewBaseRouter("test", logger)
	r.Get("/boom", func(w http.ResponseWriter, r *http.Request) {
		panic("simulated handler panic")
	})

	req := httptest.NewRequest(http.MethodGet, "/boom", nil)
	req.Header.Set(httpx.HeaderRequestID, "req-test-123")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 on panic, got %d", rec.Code)
	}
	if got := rec.Header().Get(httpx.HeaderRequestID); got != "req-test-123" {
		t.Fatalf("expected echoed X-Request-ID req-test-123, got %q", got)
	}
	var env domain.ErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal panic response: %v", err)
	}
	if env.Error == nil || env.Error.Code != "internal_error" || env.Error.Applied {
		t.Fatalf("unexpected panic error envelope: %+v", env.Error)
	}
}

func TestSchemaLifecycleAndPlaneIsolation(t *testing.T) {
	srv, _ := setupTestServer(t, func(cfg *config.Config) {
		cfg.Planes = []string{config.PlaneDelivery, config.PlaneAgent, config.PlaneAdmin, config.PlaneWorker}
		cfg.DeliveryBind = "127.0.0.1:0"
		cfg.AgentBind = "127.0.0.1:0"
		cfg.AdminBind = "127.0.0.1:0"
	})

	deliveryBase := "http://" + srv.Addr("delivery")
	agentBase := "http://" + srv.Addr("agent")
	adminBase := "http://" + srv.Addr("admin")

	// 1. Update site instruction on Admin Plane.
	resp, body := doReq(t, http.MethodPatch, adminBase+"/admin-api/v1/sites/default", map[string]any{
		"instruction": "Write clear, verified journalism.",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("patch site expected 200, got %d: %s", resp.StatusCode, body)
	}

	// 2. Create reusable Component "callout" via Admin Plane.
	resp, body = doReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/components", map[string]any{
		"slug":        "callout",
		"label":       "Callout",
		"instruction": "Use for key executive takeaways.",
		"fields": []map[string]any{
			{"key": "heading", "label": "Heading", "type": "string", "required": true, "instruction": "Short callout title."},
			{"key": "text", "label": "Text", "type": "text", "required": true, "instruction": "Callout body."},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create component expected 201, got %d: %s", resp.StatusCode, body)
	}

	// 3. Create "author" and "article" PostTypes via Admin Plane.
	resp, body = doReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/post-types", map[string]any{
		"slug":         "author",
		"singularName": "Author",
		"pluralName":   "Authors",
		"instruction":  "Staff and guest writers.",
		"displayField": "name",
		"fields": []map[string]any{
			{"key": "name", "label": "Name", "type": "string", "required": true, "instruction": "Full byline name."},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create author expected 201, got %d: %s", resp.StatusCode, body)
	}

	resp, body = doReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/post-types", map[string]any{
		"slug":            "article",
		"singularName":    "Article",
		"pluralName":      "Articles",
		"instruction":     "Newsroom stories.",
		"displayField":    "title",
		"slugSourceField": "title",
		"fields": []map[string]any{
			{"key": "title", "label": "Title", "type": "string", "required": true, "instruction": "Punchy headline.", "constraints": map[string]any{"maxLength": 120}},
			{"key": "slug", "label": "Slug", "type": "slug", "required": true, "unique": true, "instruction": "URL slug."},
			{"key": "author", "label": "Author", "type": "reference", "required": true, "instruction": "Primary writer.", "constraints": map[string]any{"targets": []string{"author"}}},
			{"key": "body", "label": "Body", "type": "rich_html", "instruction": "Article HTML.", "constraints": map[string]any{"allowedComponents": []string{"callout"}}},
			{"key": "calloutBox", "label": "Callout Box", "type": "object", "instruction": "Optional summary box.", "constraints": map[string]any{"componentRef": "callout"}},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create article expected 201, got %d: %s", resp.StatusCode, body)
	}

	// 4. Verify Admin GET /schema returns full contract + 100% instruction coverage.
	resp, body = doReq(t, http.MethodGet, adminBase+"/admin-api/v1/sites/default/schema", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin schema expected 200, got %d: %s", resp.StatusCode, body)
	}
	var adminSchema core.SiteSchemaContract
	if err := json.Unmarshal(body, &adminSchema); err != nil {
		t.Fatalf("unmarshal admin schema: %v", err)
	}
	if adminSchema.InstructionCoverage.CoveragePercent != 100 || len(adminSchema.InstructionCoverage.MissingPaths) != 0 {
		t.Fatalf("expected 100%% instruction coverage, got %+v", adminSchema.InstructionCoverage)
	}

	// 5. Verify Agent /.well-known/agent-cms.json advertises endpoints.schema = "/agent/v1/schema" and updated fingerprint.
	resp, body = doReq(t, http.MethodGet, agentBase+"/.well-known/agent-cms.json", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("agent discovery expected 200, got %d: %s", resp.StatusCode, body)
	}
	var disc map[string]any
	_ = json.Unmarshal(body, &disc)
	endpoints, _ := disc["endpoints"].(map[string]any)
	if endpoints["schema"] != "/agent/v1/schema" {
		t.Fatalf("expected discovery endpoints.schema=/agent/v1/schema, got %+v", endpoints)
	}
	if disc["schemaFingerprint"] != adminSchema.SchemaFingerprint {
		t.Fatalf("expected discovery schemaFingerprint %q to match admin schema %q", disc["schemaFingerprint"], adminSchema.SchemaFingerprint)
	}

	// 6. Verify Agent GET /agent/v1/schema reflects instructions, searchEndpoint on reference fields, and updated schemaFingerprint.
	resp, body = doReq(t, http.MethodGet, agentBase+"/agent/v1/schema", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("agent schema expected 200, got %d: %s", resp.StatusCode, body)
	}
	var agentSchema core.SiteSchemaContract
	if err := json.Unmarshal(body, &agentSchema); err != nil {
		t.Fatalf("unmarshal agent schema: %v", err)
	}
	if agentSchema.Site.Instruction != "Write clear, verified journalism." {
		t.Fatalf("expected site instruction in agent schema, got %q", agentSchema.Site.Instruction)
	}
	if agentSchema.SchemaFingerprint != adminSchema.SchemaFingerprint {
		t.Fatalf("agent schemaFingerprint mismatch: got %q want %q", agentSchema.SchemaFingerprint, adminSchema.SchemaFingerprint)
	}

	var foundSearchEndpoint string
	for _, pt := range agentSchema.PostTypes {
		if pt.Slug == "article" {
			for _, f := range pt.Fields {
				if f.Key == "author" {
					foundSearchEndpoint = f.SearchEndpoint
				}
			}
		}
	}
	if foundSearchEndpoint != "/agent/v1/collections/article/fields/author/options" {
		t.Fatalf("expected reference searchEndpoint '/agent/v1/collections/article/fields/author/options', got %q", foundSearchEndpoint)
	}

	// 7. Verify Agent GET /agent/v1/schema/article returns article + referenced component "callout" + searchEndpoint.
	resp, body = doReq(t, http.MethodGet, agentBase+"/agent/v1/schema/article", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("agent schema/article expected 200, got %d: %s", resp.StatusCode, body)
	}
	var ptSchema core.PostTypeSchemaContract
	if err := json.Unmarshal(body, &ptSchema); err != nil {
		t.Fatalf("unmarshal post type schema: %v", err)
	}
	if ptSchema.PostType.Slug != "article" || len(ptSchema.Components) != 1 || ptSchema.Components[0].Slug != "callout" {
		t.Fatalf("unexpected single post-type schema: %+v", ptSchema)
	}

	// 8. Breaking PATCH on Admin Plane requires confirmBreakingChange: true.
	resp, body = doReq(t, http.MethodPatch, adminBase+"/admin-api/v1/sites/default/post-types/article", map[string]any{
		"fields": []map[string]any{
			{"key": "title", "label": "Title", "type": "string", "required": true, "constraints": map[string]any{"maxLength": 50}},
		},
	})
	env := assertCanonicalError(t, resp, body, http.StatusConflict)
	if env.Error.Code != "breaking_schema_change_confirmation_required" {
		t.Fatalf("expected breaking_schema_change_confirmation_required, got %+v", env.Error)
	}

	// Confirm breaking change succeeds and creates schema version 2.
	resp, body = doReq(t, http.MethodPatch, adminBase+"/admin-api/v1/sites/default/post-types/article", map[string]any{
		"confirmBreakingChange": true,
		"fields": []map[string]any{
			{"key": "title", "label": "Title", "type": "string", "required": true, "constraints": map[string]any{"maxLength": 50}},
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("confirmed breaking patch expected 200, got %d: %s", resp.StatusCode, body)
	}

	resp, body = doReq(t, http.MethodGet, adminBase+"/admin-api/v1/sites/default/post-types/article/schema-versions", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list schema versions expected 200, got %d: %s", resp.StatusCode, body)
	}
	var versionsResp struct {
		SchemaVersions []map[string]any `json:"schemaVersions"`
	}
	if err := json.Unmarshal(body, &versionsResp); err != nil || len(versionsResp.SchemaVersions) != 2 {
		t.Fatalf("expected 2 schema versions, got %s (err=%v)", body, err)
	}

	// 9. Delivery Plane MUST return 404 on ALL admin and agent schema routes!
	for _, path := range []string{
		"/admin-api/v1/sites/default/components",
		"/admin-api/v1/sites/default/components/callout",
		"/admin-api/v1/sites/default/post-types",
		"/admin-api/v1/sites/default/post-types/article",
		"/admin-api/v1/sites/default/post-types/article/schema-versions",
		"/admin-api/v1/sites/default/schema",
		"/agent/v1/schema",
		"/agent/v1/schema/article",
	} {
		resp, body := doReq(t, http.MethodGet, deliveryBase+path, nil)
		assertCanonicalError(t, resp, body, http.StatusNotFound)
	}
}

func doReqWithHeaders(t *testing.T, method, url string, body any, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request %s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, data
}

func TestThreePlaneEntriesDeliveryAndPreviewE2E(t *testing.T) {
	srv, _ := setupTestServer(t, func(cfg *config.Config) {
		cfg.Planes = []string{config.PlaneDelivery, config.PlaneAgent, config.PlaneAdmin, config.PlaneWorker}
		cfg.DeliveryBind = "127.0.0.1:0"
		cfg.AgentBind = "127.0.0.1:0"
		cfg.AdminBind = "127.0.0.1:0"
	})

	deliveryBase := "http://" + srv.Addr("delivery")
	agentBase := "http://" + srv.Addr("agent")
	adminBase := "http://" + srv.Addr("admin")

	// 1. Verify Agent discovery advertises batch:true, dryRun:true, collections, operations.
	resp, body := doReq(t, http.MethodGet, agentBase+"/.well-known/agent-cms.json", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("discovery expected 200, got %d: %s", resp.StatusCode, body)
	}
	var disc map[string]any
	_ = json.Unmarshal(body, &disc)
	caps, _ := disc["capabilities"].(map[string]any)
	eps, _ := disc["endpoints"].(map[string]any)
	if caps["batch"] != true || caps["dryRun"] != true || eps["collections"] != "/agent/v1/collections" || eps["operations"] != "/agent/v1/operations" {
		t.Fatalf("unexpected discovery capabilities/endpoints: caps=%+v eps=%+v", caps, eps)
	}

	// 2. Configure site baseUrl & create schemas via Admin Plane: author, category (self-ref), article, settings (singleton).
	resp, body = doReq(t, http.MethodPatch, adminBase+"/admin-api/v1/sites/default", map[string]any{
		"baseUrl": "https://news.example.com",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("patch site: %d %s", resp.StatusCode, body)
	}

	for _, pt := range []map[string]any{
		{
			"slug": "author", "singularName": "Author", "pluralName": "Authors",
			"urlTemplate": "/authors/{slug}", "displayField": "name",
			"fields": []map[string]any{
				{"key": "name", "label": "Name", "type": "string", "required": true, "filterable": true, "sortable": true},
				{"key": "slug", "label": "Slug", "type": "slug", "required": true, "unique": true},
			},
		},
		{
			"slug": "category", "singularName": "Category", "pluralName": "Categories",
			"urlTemplate": "/categories/{slug}", "displayField": "name",
			"fields": []map[string]any{
				{"key": "name", "label": "Name", "type": "string", "required": true, "filterable": true, "sortable": true},
				{"key": "slug", "label": "Slug", "type": "slug", "required": true, "unique": true},
				{"key": "parent", "label": "Parent", "type": "reference", "filterable": true, "constraints": map[string]any{"targets": []string{"category"}, "integrity": "weak"}},
			},
		},
		{
			"slug": "article", "singularName": "Article", "pluralName": "Articles",
			"urlTemplate": "/articles/{slug}", "displayField": "title",
			"fields": []map[string]any{
				{"key": "title", "label": "Title", "type": "string", "required": true, "filterable": true, "sortable": true},
				{"key": "slug", "label": "Slug", "type": "slug", "required": true, "unique": true},
				{"key": "priority", "label": "Priority", "type": "number", "filterable": true, "sortable": true},
				{"key": "notes", "label": "Notes", "type": "text"}, // NOT filterable, NOT sortable!
				{"key": "body", "label": "Body", "type": "rich_html"},
				{"key": "author", "label": "Author", "type": "reference", "required": true, "filterable": true, "constraints": map[string]any{"targets": []string{"author"}}},
				{"key": "categories", "label": "Categories", "type": "reference", "filterable": true, "constraints": map[string]any{"targets": []string{"category"}, "multiple": true, "integrity": "weak"}},
			},
		},
		{
			"slug": "homepage", "singularName": "Homepage", "pluralName": "Homepages",
			"kind": "singleton", "urlTemplate": "/", "displayField": "headline",
			"fields": []map[string]any{
				{"key": "headline", "label": "Headline", "type": "string", "required": true},
			},
		},
	} {
		resp, body = doReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/post-types", pt)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create post type %v failed: %d %s", pt["slug"], resp.StatusCode, body)
		}
	}

	// 3. Create published Author via Agent Plane with Idempotency-Key + test replay & operations lookup.
	authorPayload := map[string]any{
		"status": "published",
		"data":   map[string]any{"name": "Ada Lovelace", "slug": "ada"},
	}
	resp, body = doReqWithHeaders(t, http.MethodPost, agentBase+"/agent/v1/collections/author/entries", authorPayload, map[string]string{
		httpx.HeaderIdempotencyKey: "create-ada-1",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create author failed: %d %s", resp.StatusCode, body)
	}
	var authorResp core.CreateEntryResult
	_ = json.Unmarshal(body, &authorResp)
	authorID := authorResp.Entry.ID

	// Replay same Idempotency-Key -> Idempotency-Replayed: true and identical entry ID.
	resp, body = doReqWithHeaders(t, http.MethodPost, agentBase+"/agent/v1/collections/author/entries", authorPayload, map[string]string{
		httpx.HeaderIdempotencyKey: "create-ada-1",
	})
	if resp.StatusCode != http.StatusCreated || resp.Header.Get(httpx.HeaderIdempotencyReplayed) != "true" {
		t.Fatalf("expected replayed 201 with Idempotency-Replayed:true, got %d headers=%v body=%s", resp.StatusCode, resp.Header, body)
	}
	resp, body = doReq(t, http.MethodGet, agentBase+"/agent/v1/operations/create-ada-1", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get operation expected 200, got %d %s", resp.StatusCode, body)
	}

	// 4. Create Category tree: Tech -> AI -> Agents (published).
	createCat := func(name, slug, parentID string) string {
		data := map[string]any{"name": name, "slug": slug}
		if parentID != "" {
			data["parent"] = parentID
		}
		r, b := doReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/collections/category/entries", map[string]any{
			"status": "published", "data": data,
		})
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("create cat %s: %d %s", slug, r.StatusCode, b)
		}
		var out core.CreateEntryResult
		_ = json.Unmarshal(b, &out)
		return out.Entry.ID
	}
	catRootID := createCat("Tech", "tech", "")
	catChildID := createCat("AI", "ai", catRootID)
	catLeafID := createCat("Agents", "agents", catChildID)

	// 5. Create 3 published articles + 1 draft article via Agent Plane.
	var art1ID, draftArtID string
	for i, spec := range []struct {
		title    string
		slug     string
		status   string
		priority float64
		bodyHTML string
	}{
		{"Alpha Story", "alpha-story", "published", 30, "<h2>Intro</h2><p>Hello world from OvertCMS.</p><h3>Deep Dive</h3><p>Fast headless delivery.</p>"},
		{"Beta Story", "beta-story", "published", 20, "<p>Second published story.</p>"},
		{"Gamma Story", "gamma-story", "published", 10, "<p>Third published story.</p>"},
		{"Secret Draft", "secret-draft", "draft", 99, "<p>Unpublished draft content.</p>"},
	} {
		r, b := doReq(t, http.MethodPost, agentBase+"/agent/v1/collections/article/entries", map[string]any{
			"status": spec.status,
			"data": map[string]any{
				"title":      spec.title,
				"slug":       spec.slug,
				"priority":   spec.priority,
				"notes":      "internal",
				"body":       spec.bodyHTML,
				"author":     authorID,
				"categories": []string{catLeafID},
			},
		})
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("create article %d: %d %s", i, r.StatusCode, b)
		}
		var out core.CreateEntryResult
		_ = json.Unmarshal(b, &out)
		if spec.slug == "alpha-story" {
			art1ID = out.Entry.ID
		}
		if spec.slug == "secret-draft" {
			draftArtID = out.Entry.ID
		}
	}

	// Edit published alpha-story (draft only) to prove Delivery never leaks draft edits!
	resp, body = doReq(t, http.MethodPatch, agentBase+"/agent/v1/collections/article/entries/"+art1ID, map[string]any{
		"expectedVersion": 1,
		"data":            map[string]any{"title": "Alpha Story (Unpublished Draft Edit)"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("patch alpha-story: %d %s", resp.StatusCode, body)
	}

	// Create & publish homepage singleton via Agent Plane.
	resp, body = doReq(t, http.MethodPatch, agentBase+"/agent/v1/singletons/homepage", map[string]any{
		"data": map[string]any{"headline": "Welcome to OvertCMS"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("patch singleton: %d %s", resp.StatusCode, body)
	}
	var sgResp core.UpdateEntryResult
	_ = json.Unmarshal(body, &sgResp)
	resp, body = doReq(t, http.MethodPost, agentBase+"/agent/v1/collections/homepage/entries/"+sgResp.Entry.ID+"/publish", map[string]any{
		"expectedVersion": sgResp.Entry.Version,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("publish singleton: %d %s", resp.StatusCode, body)
	}

	// 6. Delivery Plane: fail-fast 400 field_not_filterable & 400 field_not_sortable!
	resp, body = doReq(t, http.MethodGet, deliveryBase+"/delivery/v1/article?filter[notes][eq]=internal", nil)
	env := assertCanonicalError(t, resp, body, http.StatusBadRequest)
	if env.Error.Code != "field_not_filterable" {
		t.Fatalf("expected field_not_filterable, got %+v", env.Error)
	}
	resp, body = doReq(t, http.MethodGet, deliveryBase+"/delivery/v1/article?sort=-notes", nil)
	env = assertCanonicalError(t, resp, body, http.StatusBadRequest)
	if env.Error.Code != "field_not_sortable" {
		t.Fatalf("expected field_not_sortable, got %+v", env.Error)
	}

	// 7. Delivery Plane: cursor pagination + expand + depth=2 + include + ETag/304 + Surrogate-Key!
	page1URL := deliveryBase + "/delivery/v1/article?sort=-priority&limit=2&expand=author,categories&depth=2&include=plainText,wordCount,headings,readingTime"
	resp, body = doReq(t, http.MethodGet, page1URL, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delivery list page1: %d %s", resp.StatusCode, body)
	}
	if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "public") || !strings.Contains(cc, "stale-while-revalidate=300") {
		t.Fatalf("unexpected Cache-Control: %q", cc)
	}
	sk := resp.Header.Get(httpx.HeaderSurrogateKey)
	if !strings.Contains(sk, "site:default") || !strings.Contains(sk, "type:article") || !strings.Contains(sk, "entry:"+art1ID) {
		t.Fatalf("unexpected Surrogate-Key: %q", sk)
	}
	etag1 := resp.Header.Get("ETag")
	if etag1 == "" {
		t.Fatal("expected non-empty ETag on delivery list")
	}

	// If-None-Match -> 304 Not Modified!
	resp304, body304 := doReqWithHeaders(t, http.MethodGet, page1URL, nil, map[string]string{"If-None-Match": etag1})
	if resp304.StatusCode != http.StatusNotModified || len(body304) != 0 {
		t.Fatalf("expected 304 Not Modified, got %d body=%q", resp304.StatusCode, string(body304))
	}

	var listPage1 core.DeliveryListResponse
	if err := json.Unmarshal(body, &listPage1); err != nil {
		t.Fatalf("unmarshal delivery list: %v", err)
	}
	if len(listPage1.Items) != 2 || !listPage1.HasMore || listPage1.NextCursor == "" {
		t.Fatalf("expected 2 items + hasMore=true, got %+v", listPage1)
	}
	// Dual snapshot guarantee: live published title is still "Alpha Story", NOT draft edit!
	if listPage1.Items[0].Data["title"] != "Alpha Story" {
		t.Fatalf("delivery leaked draft edit: got title %v", listPage1.Items[0].Data["title"])
	}
	// Verify inline batched expansion of author AND depth-2 category -> parent!
	expandedAuthor, ok := listPage1.Items[0].Data["author"].(map[string]any)
	if !ok || expandedAuthor["id"] != authorID {
		t.Fatalf("expected inline expanded author %q, got %#v", authorID, listPage1.Items[0].Data["author"])
	}
	expandedCats, ok := listPage1.Items[0].Data["categories"].([]any)
	if !ok || len(expandedCats) != 1 {
		t.Fatalf("expected 1 expanded category, got %#v", listPage1.Items[0].Data["categories"])
	}
	catObj, _ := expandedCats[0].(map[string]any)
	catData, _ := catObj["data"].(map[string]any)
	parentObj, ok := catData["parent"].(map[string]any)
	if !ok || parentObj["id"] != catChildID {
		t.Fatalf("expected depth=2 expanded category.parent=%q, got %#v", catChildID, catData["parent"])
	}
	// Verify derived HTML projections!
	bodyProj := listPage1.Items[0].Projections["body"]
	if bodyProj == nil || bodyProj["plainText"] == "" || bodyProj["wordCount"].(float64) < 5 || len(bodyProj["headings"].([]any)) != 2 {
		t.Fatalf("unexpected HTML projections: %+v", bodyProj)
	}

	// Page 2 via cursor returns remaining published article ("Gamma Story") and NEVER includes draft!
	resp, body = doReq(t, http.MethodGet, deliveryBase+"/delivery/v1/article?sort=-priority&limit=2&cursor="+listPage1.NextCursor, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delivery list page2: %d %s", resp.StatusCode, body)
	}
	var listPage2 core.DeliveryListResponse
	_ = json.Unmarshal(body, &listPage2)
	if len(listPage2.Items) != 1 || listPage2.HasMore || listPage2.Items[0].Slug != "gamma-story" {
		t.Fatalf("unexpected page2: %+v", listPage2)
	}

	// 8. Delivery Plane: tree=true self-referencing hierarchy (Tech -> AI -> Agents).
	resp, body = doReq(t, http.MethodGet, deliveryBase+"/delivery/v1/category?parent=root&tree=true", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delivery tree: %d %s", resp.StatusCode, body)
	}
	var treeResp core.DeliveryListResponse
	_ = json.Unmarshal(body, &treeResp)
	if len(treeResp.Items) != 1 || treeResp.Items[0].ID != catRootID ||
		len(treeResp.Items[0].Children) != 1 || treeResp.Items[0].Children[0].ID != catChildID ||
		len(treeResp.Items[0].Children[0].Children) != 1 || treeResp.Items[0].Children[0].Children[0].ID != catLeafID {
		t.Fatalf("unexpected category tree: %+v", treeResp)
	}

	// 9. Single-entry X-Preview-Token:
	//  - Draft entry is 404 publicly.
	resp, body = doReq(t, http.MethodGet, deliveryBase+"/delivery/v1/article/"+draftArtID, nil)
	assertCanonicalError(t, resp, body, http.StatusNotFound)

	//  - Mint preview token for draftArtID via Agent Plane.
	resp, body = doReq(t, http.MethodPost, agentBase+"/agent/v1/collections/article/entries/"+draftArtID+"/preview-token", map[string]any{"ttlSeconds": 600})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("mint preview token: %d %s", resp.StatusCode, body)
	}
	var pvTok core.PreviewTokenResult
	_ = json.Unmarshal(body, &pvTok)

	//  - Valid token for draftArtID serves draft_data with Cache-Control: private, no-store and ZERO Surrogate-Key!
	resp, body = doReqWithHeaders(t, http.MethodGet, deliveryBase+"/delivery/v1/article/"+draftArtID, nil, map[string]string{
		httpx.HeaderPreviewToken: pvTok.Token,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("preview draft entry expected 200, got %d %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Cache-Control") != "private, no-store" {
		t.Fatalf("expected Cache-Control: private, no-store on preview, got %q", resp.Header.Get("Cache-Control"))
	}
	if resp.Header.Get(httpx.HeaderSurrogateKey) != "" {
		t.Fatalf("preview response MUST NOT emit Surrogate-Key, got %q", resp.Header.Get(httpx.HeaderSurrogateKey))
	}
	var pvPayload map[string]any
	_ = json.Unmarshal(body, &pvPayload)
	if pvPayload["preview"] != true {
		t.Fatalf("expected preview:true payload, got %s", body)
	}

	//  - Using draftArtID's token on a DIFFERENT entry (art1ID) MUST fail with 401 invalid_preview_token!
	resp, body = doReqWithHeaders(t, http.MethodGet, deliveryBase+"/delivery/v1/article/"+art1ID, nil, map[string]string{
		httpx.HeaderPreviewToken: pvTok.Token,
	})
	env = assertCanonicalError(t, resp, body, http.StatusUnauthorized)
	if env.Error.Code != "invalid_preview_token" {
		t.Fatalf("expected 401 invalid_preview_token for wrong entry, got %+v", env.Error)
	}

	// 10. Delivery singletons, redirects, sitemap.json.
	resp, body = doReq(t, http.MethodGet, deliveryBase+"/delivery/v1/singletons/homepage", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Welcome to OvertCMS") {
		t.Fatalf("delivery singleton expected 200, got %d %s", resp.StatusCode, body)
	}
	resp, body = doReq(t, http.MethodGet, deliveryBase+"/delivery/v1/sitemap.json", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "https://news.example.com/articles/alpha-story") {
		t.Fatalf("delivery sitemap expected 200 with published url, got %d %s", resp.StatusCode, body)
	}
	resp, body = doReq(t, http.MethodGet, deliveryBase+"/delivery/v1/redirects", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delivery redirects expected 200, got %d %s", resp.StatusCode, body)
	}

	// 11. Strict plane isolation: Delivery rejects writes & cross-plane routes!
	resp, body = doReq(t, http.MethodPost, deliveryBase+"/delivery/v1/article", map[string]any{"title": "hack"})
	assertCanonicalError(t, resp, body, http.StatusMethodNotAllowed)
	for _, path := range []string{
		"/agent/v1/collections/article/entries",
		"/agent/v1/operations/create-ada-1",
		"/admin-api/v1/sites/default/collections/article/entries",
	} {
		resp, body = doReq(t, http.MethodGet, deliveryBase+path, nil)
		assertCanonicalError(t, resp, body, http.StatusNotFound)
	}
}

func makePNGBytes(t *testing.T, w, h int, c color.RGBA) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	img.Set(0, 0, c)
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func buildMultipartFileBody(t *testing.T, filename, partContentType string, data []byte, fields map[string]string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		if err := mw.WriteField(k, v); err != nil {
			t.Fatalf("write field %s: %v", k, err)
		}
	}
	hdr := make(textproto.MIMEHeader)
	hdr.Set("Content-Disposition", `form-data; name="file"; filename="`+filename+`"`)
	if partContentType != "" {
		hdr.Set("Content-Type", partContentType)
	}
	part, err := mw.CreatePart(hdr)
	if err != nil {
		t.Fatalf("create part: %v", err)
	}
	if _, err := part.Write(data); err != nil {
		t.Fatalf("write part: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart: %v", err)
	}
	return buf.Bytes(), mw.FormDataContentType()
}

func TestMediaEndToEndAllPlanes(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	cfg := config.Default()
	cfg.AuthRequired = false
	cfg.DeliveryBind = "127.0.0.1:0"
	cfg.AgentBind = "127.0.0.1:0"
	cfg.AdminBind = "127.0.0.1:0"
	cfg.MediaLocalDir = t.TempDir()

	engine := core.NewEngine(st, cfg, nil)
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	srv, err := server.New(engine, cfg, nil)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("server.Start: %v", err)
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()

	deliveryBase := "http://" + srv.Addr(config.PlaneDelivery)
	agentBase := "http://" + srv.Addr(config.PlaneAgent)
	adminBase := "http://" + srv.Addr(config.PlaneAdmin)

	// 1. Verify /.well-known/agent-cms.json advertises endpoints.media = "/agent/v1/media".
	resp, body := doReq(t, http.MethodGet, agentBase+"/.well-known/agent-cms.json", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("discovery expected 200, got %d %s", resp.StatusCode, body)
	}
	var disc agent.DiscoveryDocument
	if err := json.Unmarshal(body, &disc); err != nil {
		t.Fatalf("unmarshal discovery: %v", err)
	}
	if disc.Endpoints.Media != "/agent/v1/media" {
		t.Fatalf("expected endpoints.media=/agent/v1/media, got %q", disc.Endpoints.Media)
	}

	// 2. Agent POST /agent/v1/media (multipart/form-data) + Idempotency-Key replay!
	png1 := makePNGBytes(t, 64, 48, color.RGBA{R: 250, G: 100, B: 50, A: 255})
	mpBody, mpCT := buildMultipartFileBody(t, "cover.png", "image/png", png1, map[string]string{
		"alt": "Cover image",
	})

	doMultipart := func(idemKey string) (*http.Response, []byte) {
		req, err := http.NewRequest(http.MethodPost, agentBase+"/agent/v1/media", bytes.NewReader(mpBody))
		if err != nil {
			t.Fatalf("new req: %v", err)
		}
		req.Header.Set("Content-Type", mpCT)
		if idemKey != "" {
			req.Header.Set(httpx.HeaderIdempotencyKey, idemKey)
		}
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("do multipart: %v", err)
		}
		defer func() { _ = r.Body.Close() }()
		b, _ := io.ReadAll(r.Body)
		return r, b
	}

	resp, body = doMultipart("media-upload-1")
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("multipart upload expected 201, got %d %s", resp.StatusCode, body)
	}
	var up1 core.UploadMediaResult
	if err := json.Unmarshal(body, &up1); err != nil {
		t.Fatalf("unmarshal upload: %v", err)
	}
	if up1.Asset == nil || up1.Asset.Width != 64 || up1.Asset.Height != 48 || up1.Asset.MIMEType != "image/png" {
		t.Fatalf("unexpected uploaded asset: %+v", up1)
	}

	// Replay with same Idempotency-Key -> Idempotency-Replayed: true and identical response!
	respReplay, bodyReplay := doMultipart("media-upload-1")
	if respReplay.StatusCode != http.StatusCreated || respReplay.Header.Get(httpx.HeaderIdempotencyReplayed) != "true" {
		t.Fatalf("expected replayed 201 with Idempotency-Replayed: true, got %d hdr=%q body=%s",
			respReplay.StatusCode, respReplay.Header.Get(httpx.HeaderIdempotencyReplayed), bodyReplay)
	}
	if !bytes.Equal(body, bodyReplay) {
		t.Fatalf("replayed body mismatch: %s vs %s", body, bodyReplay)
	}

	// 3. Delivery GET /delivery/v1/media/{id} streams bytes with nosniff, immutable cache, ETag + 304!
	mediaURL := deliveryBase + up1.Asset.URL
	resp, body = doReq(t, http.MethodGet, mediaURL, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delivery media expected 200, got %d %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Content-Type") != "image/png" {
		t.Fatalf("expected sniffed Content-Type image/png, got %q", resp.Header.Get("Content-Type"))
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected X-Content-Type-Options: nosniff, got %q", resp.Header.Get("X-Content-Type-Options"))
	}
	if resp.Header.Get("Cache-Control") != "public, max-age=31536000, immutable" {
		t.Fatalf("unexpected Cache-Control: %q", resp.Header.Get("Cache-Control"))
	}
	if !bytes.Equal(body, png1) {
		t.Fatal("delivery media bytes mismatch")
	}
	etag := resp.Header.Get("ETag")
	resp304, _ := doReqWithHeaders(t, http.MethodGet, mediaURL, nil, map[string]string{"If-None-Match": etag})
	if resp304.StatusCode != http.StatusNotModified {
		t.Fatalf("expected 304 Not Modified on media ETag match, got %d", resp304.StatusCode)
	}

	// 4. SSRF blocked on JSON sideload (default production SafeFetcher)!
	resp, body = doReq(t, http.MethodPost, agentBase+"/agent/v1/media", map[string]any{
		"url": "http://169.254.169.254/latest/meta-data/",
	})
	env := assertCanonicalError(t, resp, body, http.StatusUnprocessableEntity)
	if env.Error.Code != "media_ssrf_blocked" {
		t.Fatalf("expected media_ssrf_blocked, got %+v", env.Error)
	}

	// 5. JSON URL sideload with test-allowed private origin succeeds!
	png2 := makePNGBytes(t, 32, 32, color.RGBA{R: 10, G: 20, B: 240, A: 255})
	remoteSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(png2)
	}))
	defer remoteSrv.Close()
	tf := media.NewSafeFetcher()
	tf.AllowPrivateForTest = true
	engine.SetMediaFetcher(tf)

	resp, body = doReq(t, http.MethodPost, agentBase+"/agent/v1/media", map[string]any{
		"url": remoteSrv.URL + "/remote-icon.png",
		"alt": "Remote Icon",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("json sideload expected 201, got %d %s", resp.StatusCode, body)
	}
	var sideloadRes core.UploadMediaResult
	_ = json.Unmarshal(body, &sideloadRes)
	if sideloadRes.Asset == nil || sideloadRes.Asset.Width != 32 || sideloadRes.Asset.DefaultAlt != "Remote Icon" {
		t.Fatalf("unexpected sideload result: %+v", sideloadRes)
	}

	// 6. Pending presigned upload intent returns 404 on Delivery until completed!
	mp3Bytes := append([]byte("ID3\x03\x00\x00\x00\x00\x00\x00"), bytes.Repeat([]byte{0x11}, 64)...)
	resp, body = doReq(t, http.MethodPost, agentBase+"/agent/v1/media/upload-intent", map[string]any{
		"filename":    "clip.mp3",
		"contentType": "audio/mpeg",
		"byteSize":    len(mp3Bytes),
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("upload-intent expected 201, got %d %s", resp.StatusCode, body)
	}
	var intentRes core.UploadIntentResult
	_ = json.Unmarshal(body, &intentRes)

	resp, body = doReq(t, http.MethodGet, deliveryBase+"/delivery/v1/media/"+intentRes.Asset.ID, nil)
	assertCanonicalError(t, resp, body, http.StatusNotFound)

	// Upload bytes via returned signed local PUT URL, then complete!
	putURL, err := url.Parse(intentRes.Upload.URL)
	if err != nil {
		t.Fatalf("parse intent upload url: %v", err)
	}
	putReq, _ := http.NewRequest(http.MethodPut, agentBase+putURL.RequestURI(), bytes.NewReader(mp3Bytes))
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil || putResp.StatusCode != http.StatusOK {
		t.Fatalf("local signed PUT failed: resp=%v err=%v", putResp, err)
	}
	_ = putResp.Body.Close()

	resp, body = doReq(t, http.MethodPost, agentBase+"/agent/v1/media/"+intentRes.Asset.ID+"/complete", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("complete expected 200, got %d %s", resp.StatusCode, body)
	}
	resp, _ = doReq(t, http.MethodGet, deliveryBase+"/delivery/v1/media/"+intentRes.Asset.ID, nil)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "audio/mpeg" {
		t.Fatalf("delivery completed mp3 expected 200 audio/mpeg, got %d ct=%q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}

	// 7. Create a post type + entry referencing up1.Asset.ID; Agent DELETE fails 409 (even with ?force=true),
	//  while Admin DELETE ?force=true succeeds!
	resp, body = doReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/post-types", map[string]any{
		"slug":         "gallery",
		"singularName": "Gallery",
		"pluralName":   "Galleries",
		"fields": []map[string]any{
			{"key": "title", "label": "Title", "type": "string", "required": true},
			{"key": "cover", "label": "Cover", "type": "image"},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create gallery post type: %d %s", resp.StatusCode, body)
	}
	resp, body = doReq(t, http.MethodPost, agentBase+"/agent/v1/collections/gallery/entries", map[string]any{
		"data": map[string]any{
			"title": "Summer",
			"cover": map[string]any{"assetId": up1.Asset.ID, "alt": "Summer cover"},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create gallery entry: %d %s", resp.StatusCode, body)
	}

	// Agent DELETE (even with ?force=true) MUST be refused 409 media_in_use!
	resp, body = doReq(t, http.MethodDelete, agentBase+"/agent/v1/media/"+up1.Asset.ID+"?force=true", nil)
	env = assertCanonicalError(t, resp, body, http.StatusConflict)
	if env.Error.Code != "media_in_use" {
		t.Fatalf("expected 409 media_in_use on agent delete, got %+v", env.Error)
	}

	// Admin DELETE ?force=true succeeds!
	resp, body = doReq(t, http.MethodDelete, adminBase+"/admin-api/v1/sites/default/media/"+up1.Asset.ID+"?force=true", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on admin force delete, got %d %s", resp.StatusCode, body)
	}

	// 8. Strict 3-plane isolation for media routes!
	resp, body = doReq(t, http.MethodPost, deliveryBase+"/delivery/v1/media", map[string]any{"url": "https://example.com/a.png"})
	assertCanonicalError(t, resp, body, http.StatusMethodNotAllowed)
	for _, isolatedPath := range []string{"/agent/v1/media", "/admin-api/v1/sites/default/media"} {
		resp, body = doReq(t, http.MethodGet, deliveryBase+isolatedPath, nil)
		assertCanonicalError(t, resp, body, http.StatusNotFound)
	}
}

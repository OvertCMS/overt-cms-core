package server_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/admin"
	"github.com/OvertCMS/overt-cms-core/internal/plane/agent"
	"github.com/OvertCMS/overt-cms-core/internal/plane/delivery"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func newAgentSiteTestServer(t *testing.T) (http.Handler, *core.Engine) {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "agent_site.db")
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
	cfg.MediaLocalDir = filepath.Join(tmp, "media")
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"
	cfg.AuthRequired = true

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	engine := core.NewEngine(st, cfg, logger)
	t.Cleanup(func() { _ = engine.Close() })
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap default site: %v", err)
	}
	r := httpx.NewBaseRouterWithConfig("combined", cfg, logger)
	httpx.RegisterHealthRoutes(r, engine)
	delivery.RegisterRoutes(r, engine)
	agent.RegisterRoutes(r, engine)
	admin.RegisterRoutes(r, engine)
	return r, engine
}

func makeTinyPNGBytes(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 2, 2))
	img.Set(0, 0, color.RGBA{R: 12, G: 34, B: 56, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func TestAgentNativeSiteVisibilityAndRedirects(t *testing.T) {
	ctx := context.Background()
	h, engine := newAgentSiteTestServer(t)
	adminActor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	pubKeyRes, err := engine.CreateAPIKey(ctx, "default", adminActor, core.CreateAPIKeyInput{
		Name:   "Publisher Agent",
		Preset: auth.PresetAgentPublisher,
	})
	if err != nil {
		t.Fatalf("create publisher key: %v", err)
	}
	schemaKeyRes, err := engine.CreateAPIKey(ctx, "default", adminActor, core.CreateAPIKeyInput{
		Name:   "Schema Admin Agent",
		Preset: auth.PresetSchemaAdmin,
	})
	if err != nil {
		t.Fatalf("create schema admin key: %v", err)
	}
	restrictedSchemaKeyRes, err := engine.CreateAPIKey(ctx, "default", adminActor, core.CreateAPIKeyInput{
		Name:             "Restricted Schema Admin",
		Preset:           auth.PresetSchemaAdmin,
		AllowedPostTypes: map[string]string{"posts": "write"},
	})
	if err != nil {
		t.Fatalf("create restricted schema admin key: %v", err)
	}

	doJSON := func(method, path, token string, body any) (int, map[string]any) {
		t.Helper()
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	// 1. Discovery document advertises site, visibility, and redirects endpoints.
	code, disc := doJSON(http.MethodGet, "/.well-known/agent-cms.json", "", nil)
	if code != http.StatusOK {
		t.Fatalf("discovery status=%d", code)
	}
	endpoints := disc["endpoints"].(map[string]any)
	if endpoints["site"] != "/agent/v1/site" || endpoints["visibility"] != "/agent/v1/visibility" || endpoints["redirects"] != "/agent/v1/redirects" {
		t.Fatalf("unexpected discovery endpoints: %+v", endpoints)
	}

	// 2. agent_publisher can read site/visibility/redirects (site:read) but CANNOT mutate them (403 insufficient_scope).
	if code, _ := doJSON(http.MethodGet, "/agent/v1/site", pubKeyRes.PlaintextKey, nil); code != http.StatusOK {
		t.Fatalf("expected agent_publisher GET /agent/v1/site 200, got %d", code)
	}
	if code, _ := doJSON(http.MethodGet, "/agent/v1/visibility", pubKeyRes.PlaintextKey, nil); code != http.StatusOK {
		t.Fatalf("expected agent_publisher GET /agent/v1/visibility 200, got %d", code)
	}
	if code, _ := doJSON(http.MethodGet, "/agent/v1/redirects", pubKeyRes.PlaintextKey, nil); code != http.StatusOK {
		t.Fatalf("expected agent_publisher GET /agent/v1/redirects 200, got %d", code)
	}
	if code, _ := doJSON(http.MethodPatch, "/agent/v1/site", pubKeyRes.PlaintextKey, map[string]any{"name": "Hijacked"}); code != http.StatusForbidden {
		t.Fatalf("expected agent_publisher PATCH /agent/v1/site 403, got %d", code)
	}
	if code, _ := doJSON(http.MethodPatch, "/agent/v1/visibility", pubKeyRes.PlaintextKey, map[string]any{"aeo": map[string]any{"summary": "nope"}}); code != http.StatusForbidden {
		t.Fatalf("expected agent_publisher PATCH /agent/v1/visibility 403, got %d", code)
	}
	if code, _ := doJSON(http.MethodPost, "/agent/v1/redirects", pubKeyRes.PlaintextKey, map[string]any{"fromPath": "/old", "toPath": "/new"}); code != http.StatusForbidden {
		t.Fatalf("expected agent_publisher POST /agent/v1/redirects 403, got %d", code)
	}

	// 3. Restricted allowedPostTypes schema_admin key CANNOT mutate site-wide settings, visibility, or redirects.
	if code, _ := doJSON(http.MethodPatch, "/agent/v1/site", restrictedSchemaKeyRes.PlaintextKey, map[string]any{"name": "Restricted"}); code != http.StatusForbidden {
		t.Fatalf("expected restricted key PATCH /agent/v1/site 403, got %d", code)
	}
	if code, _ := doJSON(http.MethodPatch, "/agent/v1/visibility", restrictedSchemaKeyRes.PlaintextKey, map[string]any{"aeo": map[string]any{"summary": "restricted"}}); code != http.StatusForbidden {
		t.Fatalf("expected restricted key PATCH /agent/v1/visibility 403, got %d", code)
	}
	if code, _ := doJSON(http.MethodPost, "/agent/v1/redirects", restrictedSchemaKeyRes.PlaintextKey, map[string]any{"fromPath": "/a", "toPath": "/b"}); code != http.StatusForbidden {
		t.Fatalf("expected restricted key POST /agent/v1/redirects 403, got %d", code)
	}

	// 4. Unrestricted schema_admin CAN update site settings, but CANNOT modify control-plane agentWritesPaused.
	if code, _ := doJSON(http.MethodPatch, "/agent/v1/site", schemaKeyRes.PlaintextKey, map[string]any{"agentWritesPaused": true}); code != http.StatusBadRequest {
		t.Fatalf("expected PATCH /agent/v1/site with agentWritesPaused rejected 400, got %d", code)
	}
	code, siteResp := doJSON(http.MethodPatch, "/agent/v1/site", schemaKeyRes.PlaintextKey, map[string]any{
		"name":        "Agent-Managed Docs",
		"baseUrl":     "https://docs.example.com",
		"timezone":    "UTC",
		"instruction": "Write clear, concise developer documentation.",
	})
	if code != http.StatusOK {
		t.Fatalf("expected PATCH /agent/v1/site 200, got %d (%+v)", code, siteResp)
	}
	siteMap := siteResp["site"].(map[string]any)
	if siteMap["name"] != "Agent-Managed Docs" || siteMap["instruction"] != "Write clear, concise developer documentation." {
		t.Fatalf("unexpected site response: %+v", siteMap)
	}

	// 5. Upload a media asset via MCP cms_upload_media, then attach it as OG image & Entity logo via PATCH /agent/v1/visibility!
	pngB64 := base64.StdEncoding.EncodeToString(makeTinyPNGBytes(t))
	code, uploadResp := doJSON(http.MethodPost, "/mcp", schemaKeyRes.PlaintextKey, map[string]any{
		"jsonrpc": "2.0",
		"id":      10,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "cms_upload_media",
			"arguments": map[string]any{
				"dataBase64":  pngB64,
				"filename":    "brand-logo.png",
				"contentType": "image/png",
				"alt":         "Brand logo",
			},
		},
	})
	if code != http.StatusOK {
		t.Fatalf("MCP upload status=%d", code)
	}
	uploadText := uploadResp["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	var uploadParsed map[string]any
	if err := json.Unmarshal([]byte(uploadText), &uploadParsed); err != nil {
		t.Fatalf("unmarshal upload result: %v", err)
	}
	assetID := uploadParsed["asset"].(map[string]any)["id"].(string)

	visPayload := map[string]any{
		"seo": map[string]any{
			"allowIndexing":         true,
			"titleTemplate":         "%s | Agent-Managed Docs",
			"defaultDescription":    "Developer documentation powered by OvertCMS.",
			"defaultOgImageAssetId": assetID,
			"twitterHandle":         "@overtcms",
			"robots": map[string]any{
				"includeSitemapDirective": true,
				"disallowPaths":           []string{"/internal"},
			},
			"sitemap": map[string]any{
				"enabled":           true,
				"defaultChangeFreq": "weekly",
				"defaultPriority":   0.7,
			},
			"rss": map[string]any{
				"enabled":     true,
				"title":       "Agent-Managed Docs Updates",
				"description": "Latest documentation updates",
				"maxItems":    25,
			},
		},
		"aeo": map[string]any{
			"enabled":         true,
			"summary":         "Official documentation for OvertCMS.",
			"llmsTxtEnabled":  true,
			"llmsFullEnabled": true,
			"maxFullEntries":  50,
			"crawlerPolicy":   domain.AICrawlerPolicyAllowAll,
			"entity": map[string]any{
				"type":        "Organization",
				"name":        "OvertCMS",
				"logoAssetId": assetID,
				"sameAs":      []string{"https://github.com/OvertCMS"},
			},
		},
	}
	code, visResp := doJSON(http.MethodPatch, "/agent/v1/visibility", schemaKeyRes.PlaintextKey, visPayload)
	if code != http.StatusOK {
		t.Fatalf("expected PATCH /agent/v1/visibility 200, got %d (%+v)", code, visResp)
	}
	if code, prevResp := doJSON(http.MethodGet, "/agent/v1/visibility/preview/robots.txt", schemaKeyRes.PlaintextKey, nil); code != http.StatusOK || prevResp["artifact"] != "robots.txt" {
		t.Fatalf("expected visibility preview 200, got %d (%+v)", code, prevResp)
	}

	// 6. Redirects CRUD via REST and MCP, including validation checks.
	if code, _ := doJSON(http.MethodPost, "/agent/v1/redirects", schemaKeyRes.PlaintextKey, map[string]any{
		"fromPath": "/same",
		"toPath":   "/same",
	}); code != http.StatusUnprocessableEntity {
		t.Fatalf("expected self-redirect 422, got %d", code)
	}
	code, redResp := doJSON(http.MethodPost, "/agent/v1/redirects", schemaKeyRes.PlaintextKey, map[string]any{
		"fromPath":   "/legacy-docs",
		"toPath":     "/docs/getting-started",
		"statusCode": 301,
	})
	if code != http.StatusCreated {
		t.Fatalf("expected POST /agent/v1/redirects 201, got %d (%+v)", code, redResp)
	}
	redID := redResp["redirect"].(map[string]any)["id"].(string)

	// Upsert same fromPath preserves ID and updates destination.
	code, redResp2 := doJSON(http.MethodPost, "/agent/v1/redirects", schemaKeyRes.PlaintextKey, map[string]any{
		"fromPath":   "/legacy-docs",
		"toPath":     "/docs/overview",
		"statusCode": 302,
	})
	if code != http.StatusCreated {
		t.Fatalf("expected upsert POST /agent/v1/redirects 201, got %d", code)
	}
	if redResp2["redirect"].(map[string]any)["id"].(string) != redID {
		t.Fatalf("expected upsert to return existing redirect id %q, got %v", redID, redResp2["redirect"])
	}

	// MCP cms_manage_site, cms_manage_visibility, cms_manage_redirects work for schema_admin and are blocked for agent_publisher.
	for _, toolName := range []string{"cms_manage_site", "cms_manage_visibility", "cms_manage_redirects"} {
		_, denyMCP := doJSON(http.MethodPost, "/mcp", pubKeyRes.PlaintextKey, map[string]any{
			"jsonrpc": "2.0",
			"id":      11,
			"method":  "tools/call",
			"params":  map[string]any{"name": toolName, "arguments": map[string]any{"action": "get"}},
		})
		if denyMCP["result"].(map[string]any)["isError"] != true {
			t.Fatalf("expected %s blocked for agent_publisher", toolName)
		}
	}

	_, delMCP := doJSON(http.MethodPost, "/mcp", schemaKeyRes.PlaintextKey, map[string]any{
		"jsonrpc": "2.0",
		"id":      12,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "cms_manage_redirects",
			"arguments": map[string]any{"action": "delete", "id": redID},
		},
	})
	if delMCP["result"].(map[string]any)["isError"] == true {
		t.Fatalf("expected MCP cms_manage_redirects delete to succeed, got %+v", delMCP)
	}

	// 7. Webhook subscriptions accept site.updated, site.visibility.updated, redirect.updated, redirect.deleted.
	if _, err := engine.CreateWebhook(ctx, "default", adminActor, core.CreateWebhookInput{
		Name: "Static Deploy Hook",
		URL:  "https://api.cloudflare.com/client/v4/pages/webhooks/deploy_hooks/example",
		Events: []string{
			domain.EventEntryPublished,
			domain.EventSiteUpdated,
			domain.EventSiteVisibilityUpdated,
			domain.EventRedirectUpdated,
			domain.EventRedirectDeleted,
		},
	}); err != nil {
		t.Fatalf("expected site/visibility/redirect webhook events accepted, got %v", err)
	}

	// 8. Agent Kill Switch blocks PATCH /agent/v1/site, PATCH /agent/v1/visibility, POST /agent/v1/redirects, and MCP mutations.
	if _, err := engine.SetAgentWritesPaused(ctx, "default", adminActor, true); err != nil {
		t.Fatalf("pause agent writes: %v", err)
	}
	if code, _ := doJSON(http.MethodPatch, "/agent/v1/site", schemaKeyRes.PlaintextKey, map[string]any{"name": "While Paused"}); code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when kill switch paused for PATCH /agent/v1/site, got %d", code)
	}
	if code, _ := doJSON(http.MethodPatch, "/agent/v1/visibility", schemaKeyRes.PlaintextKey, map[string]any{"aeo": map[string]any{"summary": "paused"}}); code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when kill switch paused for PATCH /agent/v1/visibility, got %d", code)
	}
	if code, _ := doJSON(http.MethodPost, "/agent/v1/redirects", schemaKeyRes.PlaintextKey, map[string]any{"fromPath": "/p", "toPath": "/q"}); code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when kill switch paused for POST /agent/v1/redirects, got %d", code)
	}

	// 8. Control plane routes remain 100% unreachable by schema_admin API key.
	for _, controlPath := range []string{
		"/admin-api/v1/users",
		"/admin-api/v1/sites/default/api-keys",
		"/admin-api/v1/sites/default/webhooks",
		"/admin-api/v1/organization",
	} {
		code, _ := doJSON(http.MethodGet, controlPath, schemaKeyRes.PlaintextKey, nil)
		if code != http.StatusUnauthorized && code != http.StatusForbidden {
			t.Fatalf("SECURITY VIOLATION: control plane %s returned %d for schema_admin API key", controlPath, code)
		}
	}
}

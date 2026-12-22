package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/admin"
	"github.com/OvertCMS/overt-cms-core/internal/plane/agent"
	"github.com/OvertCMS/overt-cms-core/internal/plane/delivery"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func TestFormsHTTPDeliveryAdminAgentAndMCP(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	cfg := config.Default()
	cfg.AuthRequired = false
	cfg.DeliveryRequireAPIKey = true // Verify public forms STILL work when DeliveryRequireAPIKey=true.
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng := core.NewEngine(st, cfg, logger)
	t.Cleanup(func() { _ = eng.Close() })
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("BootstrapDefaultSite: %v", err)
	}
	baseURL := "https://example.com"
	if _, err := eng.UpdateSite(ctx, "default", core.UpdateSiteInput{BaseURL: &baseURL}); err != nil {
		t.Fatalf("UpdateSite baseUrl: %v", err)
	}

	adminRouter := admin.NewRouter(eng, logger)
	deliveryRouter := delivery.NewRouter(eng, logger)
	agentRouter := agent.NewRouter(eng, logger)

	// 1. Admin creates a form bucket with allowedOrigins (with default :443 port) and relative redirectUrl.
	createBody := `{"slug":"demo-request","name":"Book a Demo","settings":{"allowedOrigins":["https://example.com:443"],"redirectUrl":"/thank-you","rateLimitPerMinute":2}}`
	req := httptest.NewRequest(http.MethodPost, "/admin-api/v1/sites/default/forms", strings.NewReader(createBody))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	adminRouter.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("admin create form: expected 201, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Delivery GET /delivery/v1/forms/demo-request works without API key and matches normalized origin.
	getReq := httptest.NewRequest(http.MethodGet, "/delivery/v1/forms/demo-request", nil)
	getReq.Header.Set("Origin", "https://example.com")
	getRec := httptest.NewRecorder()
	deliveryRouter.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("delivery get form: expected 200, got %d: %s", getRec.Code, getRec.Body.String())
	}
	if getRec.Header().Get("Access-Control-Allow-Origin") != "https://example.com" {
		t.Fatalf("expected CORS allow origin https://example.com, got %q", getRec.Header().Get("Access-Control-Allow-Origin"))
	}

	// 3. Disallowed Origin is rejected with 403 and still includes Vary: Origin.
	badOriginReq := httptest.NewRequest(http.MethodPost, "/delivery/v1/forms/demo-request/submissions", strings.NewReader(`{"email":"evil@example.com"}`))
	badOriginReq.Header.Set("Content-Type", "application/json")
	badOriginReq.Header.Set("Origin", "https://evil.example")
	badOriginRec := httptest.NewRecorder()
	deliveryRouter.ServeHTTP(badOriginRec, badOriginReq)
	if badOriginRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed origin, got %d", badOriginRec.Code)
	}
	if !strings.Contains(strings.Join(badOriginRec.Header().Values("Vary"), ","), "Origin") {
		t.Fatalf("expected Vary: Origin on rejected CORS response")
	}

	// 4. Native HTML form-urlencoded POST with Accept: text/html redirects 303 to resolved https://example.com/thank-you (M13).
	formVals := url.Values{"name": {"Chidi"}, "email": {"chidi@example.com"}, "teamSize": {"10-50"}}
	htmlReq := httptest.NewRequest(http.MethodPost, "/delivery/v1/forms/demo-request/submissions", strings.NewReader(formVals.Encode()))
	htmlReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	htmlReq.Header.Set("Accept", "text/html,application/xhtml+xml")
	htmlRec := httptest.NewRecorder()
	deliveryRouter.ServeHTTP(htmlRec, htmlReq)
	if htmlRec.Code != http.StatusSeeOther || htmlRec.Header().Get("Location") != "https://example.com/thank-you" {
		t.Fatalf("expected 303 redirect to https://example.com/thank-you, got %d loc=%q body=%s", htmlRec.Code, htmlRec.Header().Get("Location"), htmlRec.Body.String())
	}

	// 5. Second JSON submission returns 201 with redirectUrl; third hits rateLimitPerMinute=2 with Retry-After header!
	jReq := httptest.NewRequest(http.MethodPost, "/delivery/v1/forms/demo-request/submissions", strings.NewReader(`{"name":"Ada","email":"ada@example.com"}`))
	jReq.Header.Set("Content-Type", "application/json")
	jRec := httptest.NewRecorder()
	deliveryRouter.ServeHTTP(jRec, jReq)
	if jRec.Code != http.StatusCreated || !strings.Contains(jRec.Body.String(), "https://example.com/thank-you") {
		t.Fatalf("expected 201 with redirectUrl, got %d: %s", jRec.Code, jRec.Body.String())
	}

	rlReq := httptest.NewRequest(http.MethodPost, "/delivery/v1/forms/demo-request/submissions", strings.NewReader(`{"name":"Third"}`))
	rlReq.Header.Set("Content-Type", "application/json")
	rlRec := httptest.NewRecorder()
	deliveryRouter.ServeHTTP(rlRec, rlReq)
	if rlRec.Code != http.StatusTooManyRequests || rlRec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After header, got %d retry-after=%q", rlRec.Code, rlRec.Header().Get("Retry-After"))
	}

	// 6. M12: CORS preflight declaring X-OvertCMS-Site succeeds 204 for non-default site even without header value.
	preReq := httptest.NewRequest(http.MethodOptions, "/delivery/v1/forms/other-site-form/submissions", nil)
	preReq.Header.Set("Origin", "https://sub.example.com")
	preReq.Header.Set("Access-Control-Request-Headers", "content-type, x-overtcms-site")
	preRec := httptest.NewRecorder()
	deliveryRouter.ServeHTTP(preRec, preReq)
	if preRec.Code != http.StatusNoContent || preRec.Header().Get("Access-Control-Allow-Origin") != "https://sub.example.com" {
		t.Fatalf("M12 regression: expected 204 preflight for X-OvertCMS-Site, got %d origin=%q", preRec.Code, preRec.Header().Get("Access-Control-Allow-Origin"))
	}

	// 7. Multipart binary file upload is rejected cleanly (no unauthenticated file uploads in v1).
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	fw, _ := mw.CreateFormFile("resume", "cv.pdf")
	_, _ = fw.Write([]byte("%PDF-1.4 fake"))
	_ = mw.Close()
	mpReq := httptest.NewRequest(http.MethodPost, "/delivery/v1/forms/demo-request/submissions", &mpBuf)
	mpReq.Header.Set("Content-Type", mw.FormDataContentType())
	mpRec := httptest.NewRecorder()
	deliveryRouter.ServeHTTP(mpRec, mpReq)
	if mpRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 rejecting binary file upload, got %d: %s", mpRec.Code, mpRec.Body.String())
	}

	// 8. Oversized payload (>64 KiB) returns 413 Payload Too Large.
	huge := `{"message":"` + strings.Repeat("a", 70*1024) + `"}`
	hugeReq := httptest.NewRequest(http.MethodPost, "/delivery/v1/forms/demo-request/submissions", strings.NewReader(huge))
	hugeReq.Header.Set("Content-Type", "application/json")
	hugeRec := httptest.NewRecorder()
	deliveryRouter.ServeHTTP(hugeRec, hugeReq)
	if hugeRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for >64 KiB submission, got %d", hugeRec.Code)
	}

	// 9. M9: Invalid export filter returns 422 JSON BEFORE writing 200 headers.
	badExpReq := httptest.NewRequest(http.MethodGet, "/admin-api/v1/sites/default/forms/demo-request/submissions/export?format=csv&status=bogus", nil)
	badExpRec := httptest.NewRecorder()
	adminRouter.ServeHTTP(badExpRec, badExpReq)
	if badExpRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("M9 regression: expected 422 on ?status=bogus export, got %d: %s", badExpRec.Code, badExpRec.Body.String())
	}

	// 10. Admin lists submissions and exports CSV.
	listReq := httptest.NewRequest(http.MethodGet, "/admin-api/v1/sites/default/forms/demo-request/submissions", nil)
	listRec := httptest.NewRecorder()
	adminRouter.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("admin list submissions: expected 200, got %d: %s", listRec.Code, listRec.Body.String())
	}
	var listResp struct {
		Submissions    []domain.FormSubmission `json:"submissions"`
		DiscoveredKeys []string                `json:"discoveredKeys"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil || len(listResp.Submissions) != 2 {
		t.Fatalf("expected 2 submissions, got %d err=%v", len(listResp.Submissions), err)
	}

	expReq := httptest.NewRequest(http.MethodGet, "/admin-api/v1/sites/default/forms/demo-request/submissions/export?format=csv", nil)
	expRec := httptest.NewRecorder()
	adminRouter.ServeHTTP(expRec, expReq)
	if expRec.Code != http.StatusOK || !strings.Contains(expRec.Header().Get("Content-Type"), "text/csv") || !strings.Contains(expRec.Body.String(), "chidi@example.com") {
		t.Fatalf("unexpected CSV export: code=%d ct=%q body=%s", expRec.Code, expRec.Header().Get("Content-Type"), expRec.Body.String())
	}

	// 11. Agent Plane & MCP cms_manage_forms can create and list forms.
	agentCreate := httptest.NewRequest(http.MethodPost, "/agent/v1/forms", strings.NewReader(`{"slug":"newsletter","name":"Newsletter"}`))
	agentCreate.Header.Set("Content-Type", "application/json")
	agentRec := httptest.NewRecorder()
	agentRouter.ServeHTTP(agentRec, agentCreate)
	if agentRec.Code != http.StatusCreated {
		t.Fatalf("agent create form: expected 201, got %d: %s", agentRec.Code, agentRec.Body.String())
	}

	mcpReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"cms_manage_forms","arguments":{"action":"list"}}}`))
	mcpReq.Header.Set("Content-Type", "application/json")
	mcpRec := httptest.NewRecorder()
	agentRouter.ServeHTTP(mcpRec, mcpReq)
	if mcpRec.Code != http.StatusOK || !strings.Contains(mcpRec.Body.String(), "demo-request") || !strings.Contains(mcpRec.Body.String(), "newsletter") {
		t.Fatalf("unexpected MCP cms_manage_forms response: code=%d body=%s", mcpRec.Code, mcpRec.Body.String())
	}
}

func TestFormsAuthRBACScopeIsolationAndPausedNonDefaultSite(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	cfg := config.Default()
	cfg.AuthRequired = true
	cfg.SecretKey = "forms-auth-rbac-test-secret-0123456789abcdef"
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng := core.NewEngine(st, cfg, logger)
	t.Cleanup(func() { _ = eng.Close() })
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("BootstrapDefaultSite: %v", err)
	}
	ownerActor := domain.Actor{Kind: domain.ActorKindUser, ID: "u-owner", Name: "Owner"}
	if _, err := eng.CreateForm(ctx, "default", ownerActor, core.CreateFormInput{Slug: "leads", Name: "Leads"}); err != nil {
		t.Fatalf("CreateForm leads: %v", err)
	}

	// M3: agent_publisher key can list forms (forms:read) but MUST get 403 on submissions (requires form_submissions:read).
	pubKey, err := eng.CreateAPIKey(ctx, "default", ownerActor, core.CreateAPIKeyInput{Name: "Publisher", Preset: auth.PresetAgentPublisher})
	if err != nil {
		t.Fatalf("CreateAPIKey publisher: %v", err)
	}
	schemaKey, err := eng.CreateAPIKey(ctx, "default", ownerActor, core.CreateAPIKeyInput{Name: "SchemaAdmin", Preset: auth.PresetSchemaAdmin})
	if err != nil {
		t.Fatalf("CreateAPIKey schema_admin: %v", err)
	}
	agentRouter := agent.NewRouter(eng, logger)

	rForms := httptest.NewRequest(http.MethodGet, "/agent/v1/forms", nil)
	rForms.Header.Set("Authorization", "Bearer "+pubKey.PlaintextKey)
	wForms := httptest.NewRecorder()
	agentRouter.ServeHTTP(wForms, rForms)
	if wForms.Code != http.StatusOK {
		t.Fatalf("agent_publisher GET /agent/v1/forms expected 200, got %d", wForms.Code)
	}

	rSubs := httptest.NewRequest(http.MethodGet, "/agent/v1/forms/leads/submissions", nil)
	rSubs.Header.Set("Authorization", "Bearer "+pubKey.PlaintextKey)
	wSubs := httptest.NewRecorder()
	agentRouter.ServeHTTP(wSubs, rSubs)
	if wSubs.Code != http.StatusForbidden {
		t.Fatalf("M3 regression: agent_publisher MUST get 403 on submissions, got %d", wSubs.Code)
	}

	rSubsAdmin := httptest.NewRequest(http.MethodGet, "/agent/v1/forms/leads/submissions", nil)
	rSubsAdmin.Header.Set("Authorization", "Bearer "+schemaKey.PlaintextKey)
	wSubsAdmin := httptest.NewRecorder()
	agentRouter.ServeHTTP(wSubsAdmin, rSubsAdmin)
	if wSubsAdmin.Code != http.StatusOK {
		t.Fatalf("schema_admin GET submissions expected 200, got %d", wSubsAdmin.Code)
	}

	// M17: Pausing a non-default site blocks agent writes on that site.
	if _, err := eng.CreateSite(ctx, core.CreateSiteInput{Slug: "secondary", Name: "Secondary"}); err != nil {
		t.Fatalf("CreateSite secondary: %v", err)
	}
	if _, err := eng.SetAgentWritesPaused(ctx, "secondary", ownerActor, true); err != nil {
		t.Fatalf("SetAgentWritesPaused secondary: %v", err)
	}
	secKey, err := eng.CreateAPIKey(ctx, "secondary", ownerActor, core.CreateAPIKeyInput{Name: "Secondary SchemaAdmin", Preset: auth.PresetSchemaAdmin})
	if err != nil {
		t.Fatalf("CreateAPIKey secondary: %v", err)
	}
	rPaused := httptest.NewRequest(http.MethodPost, "/agent/v1/forms", strings.NewReader(`{"slug":"blocked","name":"Blocked"}`))
	rPaused.Header.Set("Authorization", "Bearer "+secKey.PlaintextKey)
	rPaused.Header.Set("Content-Type", "application/json")
	rPaused.Header.Set("X-OvertCMS-Site", "secondary")
	wPaused := httptest.NewRecorder()
	agentRouter.ServeHTTP(wPaused, rPaused)
	if wPaused.Code != http.StatusServiceUnavailable {
		t.Fatalf("M17 regression: expected 503 agent_writes_paused on secondary site, got %d: %s", wPaused.Code, wPaused.Body.String())
	}

	// Low: NUL byte in slug returns clean 404 (not 500 on PostgreSQL).
	deliveryRouter := delivery.NewRouter(eng, logger)
	rNul := httptest.NewRequest(http.MethodGet, "/delivery/v1/forms/a%00b", nil)
	wNul := httptest.NewRecorder()
	deliveryRouter.ServeHTTP(wNul, rNul)
	if wNul.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on NUL-byte form slug, got %d: %s", wNul.Code, wNul.Body.String())
	}
}

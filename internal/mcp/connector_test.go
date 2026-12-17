package mcp_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/plane/agent"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func newConnectorTestEngine(t *testing.T, mutateCfg func(*config.Config)) *core.Engine {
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
	cfg.SecretKey = "test-secret-key-mcp-connector-0123456789abcdef"
	cfg.SetupToken = "test-setup-token-123456"
	if mutateCfg != nil {
		mutateCfg(&cfg)
	}
	eng := core.NewEngine(st, cfg, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	t.Cleanup(func() { _ = eng.Close() })
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("BootstrapDefaultSite: %v", err)
	}
	return eng
}

func TestMCPToolAnnotationsProtocolNegotiationAndBridgeAuth(t *testing.T) {
	bridgeSecret := "super-secret-managed-bridge-key-0123456789"
	eng := newConnectorTestEngine(t, func(cfg *config.Config) {
		cfg.ManagedMode = true
		cfg.ManagedBridgeSecret = bridgeSecret
		cfg.ManagedProjectID = "proj_123"
	})
	router := agent.NewRouter(eng, slog.New(slog.NewJSONHandler(io.Discard, nil)))

	// 1. OPTIONS /mcp CORS preflight succeeds publicly with WWW-Authenticate exposed.
	optRec := httptest.NewRecorder()
	router.ServeHTTP(optRec, httptest.NewRequest(http.MethodOptions, "/mcp", nil))
	if optRec.Code != http.StatusNoContent {
		t.Fatalf("OPTIONS /mcp status = %d, want 204", optRec.Code)
	}
	if !strings.Contains(optRec.Header().Get("Access-Control-Expose-Headers"), "WWW-Authenticate") {
		t.Fatalf("expected WWW-Authenticate in Access-Control-Expose-Headers, got %q", optRec.Header().Get("Access-Control-Expose-Headers"))
	}

	// 2. Mint 60s Managed Bridge delegated JWT with full scopes.
	tok, err := auth.SignManagedBridgeToken(auth.ManagedBridgeClaims{
		Audience: "project:proj_123",
		Subject:  "user:u_1",
		Email:    "alice@acme.com",
		Client:   "ChatGPT",
		Scopes:   []string{auth.ScopeSchemaRead, auth.ScopeSchemaWrite, auth.ScopeSiteRead, auth.ScopeSiteWrite, auth.ScopeEntriesRead, auth.ScopeEntriesWrite, auth.ScopeEntriesPublish, auth.ScopeMediaWrite},
	}, []byte(bridgeSecret), time.Now().UTC())
	if err != nil {
		t.Fatalf("SignManagedBridgeToken: %v", err)
	}

	// 3. Protocol version negotiation (2026-07-28).
	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2026-07-28"}}`
	initReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(initBody))
	initReq.Header.Set("Content-Type", "application/json")
	initReq.Header.Set("X-OvertCMS-Bridge-Token", tok)
	initRec := httptest.NewRecorder()
	router.ServeHTTP(initRec, initReq)
	if initRec.Code != http.StatusOK {
		t.Fatalf("initialize status = %d body=%s", initRec.Code, initRec.Body.String())
	}
	if initRec.Header().Get("Mcp-Protocol-Version") != "2026-07-28" {
		t.Fatalf("Mcp-Protocol-Version header = %q, want 2026-07-28", initRec.Header().Get("Mcp-Protocol-Version"))
	}

	// 4. tools/list returns all 14 tools with Title and Annotations.
	listReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`))
	listReq.Header.Set("Content-Type", "application/json")
	listReq.Header.Set("X-OvertCMS-Bridge-Token", tok)
	listRec := httptest.NewRecorder()
	router.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("tools/list status = %d body=%s", listRec.Code, listRec.Body.String())
	}
	var listResp struct {
		Result struct {
			Tools []struct {
				Name        string `json:"name"`
				Title       string `json:"title"`
				Annotations *struct {
					ReadOnlyHint    bool `json:"readOnlyHint"`
					DestructiveHint bool `json:"destructiveHint"`
				} `json:"annotations"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal tools/list: %v", err)
	}
	if len(listResp.Result.Tools) != 14 {
		t.Fatalf("expected 14 tools with full bridge scopes, got %d", len(listResp.Result.Tools))
	}
	for _, tl := range listResp.Result.Tools {
		if tl.Title == "" || tl.Annotations == nil {
			t.Fatalf("tool %q missing title or annotations: %+v", tl.Name, tl)
		}
		if tl.Name == "cms_update_entry" && !tl.Annotations.DestructiveHint {
			t.Fatalf("cms_update_entry must have destructiveHint=true")
		}
		if tl.Name == "cms_batch_entries" && !tl.Annotations.DestructiveHint {
			t.Fatalf("cms_batch_entries must have destructiveHint=true")
		}
	}

	// 5. Wrong project audience MUST be rejected fail-closed!
	badAudTok, _ := auth.SignManagedBridgeToken(auth.ManagedBridgeClaims{
		Audience: "project:proj_OTHER",
		Subject:  "user:u_1",
		Scopes:   []string{auth.ScopeEntriesRead},
	}, []byte(bridgeSecret), time.Now().UTC())
	badReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"ping"}`))
	badReq.Header.Set("Content-Type", "application/json")
	badReq.Header.Set("X-OvertCMS-Bridge-Token", badAudTok)
	badRec := httptest.NewRecorder()
	router.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong-audience bridge token status = %d, want 401", badRec.Code)
	}

	// 6. DELETE /mcp succeeds with 204.
	delReq := httptest.NewRequest(http.MethodDelete, "/mcp", nil)
	delReq.Header.Set("X-OvertCMS-Bridge-Token", tok)
	delRec := httptest.NewRecorder()
	router.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("DELETE /mcp status = %d, want 204", delRec.Code)
	}
}

func TestSelfHostedOAuth21EndToEnd(t *testing.T) {
	eng := newConnectorTestEngine(t, func(cfg *config.Config) {
		cfg.MCPOAuthEnabled = true
		cfg.MCPOAuthIssuer = "https://cms.example.com"
	})
	ctx := context.Background()
	if _, err := eng.SetupInitialOwner(ctx, core.SetupOwnerInput{
		SetupToken:  "test-setup-token-123456",
		Email:       "owner@example.com",
		Password:    "CorrectHorseBatteryStaple99!",
		DisplayName: "Site Owner",
	}); err != nil {
		t.Fatalf("SetupInitialOwner: %v", err)
	}

	router := agent.NewRouter(eng, slog.New(slog.NewJSONHandler(io.Discard, nil)))

	// 1. Unauthenticated POST /mcp returns 401 with RFC 9728 WWW-Authenticate header.
	unauthReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))
	unauthReq.Header.Set("Content-Type", "application/json")
	unauthRec := httptest.NewRecorder()
	router.ServeHTTP(unauthRec, unauthReq)
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth /mcp status = %d, want 401", unauthRec.Code)
	}
	if !strings.Contains(unauthRec.Header().Get("WWW-Authenticate"), "https://cms.example.com/.well-known/oauth-protected-resource") {
		t.Fatalf("missing RFC 9728 WWW-Authenticate header, got %q", unauthRec.Header().Get("WWW-Authenticate"))
	}

	// 2. RFC 9728 + RFC 8414 discovery endpoints.
	prmRec := httptest.NewRecorder()
	router.ServeHTTP(prmRec, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource", nil))
	if prmRec.Code != http.StatusOK || !strings.Contains(prmRec.Body.String(), `"https://cms.example.com/mcp"`) {
		t.Fatalf("unexpected PRM response (%d): %s", prmRec.Code, prmRec.Body.String())
	}
	asmRec := httptest.NewRecorder()
	router.ServeHTTP(asmRec, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-authorization-server", nil))
	if asmRec.Code != http.StatusOK || !strings.Contains(asmRec.Body.String(), `"client_id_metadata_document_supported":true`) {
		t.Fatalf("unexpected ASM response (%d): %s", asmRec.Code, asmRec.Body.String())
	}

	// 3. RFC 7591 Dynamic Client Registration.
	regBody := `{"client_name":"Claude","redirect_uris":["https://claude.ai/api/mcp/auth_callback"],"token_endpoint_auth_method":"none"}`
	regReq := httptest.NewRequest(http.MethodPost, "/oauth/register", strings.NewReader(regBody))
	regReq.Header.Set("Content-Type", "application/json")
	regRec := httptest.NewRecorder()
	router.ServeHTTP(regRec, regReq)
	if regRec.Code != http.StatusCreated {
		t.Fatalf("DCR status = %d body=%s", regRec.Code, regRec.Body.String())
	}
	var regOut struct {
		ClientID string `json:"client_id"`
	}
	_ = json.Unmarshal(regRec.Body.Bytes(), &regOut)
	if regOut.ClientID == "" {
		t.Fatal("expected non-empty client_id from DCR")
	}

	// 4. PKCE authorize consent form POST.
	verifier := "a-very-long-pkce-code-verifier-string-over-43-characters-long-12345"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	form := url.Values{
		"client_id":      {regOut.ClientID},
		"redirect_uri":   {"https://claude.ai/api/mcp/auth_callback"},
		"code_challenge": {challenge},
		"state":          {"xyz"},
		"resource":       {"https://cms.example.com/mcp"},
		"email":          {"owner@example.com"},
		"password":       {"CorrectHorseBatteryStaple99!"},
		"preset":         {"full"},
		"decision":       {"allow"},
	}
	authReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(form.Encode()))
	authReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	authRec := httptest.NewRecorder()
	router.ServeHTTP(authRec, authReq)
	if authRec.Code != http.StatusFound {
		t.Fatalf("authorize POST status = %d body=%s", authRec.Code, authRec.Body.String())
	}
	loc, err := url.Parse(authRec.Header().Get("Location"))
	if err != nil || loc.Query().Get("code") == "" || loc.Query().Get("state") != "xyz" {
		t.Fatalf("unexpected authorize redirect: %s", authRec.Header().Get("Location"))
	}
	code := loc.Query().Get("code")

	// 5. Exchange code + PKCE verifier at /oauth/token.
	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {regOut.ClientID},
		"redirect_uri":  {"https://claude.ai/api/mcp/auth_callback"},
		"code":          {code},
		"code_verifier": {verifier},
	}
	tokReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokForm.Encode()))
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokRec := httptest.NewRecorder()
	router.ServeHTTP(tokRec, tokReq)
	if tokRec.Code != http.StatusOK {
		t.Fatalf("token exchange status = %d body=%s", tokRec.Code, tokRec.Body.String())
	}
	var tokOut struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokOut)
	if !auth.IsSelfHostedMCPToken(tokOut.AccessToken) || tokOut.RefreshToken == "" {
		t.Fatalf("unexpected token response: %+v", tokOut)
	}

	// 6. Call POST /mcp tools/call cms_get_context using the OAuth Bearer token!
	callBody := []byte(`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"cms_get_context","arguments":{}}}`)
	mcpReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(callBody))
	mcpReq.Header.Set("Content-Type", "application/json")
	mcpReq.Header.Set("Authorization", "Bearer "+tokOut.AccessToken)
	mcpRec := httptest.NewRecorder()
	router.ServeHTTP(mcpRec, mcpReq)
	if mcpRec.Code != http.StatusOK || !strings.Contains(mcpRec.Body.String(), `Default Site`) {
		t.Fatalf("MCP call with OAuth token failed (%d): %s", mcpRec.Code, mcpRec.Body.String())
	}

	// 7. Revoke token and confirm subsequent /mcp call fails with 401.
	revReq := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(url.Values{"token": {tokOut.RefreshToken}}.Encode()))
	revReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revRec := httptest.NewRecorder()
	router.ServeHTTP(revRec, revReq)
	if revRec.Code != http.StatusOK {
		t.Fatalf("revoke status = %d, want 200", revRec.Code)
	}

	afterRevReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(callBody))
	afterRevReq.Header.Set("Content-Type", "application/json")
	afterRevReq.Header.Set("Authorization", "Bearer "+tokOut.AccessToken)
	afterRevRec := httptest.NewRecorder()
	router.ServeHTTP(afterRevRec, afterRevReq)
	if afterRevRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after revocation, got %d", afterRevRec.Code)
	}

	// 8. Existing Admin session cookie 1-click consent (with CSRF cookie enforcement & light/dark theme).
	loginRes, err := eng.Login(ctx, core.LoginInput{
		Email:    "owner@example.com",
		Password: "CorrectHorseBatteryStaple99!",
	})
	if err != nil || loginRes == nil || loginRes.AccessToken == "" {
		t.Fatalf("Login for session cookie test: %v", err)
	}
	getQ := url.Values{
		"client_id":             {regOut.ClientID},
		"redirect_uri":          {"https://claude.ai/api/mcp/auth_callback"},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"sess-1"},
	}
	getReq := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+getQ.Encode(), nil)
	getReq.AddCookie(&http.Cookie{Name: "overtcms_access", Value: loginRes.AccessToken})
	getRec := httptest.NewRecorder()
	router.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /oauth/authorize status = %d", getRec.Code)
	}
	bodyHTML := getRec.Body.String()
	if !strings.Contains(bodyHTML, "owner@example.com") || !strings.Contains(bodyHTML, "prefers-color-scheme:dark") {
		t.Fatalf("expected signed-in email and light/dark theme support in consent HTML")
	}
	var csrfCookie *http.Cookie
	for _, c := range getRec.Result().Cookies() {
		if c.Name == "overtcms_oauth_csrf" {
			csrfCookie = c
		}
	}
	if csrfCookie == nil || csrfCookie.Value == "" {
		t.Fatal("expected overtcms_oauth_csrf cookie on signed-in GET /oauth/authorize")
	}

	// Missing CSRF token MUST be rejected.
	badSessionForm := url.Values{
		"client_id":      {regOut.ClientID},
		"redirect_uri":   {"https://claude.ai/api/mcp/auth_callback"},
		"code_challenge": {challenge},
		"state":          {"sess-1"},
		"use_session":    {"1"},
		"preset":         {"content"},
		"decision":       {"allow"},
	}
	badSessReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(badSessionForm.Encode()))
	badSessReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badSessReq.AddCookie(&http.Cookie{Name: "overtcms_access", Value: loginRes.AccessToken})
	badSessRec := httptest.NewRecorder()
	router.ServeHTTP(badSessRec, badSessReq)
	if badSessRec.Code != http.StatusOK || !strings.Contains(badSessRec.Body.String(), "expired") {
		t.Fatalf("expected CSRF failure to re-render error, got status=%d", badSessRec.Code)
	}

	// Valid CSRF cookie + form token succeeds in 1 click!
	badSessionForm.Set("csrf_token", csrfCookie.Value)
	okSessReq := httptest.NewRequest(http.MethodPost, "/oauth/authorize", strings.NewReader(badSessionForm.Encode()))
	okSessReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	okSessReq.AddCookie(&http.Cookie{Name: "overtcms_access", Value: loginRes.AccessToken})
	okSessReq.AddCookie(csrfCookie)
	okSessRec := httptest.NewRecorder()
	router.ServeHTTP(okSessRec, okSessReq)
	if okSessRec.Code != http.StatusFound || !strings.Contains(okSessRec.Header().Get("Location"), "code=ovt_code_") {
		t.Fatalf("expected 1-click session approval redirect with code, got %d loc=%q", okSessRec.Code, okSessRec.Header().Get("Location"))
	}
}

func TestSelfHostedOAuthCookieScopedToOAuthPath(t *testing.T) {
	eng := newConnectorTestEngine(t, func(cfg *config.Config) {
		cfg.MCPOAuthEnabled = true
		cfg.MCPOAuthIssuer = "https://cms.example.com"
	})
	router := agent.NewRouter(eng, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ctx := context.Background()

	if _, err := eng.SetupInitialOwner(ctx, core.SetupOwnerInput{
		SetupToken:  "test-setup-token-123456",
		Email:       "owner@example.com",
		Password:    "StrongPassw0rd!",
		DisplayName: "Site Owner",
	}); err != nil {
		t.Fatalf("SetupInitialOwner: %v", err)
	}
	loginRes, err := eng.Login(ctx, core.LoginInput{
		Email:    "owner@example.com",
		Password: "StrongPassw0rd!",
	})
	if err != nil {
		t.Fatalf("login: %v", err)
	}

	cookieRec := httptest.NewRecorder()
	httpx.SetAuthCookies(cookieRec, eng, loginRes.AccessToken, loginRes.RefreshToken)
	var adminCookie, oauthCookie *http.Cookie
	for _, c := range cookieRec.Result().Cookies() {
		switch c.Name {
		case httpx.CookieAccessToken:
			adminCookie = c
		case httpx.CookieOAuthAccessToken:
			oauthCookie = c
		}
	}
	if adminCookie == nil || adminCookie.Path != "/admin-api" {
		t.Fatalf("expected %s scoped to /admin-api, got %+v", httpx.CookieAccessToken, adminCookie)
	}
	if oauthCookie == nil || oauthCookie.Path != "/oauth" || !oauthCookie.HttpOnly {
		t.Fatalf("expected HttpOnly %s scoped to /oauth, got %+v", httpx.CookieOAuthAccessToken, oauthCookie)
	}

	regRec := httptest.NewRecorder()
	regReq := httptest.NewRequest(http.MethodPost, "/oauth/register", strings.NewReader(`{"client_name":"Claude","redirect_uris":["https://claude.ai/api/mcp/auth_callback"]}`))
	regReq.Header.Set("Content-Type", "application/json")
	router.ServeHTTP(regRec, regReq)
	var regOut struct {
		ClientID string `json:"client_id"`
	}
	if err := json.Unmarshal(regRec.Body.Bytes(), &regOut); err != nil {
		t.Fatalf("decode reg: %v", err)
	}

	verifier := "abcdefghijklmnopqrstuvwxyz0123456789-._~ABCD"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	getQ := url.Values{
		"client_id":             {regOut.ClientID},
		"redirect_uri":          {"https://claude.ai/api/mcp/auth_callback"},
		"response_type":         {"code"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {"oauth-cookie-1"},
	}
	getReq := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+getQ.Encode(), nil)
	getReq.AddCookie(oauthCookie)
	getRec := httptest.NewRecorder()
	router.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK || !strings.Contains(getRec.Body.String(), "owner@example.com") {
		t.Fatalf("expected /oauth/authorize to recognize %s cookie, got status=%d", httpx.CookieOAuthAccessToken, getRec.Code)
	}
}

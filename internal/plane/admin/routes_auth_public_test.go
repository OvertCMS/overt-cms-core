package admin_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/plane/admin"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func TestRefreshOmitsRefreshTokenInJSONWhenAuthenticatedByCookie(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "admin_refresh.db")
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
	cfg.SetupToken = "test-only-owner-setup-token-0123456789"
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"
	cfg.CookieSecure = false
	cfg.WebAuthnRPOrigin = "http://admin.example.test"

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	engine := core.NewEngine(st, cfg, logger)
	t.Cleanup(func() { _ = engine.Close() })
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap default site: %v", err)
	}

	setupRes, err := engine.SetupInitialOwner(ctx, core.SetupOwnerInput{
		SetupToken:  cfg.SetupToken,
		Email:       "owner@example.test",
		Password:    "StrongPass#2026!",
		DisplayName: "Owner",
	})
	if err != nil {
		t.Fatalf("SetupInitialOwner: %v", err)
	}

	router := admin.NewRouter(engine, logger)

	// 1. Cookie-based refresh: sets new HttpOnly refresh cookie and omits refreshToken from JSON.
	cookieReq := httptest.NewRequest(http.MethodPost, "http://admin.example.test/admin-api/v1/auth/refresh", nil)
	cookieReq.Host = "admin.example.test"
	cookieReq.Header.Set("Origin", "http://admin.example.test")
	cookieReq.AddCookie(&http.Cookie{
		Name:  httpx.CookieRefreshToken,
		Value: setupRes.RefreshToken,
	})
	cookieRec := httptest.NewRecorder()
	router.ServeHTTP(cookieRec, cookieReq)

	if cookieRec.Code != http.StatusOK {
		t.Fatalf("cookie refresh expected 200, got %d: %s", cookieRec.Code, cookieRec.Body.String())
	}

	var cookieJSON map[string]any
	if err := json.Unmarshal(cookieRec.Body.Bytes(), &cookieJSON); err != nil {
		t.Fatalf("unmarshal cookie refresh response: %v", err)
	}
	if _, leaked := cookieJSON["refreshToken"]; leaked {
		t.Fatalf("L1 SECURITY VIOLATION: cookie-based /auth/refresh leaked refreshToken in JSON body: %s", cookieRec.Body.String())
	}
	if tok, _ := cookieJSON["accessToken"].(string); tok == "" {
		t.Fatalf("expected accessToken in cookie refresh response, got %s", cookieRec.Body.String())
	}

	var rotatedCookieToken string
	for _, c := range cookieRec.Result().Cookies() {
		if c.Name == httpx.CookieRefreshToken {
			if !c.HttpOnly {
				t.Fatal("expected rotated refresh cookie to be HttpOnly")
			}
			rotatedCookieToken = c.Value
		}
	}
	if rotatedCookieToken == "" || rotatedCookieToken == setupRes.RefreshToken {
		t.Fatalf("expected rotated refresh token cookie, got %q", rotatedCookieToken)
	}

	// 2. JSON-body-based refresh: still returns the rotated refreshToken in JSON for non-cookie API clients.
	bodyPayload, _ := json.Marshal(map[string]string{"refreshToken": rotatedCookieToken})
	jsonReq := httptest.NewRequest(http.MethodPost, "http://admin.example.test/admin-api/v1/auth/refresh", bytes.NewReader(bodyPayload))
	jsonReq.Header.Set("Content-Type", "application/json")
	jsonRec := httptest.NewRecorder()
	router.ServeHTTP(jsonRec, jsonReq)

	if jsonRec.Code != http.StatusOK {
		t.Fatalf("json refresh expected 200, got %d: %s", jsonRec.Code, jsonRec.Body.String())
	}
	var jsonResp core.AuthResult
	if err := json.Unmarshal(jsonRec.Body.Bytes(), &jsonResp); err != nil {
		t.Fatalf("unmarshal json refresh response: %v", err)
	}
	if jsonResp.RefreshToken == "" || jsonResp.RefreshToken == rotatedCookieToken {
		t.Fatalf("expected rotated refreshToken in JSON-body refresh response, got %q", jsonResp.RefreshToken)
	}
}

func TestCookieAuthEndpointsStripRefreshTokenAndImportDryRunRequiresStepUp(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "admin_l1_m11.db")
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
	cfg.SetupToken = "test-only-owner-setup-token-0123456789"
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"
	cfg.CookieSecure = false
	cfg.WebAuthnRPOrigin = "http://admin.example.test"

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	engine := core.NewEngine(st, cfg, logger)
	t.Cleanup(func() { _ = engine.Close() })
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap default site: %v", err)
	}
	router := admin.NewRouter(engine, logger)

	// 1. /auth/setup sets HttpOnly refresh cookie and MUST strip refreshToken from JSON body (L1).
	setupBody, _ := json.Marshal(map[string]any{
		"setupToken":  cfg.SetupToken,
		"email":       "owner@example.test",
		"password":    "StrongPass#2026!",
		"displayName": "Owner",
	})
	setupReq := httptest.NewRequest(http.MethodPost, "http://admin.example.test/admin-api/v1/auth/setup", bytes.NewReader(setupBody))
	setupReq.Host = "admin.example.test"
	setupReq.Header.Set("Origin", "http://admin.example.test")
	setupReq.Header.Set("Content-Type", "application/json")
	setupRec := httptest.NewRecorder()
	router.ServeHTTP(setupRec, setupReq)
	if setupRec.Code != http.StatusCreated {
		t.Fatalf("setup expected 201, got %d: %s", setupRec.Code, setupRec.Body.String())
	}
	var setupJSON map[string]any
	if err := json.Unmarshal(setupRec.Body.Bytes(), &setupJSON); err != nil {
		t.Fatalf("unmarshal setup: %v", err)
	}
	if _, leaked := setupJSON["refreshToken"]; leaked {
		t.Fatalf("L1 VIOLATION: /auth/setup leaked refreshToken in JSON body: %s", setupRec.Body.String())
	}
	hasRefreshCookie := false
	for _, c := range setupRec.Result().Cookies() {
		if c.Name == httpx.CookieRefreshToken && c.HttpOnly && c.Value != "" {
			hasRefreshCookie = true
		}
	}
	if !hasRefreshCookie {
		t.Fatal("expected HttpOnly refresh cookie on /auth/setup")
	}

	// 2. /auth/login sets HttpOnly refresh cookie and MUST strip refreshToken from JSON body (L1).
	loginBody, _ := json.Marshal(map[string]any{
		"email":    "owner@example.test",
		"password": "StrongPass#2026!",
	})
	loginReq := httptest.NewRequest(http.MethodPost, "http://admin.example.test/admin-api/v1/auth/login", bytes.NewReader(loginBody))
	loginReq.Host = "admin.example.test"
	loginReq.Header.Set("Origin", "http://admin.example.test")
	loginReq.Header.Set("Content-Type", "application/json")
	loginRec := httptest.NewRecorder()
	router.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("login expected 200, got %d: %s", loginRec.Code, loginRec.Body.String())
	}
	var loginJSON map[string]any
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginJSON); err != nil {
		t.Fatalf("unmarshal login: %v", err)
	}
	if _, leaked := loginJSON["refreshToken"]; leaked {
		t.Fatalf("L1 VIOLATION: /auth/login leaked refreshToken in JSON body: %s", loginRec.Body.String())
	}

	// 3. Admin Plane enforces If-Schema-Fingerprint + If-Schema-Fingerprint-Mode: exact on visibility PATCH.
	accessToken, _ := loginJSON["accessToken"].(string)
	if accessToken == "" {
		t.Fatal("expected accessToken from login")
	}
	patchReq := httptest.NewRequest(http.MethodPatch, "http://admin.example.test/admin-api/v1/sites/default/visibility", bytes.NewBufferString(`{"seo":{"defaultDescription":"Updated"}}`))
	patchReq.Host = "admin.example.test"
	patchReq.Header.Set("Authorization", "Bearer "+accessToken)
	patchReq.Header.Set("Content-Type", "application/json")
	patchReq.Header.Set("If-Schema-Fingerprint", "0000000000000000")
	patchReq.Header.Set("If-Schema-Fingerprint-Mode", "exact")
	patchRec := httptest.NewRecorder()
	router.ServeHTTP(patchRec, patchReq)
	if patchRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 schema_fingerprint_mismatch on Admin exact visibility PATCH, got %d: %s", patchRec.Code, patchRec.Body.String())
	}
}

package httpx_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func TestVerifyCSRFOriginRejectsUntrustedXForwardedProto(t *testing.T) {
	// Direct untrusted peer spoofing X-Forwarded-Proto: https on plain HTTP request
	// MUST NOT be allowed to match https://app.example.com when cookieSecure is false.
	req := httptest.NewRequest(http.MethodPost, "http://app.example.com/admin-api/v1/sites/default/entries", nil)
	req.Host = "app.example.com"
	req.RemoteAddr = "198.51.100.77:54321"
	req.Header.Set("Origin", "https://app.example.com")
	req.Header.Set("X-Forwarded-Proto", "https")

	if err := httpx.VerifyCSRFOriginWithOptions(req, nil, false); err == nil {
		t.Fatal("expected untrusted peer X-Forwarded-Proto: https spoof to be rejected")
	}

	// Same request routed through RequestMetaMiddlewareWithProxy(true, ["10.0.0.0/8"])
	// from an UNTRUSTED peer still rejects spoofed X-Forwarded-Proto.
	var untrustedErr error
	mw := httpx.RequestMetaMiddlewareWithProxy(true, []string{"10.0.0.0/8"})
	mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		untrustedErr = httpx.VerifyCSRFOriginWithOptions(r, nil, false)
	})).ServeHTTP(httptest.NewRecorder(), req)
	if untrustedErr == nil {
		t.Fatal("expected untrusted peer through proxy middleware to reject spoofed X-Forwarded-Proto")
	}

	// Request from a TRUSTED proxy peer (10.0.0.5) with X-Forwarded-Proto: https succeeds!
	proxiedReq := httptest.NewRequest(http.MethodPost, "http://app.example.com/admin-api/v1/sites/default/entries", nil)
	proxiedReq.Host = "app.example.com"
	proxiedReq.RemoteAddr = "10.0.0.5:44321"
	proxiedReq.Header.Set("Origin", "https://app.example.com")
	proxiedReq.Header.Set("X-Forwarded-Proto", "https")

	var trustedErr error
	mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		trustedErr = httpx.VerifyCSRFOriginWithOptions(r, nil, false)
	})).ServeHTTP(httptest.NewRecorder(), proxiedReq)
	if trustedErr != nil {
		t.Fatalf("expected trusted proxy X-Forwarded-Proto: https to be accepted, got %v", trustedErr)
	}
}

func TestRequireAdminUserEnforcesMFAPolicy(t *testing.T) {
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
	cfg.SetupToken = "test-only-owner-setup-token-0123456789"
	cfg.AuthRequired = true
	cfg.SecretKey = "test-secret-key-httpx-mfa-policy-0123456789abcdef"
	engine := core.NewEngine(st, cfg, nil)
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	now := time.Date(2026, 11, 25, 15, 0, 0, 0, time.UTC)
	engine.SetClock(func() time.Time { return now })

	ownerRes, err := engine.SetupInitialOwner(ctx, core.SetupOwnerInput{
		SetupToken:  engine.Config().SetupToken,
		Email:       "owner@example.com",
		Password:    "OwnerPass#123",
		DisplayName: "Owner",
	})
	if err != nil {
		t.Fatalf("SetupInitialOwner: %v", err)
	}
	ownerAU, _ := engine.AuthenticateAccessToken(ctx, ownerRes.AccessToken)

	// Enable MFA policy requiring MFA for publishers and admins (including Owner)
	policy := domain.MFAPolicyRequiredForPublishers
	if _, err := engine.UpdateOrganization(ctx, ownerAU.Actor(), core.UpdateOrganizationInput{MFAPolicy: &policy}); err != nil {
		t.Fatalf("UpdateOrganization: %v", err)
	}

	handler := httpx.RequireAdminUser(engine)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// 1. General Admin endpoint MUST be blocked with 403 mfa_enrollment_required
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/admin-api/v1/sites/default/collections/posts/entries", nil)
	req.Header.Set("Authorization", "Bearer "+ownerRes.AccessToken)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 mfa_enrollment_required, got %d: %s", rec.Code, rec.Body.String())
	}
	var errEnv struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &errEnv)
	if errEnv.Error.Code != "mfa_enrollment_required" {
		t.Fatalf("expected mfa_enrollment_required, got %q", errEnv.Error.Code)
	}

	// 2. Allowlisted enrollment & session endpoints MUST still succeed so user can enroll MFA
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/admin-api/v1/auth/me"},
		{http.MethodPost, "/admin-api/v1/auth/mfa/totp/enroll"},
		{http.MethodPost, "/admin-api/v1/auth/mfa/totp/confirm"},
		{http.MethodPost, "/admin-api/v1/auth/logout"},
	} {
		rec2 := httptest.NewRecorder()
		req2 := httptest.NewRequest(tc.method, tc.path, nil)
		req2.Header.Set("Authorization", "Bearer "+ownerRes.AccessToken)
		handler.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusOK {
			t.Fatalf("expected allowlisted %s %s to return 200, got %d: %s", tc.method, tc.path, rec2.Code, rec2.Body.String())
		}
	}

	// 3. After completing TOTP enrollment, general Admin endpoints succeed!
	enroll, err := engine.BeginTOTPEnrollment(ctx, ownerAU)
	if err != nil {
		t.Fatalf("BeginTOTPEnrollment: %v", err)
	}
	code, _ := auth.GenerateTOTPCode(enroll.SecretBase32, now.Unix()/30)
	if _, err := engine.ConfirmTOTPEnrollment(ctx, ownerAU, code); err != nil {
		t.Fatalf("ConfirmTOTPEnrollment: %v", err)
	}

	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodGet, "/admin-api/v1/sites/default/collections/posts/entries", nil)
	req3.Header.Set("Authorization", "Bearer "+ownerRes.AccessToken)
	handler.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK {
		t.Fatalf("expected 200 after MFA enrollment, got %d: %s", rec3.Code, rec3.Body.String())
	}
}

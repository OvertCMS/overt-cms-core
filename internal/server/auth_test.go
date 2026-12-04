package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

func doAuthReq(t *testing.T, method, targetURL string, body any, headers map[string]string, cookies ...*http.Cookie) (*http.Response, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, targetURL, r)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request %s %s: %v", method, targetURL, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp, data
}

func makeTinyPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	img.Set(0, 0, color.RGBA{R: 12, G: 34, B: 56, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func TestOwnerSetupDisabledWithoutOperatorToken(t *testing.T) {
	srv, _ := setupTestServer(t, func(cfg *config.Config) {
		cfg.SetupToken = ""
		cfg.Planes = []string{config.PlaneAdmin}
		cfg.AdminBind = "127.0.0.1:0"
	})
	statusResp, statusBody := doAuthReq(t, http.MethodGet, "http://"+srv.Addr("admin")+"/admin-api/v1/auth/status", nil, nil)
	if statusResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 auth/status, got %d: %s", statusResp.StatusCode, statusBody)
	}
	var st struct {
		SetupRequired        bool `json:"setupRequired"`
		SetupTokenRequired   bool `json:"setupTokenRequired"`
		SetupTokenConfigured bool `json:"setupTokenConfigured"`
	}
	if err := json.Unmarshal(statusBody, &st); err != nil {
		t.Fatalf("decode auth/status: %v", err)
	}
	if !st.SetupRequired || !st.SetupTokenRequired || st.SetupTokenConfigured {
		t.Fatalf("unexpected auth/status when setup token is unset: %+v", st)
	}
	resp, body := doAuthReq(t, http.MethodPost, "http://"+srv.Addr("admin")+"/admin-api/v1/auth/setup", map[string]any{
		"email": "owner@example.com", "password": "TestPassword#123",
	}, nil)
	env := assertCanonicalError(t, resp, body, http.StatusForbidden)
	if env.Error.Code != "setup_token_required" {
		t.Fatalf("unexpected bootstrap error %s", env.Error.Code)
	}
}

func TestEndToEndSecurityPlanesRBAC2FAKillSwitchAndAudit(t *testing.T) {
	srv, engine := setupTestServer(t, func(cfg *config.Config) {
		cfg.AuthRequired = true
		cfg.CookieSecure = false
		cfg.SecretKey = "0123456789abcdef0123456789abcdef"
		cfg.Planes = []string{config.PlaneDelivery, config.PlaneAgent, config.PlaneAdmin}
		cfg.DeliveryBind = "127.0.0.1:0"
		cfg.AgentBind = "127.0.0.1:0"
		cfg.AdminBind = "127.0.0.1:0"
	})

	deliveryBase := "http://" + srv.Addr("delivery")
	agentBase := "http://" + srv.Addr("agent")
	adminBase := "http://" + srv.Addr("admin")

	now := time.Date(2026, 11, 25, 14, 0, 0, 0, time.UTC)
	engine.SetClock(func() time.Time { return now })

	// 1. Public discovery works without auth; protected Agent & Admin endpoints require auth.
	resp, body := doAuthReq(t, http.MethodGet, agentBase+"/.well-known/agent-cms.json", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected public discovery 200, got %d: %s", resp.StatusCode, body)
	}
	resp, body = doAuthReq(t, http.MethodGet, agentBase+"/agent/v1/schema", nil, nil)
	assertCanonicalError(t, resp, body, http.StatusUnauthorized)

	resp, body = doAuthReq(t, http.MethodGet, adminBase+"/admin-api/v1/sites", nil, nil)
	assertCanonicalError(t, resp, body, http.StatusUnauthorized)

	for _, token := range []string{"", "incorrect-operator-token"} {
		resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/setup", map[string]any{
			"email": "owner@overtcms.test", "password": "SuperSecret#1234", "setupToken": token,
		}, nil)
		env := assertCanonicalError(t, resp, body, http.StatusForbidden)
		if env.Error.Code != "setup_token_required" {
			t.Fatalf("unexpected bootstrap error %s", env.Error.Code)
		}
	}

	// 2. Bootstrap Initial Owner via Admin Plane
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/setup", map[string]any{
		"setupToken":  "test-only-owner-setup-token-0123456789",
		"email":       "owner@overtcms.test",
		"password":    "SuperSecret#1234",
		"displayName": "Org Owner",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup owner expected 201, got %d: %s", resp.StatusCode, body)
	}
	var ownerAuth core.AuthResult
	if err := json.Unmarshal(body, &ownerAuth); err != nil {
		t.Fatalf("unmarshal owner auth: %v", err)
	}
	ownerCookies := resp.Cookies()
	ownerHdr := map[string]string{"Authorization": "Bearer " + ownerAuth.AccessToken}

	// Repeat setup returns 409 setup_already_completed
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/setup", map[string]any{
		"setupToken": "test-only-owner-setup-token-0123456789",
		"email":      "second@overtcms.test",
		"password":   "SuperSecret#1234",
	}, nil)
	env := assertCanonicalError(t, resp, body, http.StatusConflict)
	if env.Error.Code != "setup_already_completed" {
		t.Fatalf("expected setup_already_completed, got %s", env.Error.Code)
	}

	// 3. Cross-plane credential isolation: Human JWT rejected on Agent Plane!
	resp, body = doAuthReq(t, http.MethodGet, agentBase+"/agent/v1/schema", nil, ownerHdr)
	env = assertCanonicalError(t, resp, body, http.StatusUnauthorized)
	if env.Error.Code != "invalid_api_key" {
		t.Fatalf("expected invalid_api_key for human JWT on Agent Plane, got %s", env.Error.Code)
	}
	// Human cookie rejected on Agent Plane too!
	resp, body = doAuthReq(t, http.MethodGet, agentBase+"/agent/v1/schema", nil, nil, ownerCookies...)
	assertCanonicalError(t, resp, body, http.StatusUnauthorized)

	// 4. Cookie-authenticated Admin mutation requires CSRF Origin header!
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/post-types", map[string]any{
		"slug":         "posts",
		"singularName": "Post",
		"pluralName":   "Posts",
		"kind":         "collection",
		"fields": []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: "string", Required: true},
		},
	}, nil, ownerCookies...)
	assertCanonicalError(t, resp, body, http.StatusForbidden)

	// With matching Origin header, cookie-authenticated mutation succeeds!
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/post-types", map[string]any{
		"slug":         "posts",
		"singularName": "Post",
		"pluralName":   "Posts",
		"kind":         "collection",
		"fields": []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: "string", Required: true},
		},
	}, map[string]string{"Origin": adminBase}, ownerCookies...)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create posts post-type expected 201, got %d: %s", resp.StatusCode, body)
	}

	// Create a second post type ("pages") to test per-post-type allowlists
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/post-types", map[string]any{
		"slug":         "pages",
		"singularName": "Page",
		"pluralName":   "Pages",
		"kind":         "collection",
		"fields": []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: "string", Required: true},
		},
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create pages post-type expected 201, got %d: %s", resp.StatusCode, body)
	}

	// 5. Enroll Owner in TOTP 2FA -> verify login challenge + TOTP replay blocked + Step-Up MFA required for schema_admin!
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/mfa/totp/enroll", nil, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("totp enroll expected 200, got %d: %s", resp.StatusCode, body)
	}
	var totpEnroll auth.TOTPEnrollment
	_ = json.Unmarshal(body, &totpEnroll)

	code0, _ := auth.GenerateTOTPCode(totpEnroll.SecretBase32, now.Unix()/30)
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/mfa/totp/confirm", map[string]any{
		"code": code0,
	}, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("totp confirm expected 200, got %d: %s", resp.StatusCode, body)
	}

	// Login triggers 2FA challenge
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/login", map[string]any{
		"email":    "owner@overtcms.test",
		"password": "SuperSecret#1234",
	}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login challenge expected 200, got %d: %s", resp.StatusCode, body)
	}
	var mfaChallenge core.AuthResult
	_ = json.Unmarshal(body, &mfaChallenge)
	if !mfaChallenge.MFARequired || mfaChallenge.MFAChallengeToken == "" {
		t.Fatalf("expected mfaRequired challenge, got %s", body)
	}

	// Replaying code0 is REJECTED (401)!
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/mfa/verify", map[string]any{
		"mfaChallengeToken": mfaChallenge.MFAChallengeToken,
		"method":            "totp",
		"totpCode":          code0,
	}, nil)
	assertCanonicalError(t, resp, body, http.StatusUnauthorized)

	// Advance 30s and complete 2FA login
	now = now.Add(30 * time.Second)
	code1, _ := auth.GenerateTOTPCode(totpEnroll.SecretBase32, now.Unix()/30)
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/mfa/verify", map[string]any{
		"mfaChallengeToken": mfaChallenge.MFAChallengeToken,
		"method":            "totp",
		"totpCode":          code1,
	}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("mfa verify expected 200, got %d: %s", resp.StatusCode, body)
	}
	var ownerSession2 core.AuthResult
	_ = json.Unmarshal(body, &ownerSession2)
	if ownerSession2.RefreshToken != "" {
		t.Fatalf("L1 violation: /auth/mfa/verify leaked refreshToken in JSON body")
	}
	var ownerRefreshTok string
	for _, c := range resp.Cookies() {
		if c.Name == httpx.CookieRefreshToken && c.Value != "" {
			ownerRefreshTok = c.Value
			break
		}
	}

	// Advance clock by 20m (past 15m StepUpMFATTL), refresh token so JWT is still valid, and try issuing schema_admin key -> 403 step_up_mfa_required!
	now = now.Add(20 * time.Minute)
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/refresh", map[string]any{
		"refreshToken": ownerRefreshTok,
	}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("refresh expected 200, got %d: %s", resp.StatusCode, body)
	}
	var refreshedOwner core.AuthResult
	_ = json.Unmarshal(body, &refreshedOwner)
	ownerHdr = map[string]string{"Authorization": "Bearer " + refreshedOwner.AccessToken}

	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/api-keys", map[string]any{
		"name":   "Schema Admin Key",
		"preset": auth.PresetSchemaAdmin,
	}, ownerHdr)
	env = assertCanonicalError(t, resp, body, http.StatusForbidden)
	if env.Error.Code != "step_up_mfa_required" {
		t.Fatalf("expected step_up_mfa_required, got %s", env.Error.Code)
	}

	// Complete Step-Up MFA -> issuing schema_admin key now SUCCEEDS!
	code2, _ := auth.GenerateTOTPCode(totpEnroll.SecretBase32, now.Unix()/30)
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/mfa/step-up", map[string]any{
		"method":   "totp",
		"totpCode": code2,
	}, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("step-up expected 200, got %d: %s", resp.StatusCode, body)
	}
	var stepUp core.StepUpMFAResult
	_ = json.Unmarshal(body, &stepUp)
	ownerHdr = map[string]string{"Authorization": "Bearer " + stepUp.AccessToken}

	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/api-keys", map[string]any{
		"name":   "Schema Admin Key",
		"preset": auth.PresetSchemaAdmin,
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create schema_admin key expected 201, got %d: %s", resp.StatusCode, body)
	}
	var schemaAdminKeyRes core.CreateAPIKeyResult
	_ = json.Unmarshal(body, &schemaAdminKeyRes)

	// 6. Create scoped agent_drafter key restricted to posts:write ONLY + rate limit 20 RPM + daily write cap 3
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/api-keys", map[string]any{
		"name":               "Restricted Drafter",
		"preset":             auth.PresetAgentDrafter,
		"allowedPostTypes":   map[string]string{"posts": "write"},
		"rateLimitRpm":       20,
		"dailyWriteCap":      3,
		"dailyMediaBytesCap": 50, // tiny cap to verify daily media cap enforcement
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create drafter key expected 201, got %d: %s", resp.StatusCode, body)
	}
	var drafterKeyRes core.CreateAPIKeyResult
	_ = json.Unmarshal(body, &drafterKeyRes)
	drafterHdr := map[string]string{"Authorization": "Bearer " + drafterKeyRes.PlaintextKey}

	// ListAPIKeys NEVER returns plaintext or secretHash!
	resp, body = doAuthReq(t, http.MethodGet, adminBase+"/admin-api/v1/sites/default/api-keys", nil, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list api keys expected 200, got %d: %s", resp.StatusCode, body)
	}
	if strings.Contains(string(body), drafterKeyRes.PlaintextKey) || strings.Contains(string(body), "secretHash") {
		t.Fatalf("ListAPIKeys leaked secret material: %s", body)
	}

	// Cross-plane isolation: Agent API key rejected on Admin Plane!
	resp, body = doAuthReq(t, http.MethodGet, adminBase+"/admin-api/v1/sites", nil, drafterHdr)
	assertCanonicalError(t, resp, body, http.StatusUnauthorized)

	// Scope escalation denied: agent_drafter CAN create draft in "posts"
	resp, body = doAuthReq(t, http.MethodPost, agentBase+"/agent/v1/collections/posts/entries", map[string]any{
		"data": map[string]any{"title": "Agent Draft Post"},
	}, drafterHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("drafter create draft expected 201, got %d: %s", resp.StatusCode, body)
	}
	var createdDraft struct {
		Entry domain.Entry `json:"entry"`
	}
	_ = json.Unmarshal(body, &createdDraft)

	// agent_drafter CANNOT publish (403 insufficient_scope)
	resp, body = doAuthReq(t, http.MethodPost, agentBase+"/agent/v1/collections/posts/entries/"+createdDraft.Entry.ID+"/publish", nil, drafterHdr)
	env = assertCanonicalError(t, resp, body, http.StatusForbidden)
	if env.Error.Code != "insufficient_scope" {
		t.Fatalf("expected insufficient_scope, got %s", env.Error.Code)
	}

	// agent_drafter CANNOT edit schema (403 insufficient_scope)
	resp, body = doAuthReq(t, http.MethodPost, agentBase+"/agent/v1/schema/components", map[string]any{
		"slug":   "cta",
		"label":  "CTA",
		"fields": []schema.FieldDefinition{{Key: "label", Label: "Label", Type: "string"}},
	}, drafterHdr)
	env = assertCanonicalError(t, resp, body, http.StatusForbidden)
	if env.Error.Code != "insufficient_scope" {
		t.Fatalf("expected insufficient_scope on schema edit, got %s", env.Error.Code)
	}

	// agent_drafter CANNOT access unallowed post type "pages" (403 post_type_not_allowed)
	resp, body = doAuthReq(t, http.MethodGet, agentBase+"/agent/v1/collections/pages/entries", nil, drafterHdr)
	env = assertCanonicalError(t, resp, body, http.StatusForbidden)
	if env.Error.Code != "post_type_not_allowed" {
		t.Fatalf("expected post_type_not_allowed, got %s", env.Error.Code)
	}

	// Daily media byte cap enforced (tiny PNG > 50 bytes -> 429 rate_limited)
	{
		var mpBuf bytes.Buffer
		mw := multipart.NewWriter(&mpBuf)
		h := make(textproto.MIMEHeader)
		h.Set("Content-Disposition", `form-data; name="file"; filename="tiny.png"`)
		h.Set("Content-Type", "image/png")
		pw, _ := mw.CreatePart(h)
		_, _ = pw.Write(makeTinyPNG(t, 4, 4))
		_ = mw.Close()

		req, _ := http.NewRequest(http.MethodPost, agentBase+"/agent/v1/media", &mpBuf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("Authorization", "Bearer "+drafterKeyRes.PlaintextKey)
		mResp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("media upload request: %v", err)
		}
		mBody, _ := io.ReadAll(mResp.Body)
		_ = mResp.Body.Close()
		assertCanonicalError(t, mResp, mBody, http.StatusTooManyRequests)
	}

	// Revoked API key is rejected IMMEDIATELY (401 api_key_revoked)!
	resp, body = doAuthReq(t, http.MethodDelete, adminBase+"/admin-api/v1/sites/default/api-keys/"+drafterKeyRes.APIKey.ID, nil, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke key expected 200, got %d: %s", resp.StatusCode, body)
	}
	resp, body = doAuthReq(t, http.MethodGet, agentBase+"/agent/v1/collections/posts/entries", nil, drafterHdr)
	env = assertCanonicalError(t, resp, body, http.StatusUnauthorized)
	if env.Error.Code != "api_key_revoked" {
		t.Fatalf("expected api_key_revoked, got %s", env.Error.Code)
	}

	// 7. Create agent_publisher key with RPM=2 and verify 429 + Retry-After, plus CIDR IP allowlist rejection
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/api-keys", map[string]any{
		"name":         "Publisher RPM Key",
		"preset":       auth.PresetAgentPublisher,
		"rateLimitRpm": 2,
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create publisher key expected 201, got %d: %s", resp.StatusCode, body)
	}
	var pubKeyRes core.CreateAPIKeyResult
	_ = json.Unmarshal(body, &pubKeyRes)
	pubHdr := map[string]string{"Authorization": "Bearer " + pubKeyRes.PlaintextKey}

	// Publish entry using agent_publisher (request 1 of 2)
	resp, body = doAuthReq(t, http.MethodPost, agentBase+"/agent/v1/collections/posts/entries/"+createdDraft.Entry.ID+"/publish", map[string]any{
		"expectedVersion": createdDraft.Entry.Version,
	}, pubHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("publisher publish expected 200, got %d: %s", resp.StatusCode, body)
	}
	// Request 2 of 2 succeeds
	resp, body = doAuthReq(t, http.MethodGet, agentBase+"/agent/v1/collections/posts/entries", nil, pubHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("req 2 expected 200, got %d: %s", resp.StatusCode, body)
	}
	// Request 3 of 2 -> 429 rate_limited + Retry-After header!
	resp, body = doAuthReq(t, http.MethodGet, agentBase+"/agent/v1/collections/posts/entries", nil, pubHdr)
	assertCanonicalError(t, resp, body, http.StatusTooManyRequests)
	if resp.Header.Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429 response")
	}

	// IP allowlist mismatch -> 403 ip_not_allowed
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/api-keys", map[string]any{
		"name":       "IP Restricted Key",
		"preset":     auth.PresetAgentDrafter,
		"allowedIps": []string{"203.0.113.0/24"},
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create ip-restricted api key expected 201, got %d: %s", resp.StatusCode, body)
	}
	var ipKeyRes core.CreateAPIKeyResult
	_ = json.Unmarshal(body, &ipKeyRes)
	resp, body = doAuthReq(t, http.MethodGet, agentBase+"/agent/v1/schema", nil, map[string]string{
		"Authorization": "Bearer " + ipKeyRes.PlaintextKey,
	})
	env = assertCanonicalError(t, resp, body, http.StatusForbidden)
	if env.Error.Code != "ip_not_allowed" {
		t.Fatalf("expected ip_not_allowed, got %s", env.Error.Code)
	}

	// 8. Agent Kill Switch (`agent_writes_paused`): blocks Agent writes (503) while Admin editors AND Public Delivery keep working!
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/agent-writes/pause", nil, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("pause agent writes expected 200, got %d: %s", resp.StatusCode, body)
	}

	schemaAdminHdr := map[string]string{"Authorization": "Bearer " + schemaAdminKeyRes.PlaintextKey}
	resp, body = doAuthReq(t, http.MethodPost, agentBase+"/agent/v1/collections/posts/entries", map[string]any{
		"data": map[string]any{"title": "Blocked During Pause"},
	}, schemaAdminHdr)
	env = assertCanonicalError(t, resp, body, http.StatusServiceUnavailable)
	if env.Error.Code != "agent_writes_paused" {
		t.Fatalf("expected agent_writes_paused, got %s", env.Error.Code)
	}

	// Admin human editor CAN still create & publish while Agent writes are paused!
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/collections/posts/entries", map[string]any{
		"status": "published",
		"data":   map[string]any{"title": "Human Post During Kill Switch"},
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("human create during pause expected 201, got %d: %s", resp.StatusCode, body)
	}

	// Public Delivery Plane STILL serves published entries at 100% availability!
	resp, body = doAuthReq(t, http.MethodGet, deliveryBase+"/delivery/v1/posts", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delivery posts expected 200 during kill switch, got %d: %s", resp.StatusCode, body)
	}

	// 9. 5-Role RBAC: Writer A & Writer B ownership + Writer CANNOT publish live!
	inviteAndAccept := func(email, role string, allowedPT []string) core.AuthResult {
		resp, body := doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/invitations", map[string]any{
			"email":            email,
			"role":             role,
			"allowedPostTypes": allowedPT,
		}, ownerHdr)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("invite %s expected 201, got %d: %s", email, resp.StatusCode, body)
		}
		var inv core.CreateInvitationResult
		_ = json.Unmarshal(body, &inv)

		resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/invitations/accept", map[string]any{
			"token":       inv.InviteToken,
			"password":    "MemberSecret#123",
			"displayName": email,
		}, nil)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("accept %s expected 201, got %d: %s", email, resp.StatusCode, body)
		}
		var res core.AuthResult
		_ = json.Unmarshal(body, &res)
		return res
	}

	writerA := inviteAndAccept("writer-a@overtcms.test", auth.RoleWriter, []string{"posts"})
	writerB := inviteAndAccept("writer-b@overtcms.test", auth.RoleWriter, []string{"posts"})
	writerAHdr := map[string]string{"Authorization": "Bearer " + writerA.AccessToken}
	writerBHdr := map[string]string{"Authorization": "Bearer " + writerB.AccessToken}

	// Writer A creates own draft in "posts"
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/collections/posts/entries", map[string]any{
		"data": map[string]any{"title": "Writer A Draft"},
	}, writerAHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("writer A create draft expected 201, got %d: %s", resp.StatusCode, body)
	}
	var writerADraft struct {
		Entry domain.Entry `json:"entry"`
	}
	_ = json.Unmarshal(body, &writerADraft)

	// Writer A CAN edit own draft
	resp, body = doAuthReq(t, http.MethodPatch, adminBase+"/admin-api/v1/sites/default/collections/posts/entries/"+writerADraft.Entry.ID, map[string]any{
		"expectedVersion": writerADraft.Entry.Version,
		"data":            map[string]any{"title": "Writer A Draft v2"},
	}, writerAHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("writer A edit own draft expected 200, got %d: %s", resp.StatusCode, body)
	}

	// Writer B CANNOT edit Writer A's draft (403 forbidden_not_owner)!
	resp, body = doAuthReq(t, http.MethodPatch, adminBase+"/admin-api/v1/sites/default/collections/posts/entries/"+writerADraft.Entry.ID, map[string]any{
		"expectedVersion": 2,
		"data":            map[string]any{"title": "Hijacked by Writer B"},
	}, writerBHdr)
	env = assertCanonicalError(t, resp, body, http.StatusForbidden)
	if env.Error.Code != "forbidden_not_owner" {
		t.Fatalf("expected forbidden_not_owner, got %s", env.Error.Code)
	}

	// Writer A CANNOT publish live (403 insufficient_permissions)!
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/collections/posts/entries/"+writerADraft.Entry.ID+"/publish", nil, writerAHdr)
	env = assertCanonicalError(t, resp, body, http.StatusForbidden)
	if env.Error.Code != "insufficient_permissions" {
		t.Fatalf("expected insufficient_permissions for writer publish, got %s", env.Error.Code)
	}

	// Writer A restricted by allowedPostTypes=["posts"] CANNOT access "pages" (403 post_type_not_allowed)!
	resp, body = doAuthReq(t, http.MethodGet, adminBase+"/admin-api/v1/sites/default/collections/pages/entries", nil, writerAHdr)
	env = assertCanonicalError(t, resp, body, http.StatusForbidden)
	if env.Error.Code != "post_type_not_allowed" {
		t.Fatalf("expected post_type_not_allowed for writer on pages, got %s", env.Error.Code)
	}

	// 10. Refresh token reuse revokes entire session family via HTTP!
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/refresh", map[string]any{
		"refreshToken": ownerRefreshTok, // already rotated earlier!
	}, nil)
	env = assertCanonicalError(t, resp, body, http.StatusUnauthorized)
	if env.Error.Code != "session_compromised" {
		t.Fatalf("expected session_compromised on refresh reuse, got %s", env.Error.Code)
	}
	// Owner's current access token in that family is now immediately invalidated!
	resp, body = doAuthReq(t, http.MethodGet, adminBase+"/admin-api/v1/audit-logs", nil, ownerHdr)
	assertCanonicalError(t, resp, body, http.StatusUnauthorized)

	// 11. Delivery Plane STILL runs at 100% availability even when Owner is locked out & Agent writes are paused!
	resp, body = doAuthReq(t, http.MethodGet, deliveryBase+"/delivery/v1/posts", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delivery posts expected 200 even after admin lockout, got %d: %s", resp.StatusCode, body)
	}

	// 12. Re-login Owner cleanly (advance 30s for new TOTP code) and verify immutable audit logs + NDJSON export!
	now = now.Add(30 * time.Second)
	code3, _ := auth.GenerateTOTPCode(totpEnroll.SecretBase32, now.Unix()/30)
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/login", map[string]any{
		"email":    "owner@overtcms.test",
		"password": "SuperSecret#1234",
		"totpCode": code3,
	}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("owner relogin expected 200, got %d: %s", resp.StatusCode, body)
	}
	var relogin core.AuthResult
	_ = json.Unmarshal(body, &relogin)
	ownerHdr = map[string]string{"Authorization": "Bearer " + relogin.AccessToken}

	resp, body = doAuthReq(t, http.MethodGet, adminBase+"/admin-api/v1/audit-logs?limit=50", nil, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list audit logs expected 200, got %d: %s", resp.StatusCode, body)
	}
	var auditList core.ListAuditLogsResult
	if err := json.Unmarshal(body, &auditList); err != nil {
		t.Fatalf("unmarshal audit logs: %v", err)
	}
	seenActions := map[string]bool{}
	for _, rec := range auditList.Logs {
		seenActions[rec.Action] = true
	}
	for _, want := range []string{
		"auth.setup_owner",
		"auth.mfa.totp_enrolled",
		"api_key.created",
		"api_key.revoked",
		"site.agent_writes_paused",
		"auth.session.compromised",
		"entry.created",
		"entry.published",
	} {
		if !seenActions[want] {
			t.Fatalf("expected audit log action %q to be recorded; got actions: %+v", want, seenActions)
		}
	}

	// Export valid NDJSON
	resp, body = doAuthReq(t, http.MethodGet, adminBase+"/admin-api/v1/audit-logs/export", nil, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("audit export expected 200, got %d: %s", resp.StatusCode, body)
	}
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/x-ndjson") {
		t.Fatalf("expected application/x-ndjson, got %q", resp.Header.Get("Content-Type"))
	}
	lines := strings.Split(strings.TrimSpace(string(body)), "\n")
	if len(lines) < 8 {
		t.Fatalf("expected >=8 NDJSON lines, got %d", len(lines))
	}
	for i, line := range lines {
		var rec domain.AuditLog
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("invalid NDJSON line %d: %v", i, err)
		}
	}
}

func TestDeliveryPlaneOptionalAPIKeyRequirement(t *testing.T) {
	srv, engine := setupTestServer(t, func(cfg *config.Config) {
		cfg.AuthRequired = true
		cfg.DeliveryRequireAPIKey = true
		cfg.SecretKey = "0123456789abcdef0123456789abcdef"
		cfg.Planes = []string{config.PlaneDelivery}
		cfg.DeliveryBind = "127.0.0.1:0"
	})
	deliveryBase := "http://" + srv.Addr("delivery")

	// Unauthenticated delivery request is rejected when DeliveryRequireAPIKey=true
	resp, body := doAuthReq(t, http.MethodGet, deliveryBase+"/delivery/v1/site", nil, nil)
	assertCanonicalError(t, resp, body, http.StatusUnauthorized)

	// Issue a public_read API key directly via Engine and verify Delivery succeeds!
	keyRes, err := engine.CreateAPIKey(context.Background(), "default", domain.Actor{
		Kind: domain.ActorKindSystem, ID: "system", Name: "System",
	}, core.CreateAPIKeyInput{
		Name:   "Public Frontend Key",
		Preset: auth.PresetPublicRead,
	})
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}

	resp, body = doAuthReq(t, http.MethodGet, deliveryBase+"/delivery/v1/site", nil, map[string]string{
		"Authorization": "Bearer " + keyRes.PlaintextKey,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delivery with public_read key expected 200, got %d: %s", resp.StatusCode, body)
	}
}

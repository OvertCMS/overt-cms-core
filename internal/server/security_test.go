package server_test

import (
	"bytes"
	"context"
	"encoding/json"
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

func TestServerSecurityRegressions(t *testing.T) {
	srv, engine := setupTestServer(t, func(cfg *config.Config) {
		cfg.MediaLocalDir = t.TempDir()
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

	// Bootstrap initial owner & verify Cache-Control: no-store + Pragma: no-cache on /auth/setup.
	resp, body := doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/setup", map[string]any{
		"setupToken":  "test-only-owner-setup-token-0123456789",
		"email":       "owner@example.test",
		"password":    "OwnerPass#2026!",
		"displayName": "Site Owner",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup owner expected 201, got %d: %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Pragma") != "no-cache" {
		t.Fatalf("expected Cache-Control: no-store & Pragma: no-cache on /auth/setup, got cc=%q pragma=%q",
			resp.Header.Get("Cache-Control"), resp.Header.Get("Pragma"))
	}
	var ownerSetup core.AuthResult
	_ = json.Unmarshal(body, &ownerSetup)
	ownerHdr := map[string]string{"Authorization": "Bearer " + ownerSetup.AccessToken}

	// Enable multi-locale (en, fr) on default site.
	resp, body = doAuthReq(t, http.MethodPatch, adminBase+"/admin-api/v1/sites/default", map[string]any{
		"locales":       []string{"en", "fr"},
		"defaultLocale": "en",
	}, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("enable locales expected 200, got %d: %s", resp.StatusCode, body)
	}

	// Create posts & secret-notes post types.
	for _, slug := range []string{"posts", "secret-notes"} {
		resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/post-types", map[string]any{
			"slug":         slug,
			"singularName": slug,
			"pluralName":   slug,
			"kind":         "collection",
			"fields": []schema.FieldDefinition{
				{Key: "title", Label: "Title", Type: "string", Required: true},
				{Key: "slug", Label: "Slug", Type: "slug"},
			},
		}, ownerHdr)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create post type %s expected 201, got %d: %s", slug, resp.StatusCode, body)
		}
	}

	// Enroll Owner in TOTP 2FA.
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

	// Login with 2FA -> verify Cache-Control: no-store & cookies.
	now = now.Add(30 * time.Second)
	code1, _ := auth.GenerateTOTPCode(totpEnroll.SecretBase32, now.Unix()/30)
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/login", map[string]any{
		"email":    "owner@example.test",
		"password": "OwnerPass#2026!",
		"totpCode": code1,
	}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login with totp expected 200, got %d: %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Pragma") != "no-cache" {
		t.Fatalf("expected no-store headers on /auth/login, got cc=%q pragma=%q", resp.Header.Get("Cache-Control"), resp.Header.Get("Pragma"))
	}
	var ownerAuth core.AuthResult
	_ = json.Unmarshal(body, &ownerAuth)
	ownerCookies := resp.Cookies()

	// =========================================================================
	// Attack 8: Cookie-authenticated /auth/refresh CSRF protection + Sec-Fetch-Site
	// =========================================================================
	// Missing Origin header on cookie-authenticated /auth/refresh -> 403 csrf_origin_missing.
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/refresh", nil, nil, ownerCookies...)
	env := assertCanonicalError(t, resp, body, http.StatusForbidden)
	if env.Error.Code != "csrf_origin_missing" {
		t.Fatalf("expected csrf_origin_missing on cookie /auth/refresh, got %s", env.Error.Code)
	}
	// Mismatched Origin -> 403 csrf_origin_mismatch.
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/refresh", nil, map[string]string{
		"Origin": "https://evil.attacker.example",
	}, ownerCookies...)
	env = assertCanonicalError(t, resp, body, http.StatusForbidden)
	if env.Error.Code != "csrf_origin_mismatch" {
		t.Fatalf("expected csrf_origin_mismatch on evil Origin, got %s", env.Error.Code)
	}
	// Sec-Fetch-Site: cross-site -> 403 csrf_cross_site even with matching Origin.
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/refresh", nil, map[string]string{
		"Origin":         adminBase,
		"Sec-Fetch-Site": "cross-site",
	}, ownerCookies...)
	env = assertCanonicalError(t, resp, body, http.StatusForbidden)
	if env.Error.Code != "csrf_cross_site" {
		t.Fatalf("expected csrf_cross_site, got %s", env.Error.Code)
	}
	// Matching Origin succeeds and emits Cache-Control: no-store.
	now = now.Add(20 * time.Minute) // make step-up MFA stale (>15m) for attacks 3 & 4!
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/refresh", nil, map[string]string{
		"Origin": adminBase,
	}, ownerCookies...)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cookie refresh with valid Origin expected 200, got %d: %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Pragma") != "no-cache" {
		t.Fatalf("expected no-store on /auth/refresh, got cc=%q pragma=%q", resp.Header.Get("Cache-Control"), resp.Header.Get("Pragma"))
	}
	var staleOwnerAuth core.AuthResult
	_ = json.Unmarshal(body, &staleOwnerAuth)
	staleOwnerHdr := map[string]string{"Authorization": "Bearer " + staleOwnerAuth.AccessToken}

	// Verify OIDC callback rejects missing/mismatched overtcms_oidc_state cookie (401 invalid_oidc_state).
	resp, body = doAuthReq(t, http.MethodGet, adminBase+"/admin-api/v1/auth/oidc/callback?state=forged&code=123", nil, nil)
	env = assertCanonicalError(t, resp, body, http.StatusUnauthorized)
	if env.Error.Code != "invalid_oidc_state" {
		t.Fatalf("expected invalid_oidc_state when state cookie absent, got %s", env.Error.Code)
	}

	// =========================================================================
	// Attack 3: Whitespace scope step-up MFA bypass (scopes: [" schema:write "])
	// =========================================================================
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/api-keys", map[string]any{
		"name":   "Sneaky Whitespace Scope Key",
		"preset": " agent_drafter ",
		"scopes": []string{" schema:write "},
	}, staleOwnerHdr)
	env = assertCanonicalError(t, resp, body, http.StatusForbidden)
	if env.Error.Code != "step_up_mfa_required" {
		t.Fatalf("expected step_up_mfa_required on whitespace-padded scope key, got %s", env.Error.Code)
	}

	// =========================================================================
	// Attack 4: Unprotected WebAuthn registration blocked without step-up MFA when TOTP active
	// =========================================================================
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/webauthn/register/begin", nil, staleOwnerHdr)
	env = assertCanonicalError(t, resp, body, http.StatusForbidden)
	if env.Error.Code != "step_up_mfa_required" {
		t.Fatalf("expected step_up_mfa_required on webauthn register/begin with stale MFA, got %s", env.Error.Code)
	}

	// Perform fresh Step-Up MFA so Owner can create test keys & users.
	code2, _ := auth.GenerateTOTPCode(totpEnroll.SecretBase32, now.Unix()/30)
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/mfa/step-up", map[string]any{
		"method":   "totp",
		"totpCode": code2,
	}, staleOwnerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("step-up expected 200, got %d: %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on /auth/mfa/step-up, got %q", resp.Header.Get("Cache-Control"))
	}
	var stepUpRes core.StepUpMFAResult
	_ = json.Unmarshal(body, &stepUpRes)
	ownerHdr = map[string]string{"Authorization": "Bearer " + stepUpRes.AccessToken}

	// Create API keys: drafterA (dailyWriteCap=100), drafterB (dailyWriteCap=3 for batch cap test), publisher.
	createKey := func(payload map[string]any) core.CreateAPIKeyResult {
		r, b := doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/api-keys", payload, ownerHdr)
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("create api key failed: %d %s", r.StatusCode, b)
		}
		var out core.CreateAPIKeyResult
		_ = json.Unmarshal(b, &out)
		return out
	}

	drafterAKey := createKey(map[string]any{
		"name":             "Drafter A",
		"preset":           auth.PresetAgentDrafter,
		"allowedPostTypes": map[string]string{"posts": "write"},
	})
	drafterBKey := createKey(map[string]any{
		"name":          "Drafter B Capped",
		"preset":        auth.PresetAgentDrafter,
		"dailyWriteCap": 3,
	})
	publisherKey := createKey(map[string]any{
		"name":   "Publisher",
		"preset": auth.PresetAgentPublisher,
	})
	drafterAHdr := map[string]string{"Authorization": "Bearer " + drafterAKey.PlaintextKey}
	drafterBHdr := map[string]string{"Authorization": "Bearer " + drafterBKey.PlaintextKey}
	publisherHdr := map[string]string{"Authorization": "Bearer " + publisherKey.PlaintextKey}

	// Invite Writer A, Writer B, and Viewer.
	inviteAndAccept := func(email, role string, allowedPT []string) core.AuthResult {
		r, b := doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/invitations", map[string]any{
			"email":            email,
			"role":             role,
			"allowedPostTypes": allowedPT,
		}, ownerHdr)
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("invite %s expected 201, got %d: %s", email, r.StatusCode, b)
		}
		var inv core.CreateInvitationResult
		_ = json.Unmarshal(b, &inv)

		r, b = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/invitations/accept", map[string]any{
			"token":       inv.InviteToken,
			"password":    "MemberPass#2026!",
			"displayName": email,
		}, nil)
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("accept %s expected 201, got %d: %s", email, r.StatusCode, b)
		}
		if r.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("expected Cache-Control: no-store on /invitations/accept, got %q", r.Header.Get("Cache-Control"))
		}
		var res core.AuthResult
		_ = json.Unmarshal(b, &res)
		return res
	}

	writerA := inviteAndAccept("writer-a@example.test", auth.RoleWriter, []string{"posts"})
	writerB := inviteAndAccept("writer-b@example.test", auth.RoleWriter, []string{"posts"})
	viewer := inviteAndAccept("viewer@example.test", auth.RoleViewer, nil)
	writerAHdr := map[string]string{"Authorization": "Bearer " + writerA.AccessToken}
	writerBHdr := map[string]string{"Authorization": "Bearer " + writerB.AccessToken}
	viewerHdr := map[string]string{"Authorization": "Bearer " + viewer.AccessToken}

	// =========================================================================
	// Attack 1: Cross-actor Idempotency-Key replay & GET /operations/{key} exfiltration blocked
	// =========================================================================
	resp, body = doAuthReq(t, http.MethodPost, agentBase+"/agent/v1/collections/posts/entries", map[string]any{
		"data": map[string]any{"title": "Key A Secret Entry", "slug": "key-a-secret"},
	}, map[string]string{
		"Authorization":            "Bearer " + drafterAKey.PlaintextKey,
		httpx.HeaderIdempotencyKey: "shared-idem-key-1",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("drafter A create expected 201, got %d: %s", resp.StatusCode, body)
	}
	var entryA struct {
		Entry domain.Entry `json:"entry"`
	}
	_ = json.Unmarshal(body, &entryA)

	// Drafter B sending the EXACT same Idempotency-Key MUST NOT replay Key A's secret response!
	resp, body = doAuthReq(t, http.MethodPost, agentBase+"/agent/v1/collections/posts/entries", map[string]any{
		"data": map[string]any{"title": "Key B Entry", "slug": "key-b-entry"},
	}, map[string]string{
		"Authorization":            "Bearer " + drafterBKey.PlaintextKey,
		httpx.HeaderIdempotencyKey: "shared-idem-key-1",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("drafter B with same idempotency key expected 201 (isolated actor scope), got %d: %s", resp.StatusCode, body)
	}
	if resp.Header.Get(httpx.HeaderIdempotencyReplayed) == "true" || strings.Contains(string(body), "Key A Secret Entry") {
		t.Fatalf("SECURITY VIOLATION: cross-actor Idempotency-Key replay leaked Key A data: %s", body)
	}

	// Publisher (different actor) trying to GET /agent/v1/operations/shared-idem-key-1 MUST get 404!
	resp, body = doAuthReq(t, http.MethodGet, agentBase+"/agent/v1/operations/shared-idem-key-1", nil, publisherHdr)
	assertCanonicalError(t, resp, body, http.StatusNotFound)

	// Drafter A CAN read its own operation and sees ONLY its own response.
	resp, body = doAuthReq(t, http.MethodGet, agentBase+"/agent/v1/operations/shared-idem-key-1", nil, drafterAHdr)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Key A Secret Entry") {
		t.Fatalf("drafter A own operation lookup failed: %d %s", resp.StatusCode, body)
	}

	// =========================================================================
	// Attack 2: Whitespace publish escalation ("status": " published ")
	// =========================================================================
	// 2a. Agent REST create
	resp, body = doAuthReq(t, http.MethodPost, agentBase+"/agent/v1/collections/posts/entries", map[string]any{
		"status": " published ",
		"data":   map[string]any{"title": "Sneaky Published", "slug": "sneaky-pub-1"},
	}, drafterAHdr)
	env = assertCanonicalError(t, resp, body, http.StatusForbidden)
	if env.Error.Code != "insufficient_scope" {
		t.Fatalf("expected insufficient_scope on agent whitespace publish, got %s", env.Error.Code)
	}
	// 2b. Agent batch create
	resp, body = doAuthReq(t, http.MethodPost, agentBase+"/agent/v1/collections/posts/batch", map[string]any{
		"items": []map[string]any{
			{"op": "create", "status": " published ", "data": map[string]any{"title": "Sneaky Batch Pub"}},
		},
	}, drafterAHdr)
	env = assertCanonicalError(t, resp, body, http.StatusForbidden)
	if env.Error.Code != "insufficient_scope" {
		t.Fatalf("expected insufficient_scope on agent batch whitespace publish, got %s", env.Error.Code)
	}
	// 2c. MCP cms_create_entry & cms_batch_entries
	mcpReq := func(hdr map[string]string, rawBody string) (*http.Response, []byte) {
		req, _ := http.NewRequest(http.MethodPost, agentBase+"/mcp", strings.NewReader(rawBody))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("mcp req failed: %v", err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		return r, b
	}
	resp, body = mcpReq(drafterAHdr, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"cms_create_entry","arguments":{"postType":"posts","status":" published ","data":{"title":"MCP Sneaky"}}}}`)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"isError":true`) || !strings.Contains(string(body), "insufficient_scope") {
		t.Fatalf("expected MCP whitespace publish blocked with insufficient_scope, got %d %s", resp.StatusCode, body)
	}
	resp, body = mcpReq(drafterAHdr, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"cms_batch_entries","arguments":{"postType":"posts","items":[{"op":"create","status":" scheduled ","data":{"title":"MCP Batch Sneaky"}}]}}}`)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"isError":true`) || !strings.Contains(string(body), "insufficient_scope") {
		t.Fatalf("expected MCP batch whitespace publish blocked with insufficient_scope, got %d %s", resp.StatusCode, body)
	}
	// 2d. Admin Writer REST create & batch create
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/collections/posts/entries", map[string]any{
		"status": " published ",
		"data":   map[string]any{"title": "Writer Sneaky Pub"},
	}, writerAHdr)
	env = assertCanonicalError(t, resp, body, http.StatusForbidden)
	if env.Error.Code != "insufficient_permissions" {
		t.Fatalf("expected insufficient_permissions on writer whitespace publish, got %s", env.Error.Code)
	}
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/collections/posts/batch", map[string]any{
		"items": []map[string]any{
			{"op": "create", "status": " published ", "data": map[string]any{"title": "Writer Batch Sneaky Pub"}},
		},
	}, writerAHdr)
	env = assertCanonicalError(t, resp, body, http.StatusForbidden)
	if env.Error.Code != "insufficient_permissions" {
		t.Fatalf("expected insufficient_permissions on writer batch whitespace publish, got %s", env.Error.Code)
	}

	// =========================================================================
	// Attack 5: Multi-locale Writer ownership bypass on PATCH .../entries/{slug}?locale=...
	// =========================================================================
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/collections/posts/entries", map[string]any{
		"locale": "en",
		"slug":   "shared-slug",
		"data":   map[string]any{"title": "Writer A EN Original", "slug": "shared-slug"},
	}, writerAHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("writer A EN create expected 201, got %d: %s", resp.StatusCode, body)
	}
	var writerAEN struct {
		Entry domain.Entry `json:"entry"`
	}
	_ = json.Unmarshal(body, &writerAEN)

	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/collections/posts/entries", map[string]any{
		"locale": "fr",
		"slug":   "shared-slug",
		"data":   map[string]any{"title": "Writer B FR Original", "slug": "shared-slug"},
	}, writerBHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("writer B FR create expected 201, got %d: %s", resp.StatusCode, body)
	}
	var writerBFR struct {
		Entry domain.Entry `json:"entry"`
	}
	_ = json.Unmarshal(body, &writerBFR)

	// Writer B PATCHing shared-slug?locale=fr MUST update ONLY Writer B's FR entry, NEVER Writer A's EN entry!
	resp, body = doAuthReq(t, http.MethodPatch, adminBase+"/admin-api/v1/sites/default/collections/posts/entries/shared-slug?locale=fr", map[string]any{
		"expectedVersion": writerBFR.Entry.Version,
		"data":            map[string]any{"title": "Writer B FR Updated"},
	}, writerBHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("writer B FR patch expected 200, got %d: %s", resp.StatusCode, body)
	}
	// Verify Writer A's EN entry was NOT overwritten!
	enCheck, err := engine.GetEntry(context.Background(), "default", "posts", writerAEN.Entry.ID, "en")
	if err != nil || enCheck.DraftData["title"] != "Writer A EN Original" {
		t.Fatalf("SECURITY VIOLATION: multi-locale slug bypass modified Writer A EN entry: %+v err=%v", enCheck, err)
	}
	// Writer B trying to PATCH shared-slug?locale=en MUST get 403 forbidden_not_owner!
	resp, body = doAuthReq(t, http.MethodPatch, adminBase+"/admin-api/v1/sites/default/collections/posts/entries/shared-slug?locale=en", map[string]any{
		"expectedVersion": writerAEN.Entry.Version,
		"data":            map[string]any{"title": "Hijacked EN"},
	}, writerBHdr)
	env = assertCanonicalError(t, resp, body, http.StatusForbidden)
	if env.Error.Code != "forbidden_not_owner" {
		t.Fatalf("expected forbidden_not_owner for Writer B on EN entry, got %s", env.Error.Code)
	}

	// Also verify Admin allowedPostTypes filtering hides secret-notes from Writer A!
	resp, body = doAuthReq(t, http.MethodGet, adminBase+"/admin-api/v1/sites/default/post-types", nil, writerAHdr)
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), "secret-notes") {
		t.Fatalf("expected secret-notes hidden from writer A post-types list, got %d %s", resp.StatusCode, body)
	}
	resp, body = doAuthReq(t, http.MethodGet, adminBase+"/admin-api/v1/sites/default/post-types/secret-notes", nil, writerAHdr)
	assertCanonicalError(t, resp, body, http.StatusForbidden)

	// =========================================================================
	// Attack 6: agent_drafter setting unpublishAt on published entry or tampering with scheduled entry
	// =========================================================================
	resp, body = doAuthReq(t, http.MethodPost, agentBase+"/agent/v1/collections/posts/entries", map[string]any{
		"status": "published",
		"data":   map[string]any{"title": "Live Post", "slug": "live-post"},
	}, publisherHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("publisher create live post expected 201, got %d: %s", resp.StatusCode, body)
	}
	var livePost struct {
		Entry domain.Entry `json:"entry"`
	}
	_ = json.Unmarshal(body, &livePost)

	resp, body = doAuthReq(t, http.MethodPost, agentBase+"/agent/v1/collections/posts/entries", map[string]any{
		"status":      "scheduled",
		"scheduledAt": now.Add(1 * time.Hour).Format(time.RFC3339),
		"data":        map[string]any{"title": "Scheduled Post", "slug": "sched-post"},
	}, publisherHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("publisher create scheduled post expected 201, got %d: %s", resp.StatusCode, body)
	}
	var schedPost struct {
		Entry domain.Entry `json:"entry"`
	}
	_ = json.Unmarshal(body, &schedPost)

	// Drafter A setting unpublishAt on published entry -> 403!
	resp, body = doAuthReq(t, http.MethodPatch, agentBase+"/agent/v1/collections/posts/entries/"+livePost.Entry.ID, map[string]any{
		"expectedVersion": livePost.Entry.Version,
		"unpublishAt":     now.Add(2 * time.Hour).Format(time.RFC3339),
	}, drafterAHdr)
	assertCanonicalError(t, resp, body, http.StatusForbidden)

	// Drafter A editing scheduled entry -> 403!
	resp, body = doAuthReq(t, http.MethodPatch, agentBase+"/agent/v1/collections/posts/entries/"+schedPost.Entry.ID, map[string]any{
		"expectedVersion": schedPost.Entry.Version,
		"data":            map[string]any{"title": "Tampered Scheduled"},
	}, drafterAHdr)
	assertCanonicalError(t, resp, body, http.StatusForbidden)

	// Same via MCP cms_update_entry -> isError: true!
	resp, body = mcpReq(drafterAHdr, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"cms_update_entry","arguments":{"postType":"posts","idOrSlug":"`+schedPost.Entry.ID+`","expectedVersion":1,"data":{"title":"MCP Tampered Scheduled"}}}}`)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"isError":true`) {
		t.Fatalf("expected MCP drafter edit of scheduled entry blocked, got %d %s", resp.StatusCode, body)
	}

	// =========================================================================
	// Attack 7: Batch API charging len(items) against dailyWriteCap (50x bypass blocked)
	// =========================================================================
	// drafterBKey has dailyWriteCap=3 and already used 1 write above (remaining: 2).
	// A batch of 3 items MUST be rejected with 429 rate_limited!
	resp, body = doAuthReq(t, http.MethodPost, agentBase+"/agent/v1/collections/posts/batch", map[string]any{
		"items": []map[string]any{
			{"op": "create", "data": map[string]any{"title": "B1", "slug": "b1"}},
			{"op": "create", "data": map[string]any{"title": "B2", "slug": "b2"}},
			{"op": "create", "data": map[string]any{"title": "B3", "slug": "b3"}},
		},
	}, drafterBHdr)
	assertCanonicalError(t, resp, body, http.StatusTooManyRequests)

	// Same via MCP cms_batch_entries -> rate_limited!
	resp, body = mcpReq(drafterBHdr, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"cms_batch_entries","arguments":{"postType":"posts","items":[{"op":"create","data":{"title":"M1"}},{"op":"create","data":{"title":"M2"}},{"op":"create","data":{"title":"M3"}}]}}}`)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"isError":true`) || !strings.Contains(string(body), "rate_limited") {
		t.Fatalf("expected MCP batch exceeding dailyWriteCap blocked with rate_limited, got %d %s", resp.StatusCode, body)
	}

	// =========================================================================
	// Attack 9: Viewer blocked from minting preview tokens (403)
	// =========================================================================
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/collections/posts/entries/"+writerAEN.Entry.ID+"/preview-token", nil, viewerHdr)
	env = assertCanonicalError(t, resp, body, http.StatusForbidden)
	if env.Error.Code != "insufficient_permissions" {
		t.Fatalf("expected insufficient_permissions for viewer preview-token, got %s", env.Error.Code)
	}

	// Owner mints preview token with Idempotency-Key -> GET /operations/{key} MUST redact pv_... token!
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/collections/posts/entries/"+writerAEN.Entry.ID+"/preview-token", nil, map[string]string{
		"Authorization":            ownerHdr["Authorization"],
		httpx.HeaderIdempotencyKey: "mint-preview-op-1",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("owner preview-token expected 201, got %d: %s", resp.StatusCode, body)
	}
	var pvRes core.PreviewTokenResult
	_ = json.Unmarshal(body, &pvRes)
	resp, body = doAuthReq(t, http.MethodGet, adminBase+"/admin-api/v1/sites/default/operations/mint-preview-op-1", nil, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin get operation expected 200, got %d: %s", resp.StatusCode, body)
	}
	if strings.Contains(string(body), pvRes.Token) || !strings.Contains(string(body), "[REDACTED_PREVIEW_TOKEN]") {
		t.Fatalf("expected preview token redacted in operations lookup, got %s", body)
	}

	// =========================================================================
	// Attack 10: ?dryRun=true does NOT write to operations; ?dryRun=yes returns 400
	// =========================================================================
	resp, body = doAuthReq(t, http.MethodPost, agentBase+"/agent/v1/collections/posts/entries?dryRun=true", map[string]any{
		"data": map[string]any{"title": "Dry Run Entry", "slug": "dry-run-only"},
	}, map[string]string{
		"Authorization":            "Bearer " + drafterAKey.PlaintextKey,
		httpx.HeaderIdempotencyKey: "dry-run-no-op-record",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("dryRun=true expected 200, got %d: %s", resp.StatusCode, body)
	}
	// Operation MUST NOT exist!
	resp, body = doAuthReq(t, http.MethodGet, agentBase+"/agent/v1/operations/dry-run-no-op-record", nil, drafterAHdr)
	assertCanonicalError(t, resp, body, http.StatusNotFound)

	// Malformed ?dryRun=yes MUST return 400 invalid_query_param (NOT silently create entry)!
	resp, body = doAuthReq(t, http.MethodPost, agentBase+"/agent/v1/collections/posts/entries?dryRun=yes", map[string]any{
		"data": map[string]any{"title": "Should Never Create", "slug": "should-never-create"},
	}, drafterAHdr)
	env = assertCanonicalError(t, resp, body, http.StatusBadRequest)
	if env.Error.Code != "invalid_query_param" {
		t.Fatalf("expected invalid_query_param on ?dryRun=yes, got %s", env.Error.Code)
	}
	if _, err := engine.GetEntry(context.Background(), "default", "posts", "should-never-create", ""); err == nil {
		t.Fatal("SECURITY VIOLATION: malformed ?dryRun=yes created an entry!")
	}

	// =========================================================================
	// Attack 11: Delivery canonical cache key, Vary: X-Preview-Token, invalid depth, media CSP/Disposition
	// =========================================================================
	resp1, body1 := doAuthReq(t, http.MethodGet, deliveryBase+"/delivery/v1/posts/live-post?cb=11111", nil, nil)
	if resp1.StatusCode != http.StatusOK || resp1.Header.Get("X-OvertCMS-Cache") != "MISS" {
		t.Fatalf("expected 200 MISS on first delivery request, got %d cache=%q body=%s", resp1.StatusCode, resp1.Header.Get("X-OvertCMS-Cache"), body1)
	}
	if !strings.Contains(resp1.Header.Get("Vary"), httpx.HeaderPreviewToken) {
		t.Fatalf("expected Vary to contain %s, got %q", httpx.HeaderPreviewToken, resp1.Header.Get("Vary"))
	}
	// Different unknown query param (?cb=22222) MUST hit the SAME canonical cache entry!
	resp2, _ := doAuthReq(t, http.MethodGet, deliveryBase+"/delivery/v1/posts/live-post?cb=22222", nil, nil)
	if resp2.StatusCode != http.StatusOK || resp2.Header.Get("X-OvertCMS-Cache") != "HIT" {
		t.Fatalf("expected 200 HIT on cache-busting query param ?cb=22222, got %d cache=%q", resp2.StatusCode, resp2.Header.Get("X-OvertCMS-Cache"))
	}
	// Invalid depth on single-entry route -> 400 invalid_depth.
	resp, body = doAuthReq(t, http.MethodGet, deliveryBase+"/delivery/v1/posts/live-post?depth=-1", nil, nil)
	env = assertCanonicalError(t, resp, body, http.StatusBadRequest)
	if env.Error.Code != "invalid_depth" {
		t.Fatalf("expected invalid_depth on ?depth=-1, got %s", env.Error.Code)
	}

	// Upload a PDF/text document and verify Content-Security-Policy: sandbox + Content-Disposition: attachment!
	{
		var mpBuf bytes.Buffer
		mw := multipart.NewWriter(&mpBuf)
		h := make(textproto.MIMEHeader)
		h.Set("Content-Disposition", `form-data; name="file"; filename="report.pdf"`)
		h.Set("Content-Type", "application/pdf")
		pw, _ := mw.CreatePart(h)
		_, _ = pw.Write([]byte("%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n"))
		_ = mw.Close()

		req, _ := http.NewRequest(http.MethodPost, adminBase+"/admin-api/v1/sites/default/media", &mpBuf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("Authorization", ownerHdr["Authorization"])
		mResp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("upload pdf: %v", err)
		}
		mBody, _ := io.ReadAll(mResp.Body)
		_ = mResp.Body.Close()
		if mResp.StatusCode != http.StatusCreated {
			t.Fatalf("upload pdf expected 201, got %d %s", mResp.StatusCode, mBody)
		}
		var upRes core.UploadMediaResult
		_ = json.Unmarshal(mBody, &upRes)

		dlResp, _ := doAuthReq(t, http.MethodGet, deliveryBase+upRes.Asset.URL, nil, nil)
		if dlResp.StatusCode != http.StatusOK {
			t.Fatalf("download pdf expected 200, got %d", dlResp.StatusCode)
		}
		if !strings.Contains(dlResp.Header.Get("Content-Security-Policy"), "sandbox") {
			t.Fatalf("expected sandbox CSP header on media delivery, got %q", dlResp.Header.Get("Content-Security-Policy"))
		}
		if !strings.HasPrefix(dlResp.Header.Get("Content-Disposition"), "attachment;") {
			t.Fatalf("expected Content-Disposition: attachment on PDF media, got %q", dlResp.Header.Get("Content-Disposition"))
		}
	}

	// =========================================================================
	// Attack 12: MCP idempotencyKey dedup, unknown field rejection, JSON-RPC "id": null on parse error
	// =========================================================================
	// 12a. Parse error emits "id": null (never omitted!)
	resp, body = mcpReq(drafterAHdr, `{not valid json`)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"id":null`) {
		t.Fatalf("expected JSON-RPC parse error with explicit \"id\":null, got %d %s", resp.StatusCode, body)
	}
	// 12b. Invalid id token type (boolean) -> -32600 with "id": null
	resp, body = mcpReq(drafterAHdr, `{"jsonrpc":"2.0","id":true,"method":"ping"}`)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `-32600`) || !strings.Contains(string(body), `"id":null`) {
		t.Fatalf("expected -32600 on boolean id, got %d %s", resp.StatusCode, body)
	}
	// 12c. notifications/initialized WITH an id returns normal JSON-RPC result {}
	resp, body = mcpReq(drafterAHdr, `{"jsonrpc":"2.0","id":99,"method":"notifications/initialized"}`)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"id":99`) || !strings.Contains(string(body), `"result":{}`) {
		t.Fatalf("expected 200 result {} for notifications/initialized with id, got %d %s", resp.StatusCode, body)
	}
	// 12d. Unknown field {"dryrun": true} rejected strictly by DisallowUnknownFields!
	resp, body = mcpReq(drafterAHdr, `{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"cms_create_entry","arguments":{"postType":"posts","dryrun":true,"data":{"title":"Typo DryRun","slug":"typo-dryrun"}}}}`)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"isError":true`) || !strings.Contains(string(body), "invalid_arguments") {
		t.Fatalf("expected unknown field dryrun rejected with invalid_arguments, got %d %s", resp.StatusCode, body)
	}
	if _, err := engine.GetEntry(context.Background(), "default", "posts", "typo-dryrun", ""); err == nil {
		t.Fatal("SECURITY VIOLATION: unknown field 'dryrun' silently created an entry!")
	}
	// 12e. cms_create_entry with idempotencyKey deduplicates cleanly on retry!
	createPayload := `{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"cms_create_entry","arguments":{"postType":"posts","idempotencyKey":"mcp-idem-1","data":{"title":"MCP Idempotent","slug":"mcp-idempotent"}}}}`
	_, mcpBody1 := mcpReq(drafterAHdr, createPayload)
	_, mcpBody2 := mcpReq(drafterAHdr, createPayload)
	var rpc1, rpc2 struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	_ = json.Unmarshal(mcpBody1, &rpc1)
	_ = json.Unmarshal(mcpBody2, &rpc2)
	if rpc1.Result.IsError || rpc2.Result.IsError || rpc1.Result.Content[0].Text != rpc2.Result.Content[0].Text {
		t.Fatalf("expected identical idempotent MCP responses:\n1: %s\n2: %s", mcpBody1, mcpBody2)
	}

	// =========================================================================
	// Attack 13: Presigned local upload staging prevents overwriting a ready asset after /complete
	// =========================================================================
	pngBytes := makeTinyPNG(t, 8, 8)
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/media/upload-intent", map[string]any{
		"filename":    "staged.png",
		"contentType": "image/png",
		"byteSize":    len(pngBytes),
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("upload-intent expected 201, got %d: %s", resp.StatusCode, body)
	}
	var intentRes core.UploadIntentResult
	_ = json.Unmarshal(body, &intentRes)

	// Upload real PNG to staged URL.
	putReq, _ := http.NewRequest(http.MethodPut, adminBase+intentRes.Upload.URL, bytes.NewReader(pngBytes))
	putReq.Header.Set("Content-Type", "image/png")
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil {
		t.Fatalf("put staged upload: %v", err)
	}
	_, _ = io.Copy(io.Discard, putResp.Body)
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("staged PUT expected 200, got %d", putResp.StatusCode)
	}

	// Complete upload -> promotes to ready asset.
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/media/"+intentRes.Asset.ID+"/complete", nil, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("complete upload expected 200, got %d: %s", resp.StatusCode, body)
	}

	// Attacker replays presigned PUT URL with different bytes AFTER /complete -> MUST be rejected with 409!
	overwriteReq, _ := http.NewRequest(http.MethodPut, adminBase+intentRes.Upload.URL, bytes.NewReader([]byte("evil-overwrite-bytes")))
	overwriteReq.Header.Set("Content-Type", "image/png")
	overwriteResp, err := http.DefaultClient.Do(overwriteReq)
	if err != nil {
		t.Fatalf("overwrite put: %v", err)
	}
	overwriteBody, _ := io.ReadAll(overwriteResp.Body)
	_ = overwriteResp.Body.Close()
	assertCanonicalError(t, overwriteResp, overwriteBody, http.StatusConflict)

	// Confirm delivered bytes are still the original verified PNG!
	dlResp, dlBody := doAuthReq(t, http.MethodGet, deliveryBase+"/delivery/v1/media/"+intentRes.Asset.ID, nil, nil)
	if dlResp.StatusCode != http.StatusOK || !bytes.Equal(dlBody, pngBytes) {
		t.Fatalf("expected original PNG bytes intact after rejected overwrite, got status=%d len=%d", dlResp.StatusCode, len(dlBody))
	}
}

func TestAuthenticatedDeliveryHeadersAndGating(t *testing.T) {
	srv, engine := setupTestServer(t, func(cfg *config.Config) {
		cfg.MediaLocalDir = t.TempDir()
		cfg.AuthRequired = true
		cfg.DeliveryRequireAPIKey = true
		cfg.SecretKey = "0123456789abcdef0123456789abcdef"
		cfg.Planes = []string{config.PlaneDelivery, config.PlaneAgent}
		cfg.DeliveryBind = "127.0.0.1:0"
		cfg.AgentBind = "127.0.0.1:0"
	})
	deliveryBase := "http://" + srv.Addr("delivery")
	agentBase := "http://" + srv.Addr("agent")

	ctx := context.Background()
	sysActor := domain.Actor{Kind: domain.ActorKindSystem, ID: "system", Name: "System"}
	for _, slug := range []string{"posts", "private-docs"} {
		if _, err := engine.CreatePostType(ctx, "default", core.CreatePostTypeInput{
			Slug:         slug,
			SingularName: slug,
			PluralName:   slug,
			Fields: []schema.FieldDefinition{
				{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
				{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug},
			},
		}); err != nil {
			t.Fatalf("create post type %s: %v", slug, err)
		}
		if _, err := engine.CreateEntry(ctx, "default", slug, sysActor, core.CreateEntryInput{
			Status: domain.EntryStatusPublished,
			Data:   map[string]any{"title": "Published " + slug, "slug": "item-1"},
		}); err != nil {
			t.Fatalf("create entry %s: %v", slug, err)
		}
	}

	mediaRes, err := engine.UploadMedia(ctx, "default", sysActor, core.UploadMediaInput{
		Filename: "private.png",
		Data:     makeTinyPNG(t, 4, 4),
	})
	if err != nil {
		t.Fatalf("upload media: %v", err)
	}

	// Issue a public_read key restricted to "posts" ONLY.
	keyRes, err := engine.CreateAPIKey(ctx, "default", sysActor, core.CreateAPIKeyInput{
		Name:             "Posts Frontend Key",
		Preset:           auth.PresetPublicRead,
		AllowedPostTypes: map[string]string{"posts": "read"},
	})
	if err != nil {
		t.Fatalf("create key: %v", err)
	}
	hdr := map[string]string{"Authorization": "Bearer " + keyRes.PlaintextKey}

	// /llms.txt is gated when DeliveryRequireAPIKey=true!
	resp, body := doAuthReq(t, http.MethodGet, agentBase+"/llms.txt", nil, nil)
	assertCanonicalError(t, resp, body, http.StatusUnauthorized)
	resp, body = doAuthReq(t, http.MethodGet, agentBase+"/llms.txt", nil, hdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated /llms.txt expected 200, got %d %s", resp.StatusCode, body)
	}

	// Authenticated Delivery enforces allowedPostTypes (private-docs -> 403)!
	resp, body = doAuthReq(t, http.MethodGet, deliveryBase+"/delivery/v1/private-docs", nil, hdr)
	env := assertCanonicalError(t, resp, body, http.StatusForbidden)
	if env.Error.Code != "post_type_not_allowed" {
		t.Fatalf("expected post_type_not_allowed on restricted delivery post type, got %s", env.Error.Code)
	}

	// Authenticated Delivery emits Cache-Control: private, max-age=60, Vary: Authorization + X-Preview-Token, and NO Surrogate-Key!
	resp, body = doAuthReq(t, http.MethodGet, deliveryBase+"/delivery/v1/posts/item-1", nil, hdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated delivery entry expected 200, got %d %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Cache-Control") != "private, max-age=60" {
		t.Fatalf("expected Cache-Control: private, max-age=60, got %q", resp.Header.Get("Cache-Control"))
	}
	vary := resp.Header.Get("Vary")
	if !strings.Contains(vary, "Authorization") || !strings.Contains(vary, httpx.HeaderPreviewToken) {
		t.Fatalf("expected Vary to contain Authorization and X-Preview-Token, got %q", vary)
	}
	if resp.Header.Get(httpx.HeaderSurrogateKey) != "" {
		t.Fatalf("expected Surrogate-Key suppressed on authenticated delivery, got %q", resp.Header.Get(httpx.HeaderSurrogateKey))
	}

	// Authenticated Delivery media emits private Cache-Control, Vary: Authorization, CSP sandbox, and NO Surrogate-Key!
	resp, _ = doAuthReq(t, http.MethodGet, deliveryBase+mediaRes.Asset.URL, nil, hdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated delivery media expected 200, got %d", resp.StatusCode)
	}
	if resp.Header.Get("Cache-Control") != "private, max-age=60" || !strings.Contains(resp.Header.Get("Vary"), "Authorization") || resp.Header.Get(httpx.HeaderSurrogateKey) != "" {
		t.Fatalf("unexpected authenticated media headers: cc=%q vary=%q sk=%q",
			resp.Header.Get("Cache-Control"), resp.Header.Get("Vary"), resp.Header.Get(httpx.HeaderSurrogateKey))
	}
}

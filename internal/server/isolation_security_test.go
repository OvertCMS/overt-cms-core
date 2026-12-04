package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/media"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

func TestFullStackSecurityAndIsolation(t *testing.T) {
	srv, engine := setupTestServer(t, func(cfg *config.Config) {
		cfg.MediaLocalDir = t.TempDir()
		cfg.AuthRequired = true
		cfg.CookieSecure = false
		cfg.SecretKey = "0123456789abcdef0123456789abcdef"
		cfg.Planes = []string{config.PlaneDelivery, config.PlaneAgent, config.PlaneAdmin}
		cfg.DeliveryBind = "127.0.0.1:0"
		cfg.AgentBind = "127.0.0.1:0"
		cfg.AdminBind = "127.0.0.1:0"
		cfg.OIDCIssuer = "https://idp.example.test"
		cfg.OIDCClientID = "cid"
		cfg.OIDCClientSecret = "csec"
		cfg.OIDCRedirectURL = "http://127.0.0.1/callback"
	})

	deliveryBase := "http://" + srv.Addr("delivery")
	agentBase := "http://" + srv.Addr("agent")
	adminBase := "http://" + srv.Addr("admin")
	ctx := context.Background()

	// =========================================================================
	// 1. Login / Setup CSRF Protection (Content-Type: text/plain & Sec-Fetch-Site: cross-site)
	// =========================================================================
	csrfReq, _ := http.NewRequest(http.MethodPost, adminBase+"/admin-api/v1/auth/setup", bytes.NewBufferString(`{"email":"owner@r3.test","password":"StrongOwner#2026!","displayName":"Owner"}`))
	csrfReq.Header.Set("Content-Type", "text/plain")
	csrfResp, err := http.DefaultClient.Do(csrfReq)
	if err != nil {
		t.Fatalf("csrf text/plain req: %v", err)
	}
	_ = csrfResp.Body.Close()
	if csrfResp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 on text/plain /auth/setup CSRF, got %d", csrfResp.StatusCode)
	}

	crossSiteReq, _ := http.NewRequest(http.MethodPost, adminBase+"/admin-api/v1/auth/setup", bytes.NewBufferString(`{"email":"owner@r3.test","password":"StrongOwner#2026!","displayName":"Owner"}`))
	crossSiteReq.Header.Set("Content-Type", "application/json")
	crossSiteReq.Header.Set("Sec-Fetch-Site", "cross-site")
	crossSiteResp, err := http.DefaultClient.Do(crossSiteReq)
	if err != nil {
		t.Fatalf("cross-site req: %v", err)
	}
	_ = crossSiteResp.Body.Close()
	if crossSiteResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site /auth/setup, got %d", crossSiteResp.StatusCode)
	}

	// Legitimate owner setup succeeds.
	resp, body := doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/setup", map[string]any{
		"setupToken":  "test-only-owner-setup-token-0123456789",
		"email":       "owner@r3.test",
		"password":    "StrongOwner#2026!",
		"displayName": "Site Owner",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup owner expected 201, got %d: %s", resp.StatusCode, body)
	}
	var ownerSetup core.AuthResult
	_ = json.Unmarshal(body, &ownerSetup)
	ownerHdr := map[string]string{"Authorization": "Bearer " + ownerSetup.AccessToken}

	// Create posts (with allowInlineMedia rich_html) and secret-docs post types.
	allowInline := true
	for _, slug := range []string{"posts", "secret-docs"} {
		resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/post-types", map[string]any{
			"slug":         slug,
			"singularName": slug,
			"pluralName":   slug,
			"kind":         "collection",
			"fields": []schema.FieldDefinition{
				{Key: "title", Label: "Title", Type: "string", Required: true, Filterable: true},
				{Key: "slug", Label: "Slug", Type: "slug", Filterable: true},
				{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{AllowInlineMedia: &allowInline}},
			},
		}, ownerHdr)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create post type %s expected 201, got %d: %s", slug, resp.StatusCode, body)
		}
	}

	// =========================================================================
	// 2. Restricted Admin (allowedPostTypes=["posts"]) Privilege Escalation Blocked
	// =========================================================================
	invResp, invBody := doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/invitations", map[string]any{
		"email":            "radmin@r3.test",
		"role":             auth.RoleAdmin,
		"allowedPostTypes": []string{"posts"},
	}, ownerHdr)
	if invResp.StatusCode != http.StatusCreated {
		t.Fatalf("invite restricted admin expected 201, got %d: %s", invResp.StatusCode, invBody)
	}
	var invOut core.CreateInvitationResult
	_ = json.Unmarshal(invBody, &invOut)
	accResp, accBody := doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/invitations/accept", map[string]any{
		"token":       invOut.InviteToken,
		"displayName": "Restricted Admin",
		"password":    "RestrictedAdm#2026!",
	}, nil)
	if accResp.StatusCode != http.StatusCreated {
		t.Fatalf("accept restricted admin expected 201, got %d: %s", accResp.StatusCode, accBody)
	}
	var radminAuth core.AuthResult
	_ = json.Unmarshal(accBody, &radminAuth)
	radminHdr := map[string]string{"Authorization": "Bearer " + radminAuth.AccessToken}

	// 2a. Restricted admin CANNOT clear own allowedPostTypes via PATCH /users/{id}/role.
	resp, body = doAuthReq(t, http.MethodPatch, adminBase+"/admin-api/v1/users/"+radminAuth.User.ID+"/role", map[string]any{
		"role":             auth.RoleAdmin,
		"allowedPostTypes": []string{},
	}, radminHdr)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY VIOLATION: restricted admin widened own allowedPostTypes: %d %s", resp.StatusCode, body)
	}

	// 2b. Restricted admin CANNOT mint unrestricted API key or key for secret-docs.
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/api-keys", map[string]any{
		"name":   "Escalation Key",
		"preset": "agent_publisher",
	}, radminHdr)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY VIOLATION: restricted admin minted unrestricted API key: %d %s", resp.StatusCode, body)
	}
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/api-keys", map[string]any{
		"name":             "Secret Key",
		"preset":           "agent_publisher",
		"allowedPostTypes": map[string]string{"secret-docs": "write"},
	}, radminHdr)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY VIOLATION: restricted admin minted secret-docs API key: %d %s", resp.StatusCode, body)
	}

	// 2c. Restricted admin CANNOT export site, import site, mutate shared components, or mutate disallowed post-type.
	resp, body = doAuthReq(t, http.MethodGet, adminBase+"/admin-api/v1/sites/default/export", nil, radminHdr)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY VIOLATION: restricted admin exported full site: %d %s", resp.StatusCode, body)
	}
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/components", map[string]any{
		"slug":   "shared-comp",
		"label":  "Shared",
		"fields": []schema.FieldDefinition{{Key: "k", Label: "K", Type: "string"}},
	}, radminHdr)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY VIOLATION: restricted admin created shared component: %d %s", resp.StatusCode, body)
	}
	resp, body = doAuthReq(t, http.MethodDelete, adminBase+"/admin-api/v1/sites/default/post-types/secret-docs", nil, radminHdr)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY VIOLATION: restricted admin deleted disallowed post-type: %d %s", resp.StatusCode, body)
	}

	// 2d. Owner runs an operation on secret-docs -> restricted admin CANNOT read owner's operation!
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/collections/secret-docs/entries", map[string]any{
		"data": map[string]any{"title": "Top Secret", "slug": "top-secret"},
	}, map[string]string{
		"Authorization":            ownerHdr["Authorization"],
		httpx.HeaderIdempotencyKey: "owner-secret-op-1",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("owner create secret-docs expected 201, got %d: %s", resp.StatusCode, body)
	}
	resp, body = doAuthReq(t, http.MethodGet, adminBase+"/admin-api/v1/sites/default/operations/owner-secret-op-1", nil, radminHdr)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("SECURITY VIOLATION: restricted admin read owner's secret-docs operation: %d %s", resp.StatusCode, body)
	}

	// =========================================================================
	// 3. Agent Plane: /llms.txt Filtering, Restricted Schema Component Block,
	//  Inline HTML media:write Scope Enforcement, MCP->REST Operation Lookup,
	//  X-Null-Semantics Idempotency Hash Binding, Restore Scope Enforcement
	// =========================================================================
	// Create drafter key (entries:write, NO media:write, NO entries:delete, NO entries:publish) restricted to posts.
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/api-keys", map[string]any{
		"name":             "Posts Drafter",
		"preset":           "agent_drafter",
		"allowedPostTypes": map[string]string{"posts": "write"},
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create drafter key expected 201, got %d: %s", resp.StatusCode, body)
	}
	var drafterKey core.CreateAPIKeyResult
	_ = json.Unmarshal(body, &drafterKey)
	drafterHdr := map[string]string{"Authorization": "Bearer " + drafterKey.PlaintextKey}

	// 3a. Agent GET /llms.txt with posts-only key MUST NOT leak secret-docs!
	resp, body = doAuthReq(t, http.MethodGet, agentBase+"/llms.txt", nil, drafterHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("agent /llms.txt expected 200, got %d: %s", resp.StatusCode, body)
	}
	if strings.Contains(string(body), "secret-docs") {
		t.Fatalf("SECURITY VIOLATION: /llms.txt leaked disallowed post type secret-docs:\n%s", body)
	}

	// 3b. API key with entries:write but WITHOUT media:write scope MUST be blocked from inline HTML image sideloading!
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/api-keys", map[string]any{
		"name":             "Entries Only Key",
		"preset":           "agent_drafter",
		"scopes":           []string{auth.ScopeEntriesRead, auth.ScopeEntriesWrite, auth.ScopeSchemaRead},
		"allowedPostTypes": map[string]string{"posts": "write"},
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create entries-only key expected 201, got %d: %s", resp.StatusCode, body)
	}
	var entriesOnlyKey core.CreateAPIKeyResult
	_ = json.Unmarshal(body, &entriesOnlyKey)
	entriesOnlyHdr := map[string]string{"Authorization": "Bearer " + entriesOnlyKey.PlaintextKey}

	imgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write([]byte("\x89PNG\r\n\x1a\n"))
	}))
	defer imgSrv.Close()
	fetcher := media.NewSafeFetcher()
	fetcher.AllowPrivateForTest = true
	engine.SetMediaFetcher(fetcher)

	resp, body = doAuthReq(t, http.MethodPost, agentBase+"/agent/v1/collections/posts/entries", map[string]any{
		"data": map[string]any{
			"title": "Inline Sideload Attempt",
			"slug":  "inline-sideload-attempt",
			"body":  `<img src="` + imgSrv.URL + `/pic.png" alt="pic">`,
		},
	}, entriesOnlyHdr)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "insufficient_scope") {
		t.Fatalf("SECURITY VIOLATION: entries-only key without media:write sideloaded inline image: %d %s", resp.StatusCode, body)
	}

	// 3c. Restricted schema_admin key (allowedPostTypes={"posts":"write"}) CANNOT mutate shared components!
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/api-keys", map[string]any{
		"name":             "Restricted Schema Key",
		"preset":           "schema_admin",
		"allowedPostTypes": map[string]string{"posts": "write"},
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create restricted schema_admin key expected 201, got %d: %s", resp.StatusCode, body)
	}
	var restrictedSchemaKey core.CreateAPIKeyResult
	_ = json.Unmarshal(body, &restrictedSchemaKey)
	rSchemaHdr := map[string]string{"Authorization": "Bearer " + restrictedSchemaKey.PlaintextKey}

	resp, body = doAuthReq(t, http.MethodPost, agentBase+"/agent/v1/schema/components", map[string]any{
		"slug":   "agent-comp",
		"label":  "Comp",
		"fields": []schema.FieldDefinition{{Key: "k", Label: "K", Type: "string"}},
	}, rSchemaHdr)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY VIOLATION: restricted schema_admin key created shared component: %d %s", resp.StatusCode, body)
	}

	// 3d. Restore trashed entry requires entries:delete scope (drafter key MUST be 403!).
	// Owner creates and trashes a post.
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/collections/posts/entries", map[string]any{
		"data": map[string]any{"title": "Trash Target", "slug": "trash-target"},
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create trash target expected 201, got %d: %s", resp.StatusCode, body)
	}
	var trashEntryRes core.CreateEntryResult
	_ = json.Unmarshal(body, &trashEntryRes)
	resp, body = doAuthReq(t, http.MethodDelete, adminBase+"/admin-api/v1/sites/default/collections/posts/entries/"+trashEntryRes.Entry.ID, nil, map[string]string{
		"Authorization":     ownerHdr["Authorization"],
		httpx.HeaderIfMatch: trashEntryRes.Entry.ETag,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("trash target expected 200, got %d: %s", resp.StatusCode, body)
	}
	// Drafter tries to restore trashed entry via Agent REST -> MUST be 403 insufficient_scope!
	resp, body = doAuthReq(t, http.MethodPost, agentBase+"/agent/v1/collections/posts/entries/"+trashEntryRes.Entry.ID+"/restore", map[string]any{
		"expectedVersion": trashEntryRes.Entry.Version + 1,
	}, drafterHdr)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY VIOLATION: drafter without entries:delete restored trashed entry: %d %s", resp.StatusCode, body)
	}

	// 3e. Agent preview-token with Idempotency-Key -> GET /agent/v1/operations/{key} MUST redact pv_...!
	resp, body = doAuthReq(t, http.MethodPost, agentBase+"/agent/v1/collections/posts/entries", map[string]any{
		"data": map[string]any{"title": "Preview Target", "slug": "preview-target"},
	}, drafterHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create preview target expected 201, got %d: %s", resp.StatusCode, body)
	}
	var pvTarget core.CreateEntryResult
	_ = json.Unmarshal(body, &pvTarget)

	resp, body = doAuthReq(t, http.MethodPost, agentBase+"/agent/v1/collections/posts/entries/"+pvTarget.Entry.ID+"/preview-token", nil, map[string]string{
		"Authorization":            drafterHdr["Authorization"],
		httpx.HeaderIdempotencyKey: "agent-pv-op-1",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("agent preview-token expected 201, got %d: %s", resp.StatusCode, body)
	}
	var agentPV core.PreviewTokenResult
	_ = json.Unmarshal(body, &agentPV)
	resp, body = doAuthReq(t, http.MethodGet, agentBase+"/agent/v1/operations/agent-pv-op-1", nil, drafterHdr)
	if resp.StatusCode != http.StatusOK || strings.Contains(string(body), agentPV.Token) || !strings.Contains(string(body), "[REDACTED_PREVIEW_TOKEN]") {
		t.Fatalf("SECURITY VIOLATION: agent operations lookup did not redact preview token: status=%d body=%s", resp.StatusCode, body)
	}

	// 3f. X-Null-Semantics header bound into Idempotency-Key request hash!
	resp, body = doAuthReq(t, http.MethodPatch, agentBase+"/agent/v1/collections/posts/entries/"+pvTarget.Entry.ID, map[string]any{
		"expectedVersion": pvTarget.Entry.Version,
		"data":            map[string]any{"body": nil},
	}, map[string]string{
		"Authorization":            drafterHdr["Authorization"],
		httpx.HeaderIdempotencyKey: "null-sem-idem-1",
		httpx.HeaderNullSemantics:  "ignore",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first patch with X-Null-Semantics=ignore expected 200, got %d: %s", resp.StatusCode, body)
	}
	resp, body = doAuthReq(t, http.MethodPatch, agentBase+"/agent/v1/collections/posts/entries/"+pvTarget.Entry.ID, map[string]any{
		"expectedVersion": pvTarget.Entry.Version,
		"data":            map[string]any{"body": nil},
	}, map[string]string{
		"Authorization":            drafterHdr["Authorization"],
		httpx.HeaderIdempotencyKey: "null-sem-idem-1",
		httpx.HeaderNullSemantics:  "unset",
	})
	if resp.StatusCode != http.StatusConflict || !strings.Contains(string(body), "idempotency_key_conflict") {
		t.Fatalf("expected 409 idempotency_key_conflict when X-Null-Semantics differs, got %d: %s", resp.StatusCode, body)
	}

	// 3g. MCP operation created by API key is inspectable by the SAME API key via REST GET /agent/v1/operations/{key}!
	mcpReqBody := `{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"cms_create_entry","arguments":{"postType":"posts","idempotencyKey":"mcp-rest-shared-1","data":{"title":"Via MCP","slug":"via-mcp"}}}}`
	mReq, _ := http.NewRequest(http.MethodPost, agentBase+"/mcp", strings.NewReader(mcpReqBody))
	mReq.Header.Set("Authorization", drafterHdr["Authorization"])
	mReq.Header.Set("Content-Type", "application/json")
	mResp, err := http.DefaultClient.Do(mReq)
	if err != nil {
		t.Fatalf("mcp req: %v", err)
	}
	mBody, _ := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	if mResp.StatusCode != http.StatusOK || strings.Contains(string(mBody), `"isError":true`) {
		t.Fatalf("mcp cms_create_entry failed: %d %s", mResp.StatusCode, mBody)
	}
	resp, body = doAuthReq(t, http.MethodGet, agentBase+"/agent/v1/operations/mcp-rest-shared-1", nil, drafterHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected same API key to inspect its MCP operation via REST, got %d: %s", resp.StatusCode, body)
	}

	// =========================================================================
	// 4. Delivery API Filter Cap (>16 filters or >200 filter values rejected with 400)
	// =========================================================================
	var filterQuery strings.Builder
	for i := 0; i < 17; i++ {
		if i > 0 {
			filterQuery.WriteByte('&')
		}
		fmt.Fprintf(&filterQuery, "filter[f%d]=val%d", i, i)
	}
	resp, body = doReq(t, http.MethodGet, deliveryBase+"/delivery/v1/posts?"+filterQuery.String(), nil)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "too_many_filters") {
		t.Fatalf("expected 400 too_many_filters on 17 filter predicates, got %d: %s", resp.StatusCode, body)
	}
	var inVals []string
	for i := 0; i < 101; i++ {
		inVals = append(inVals, fmt.Sprintf("v%d", i))
	}
	resp, body = doReq(t, http.MethodGet, deliveryBase+"/delivery/v1/posts?filter[title][in]="+strings.Join(inVals, ","), nil)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "invalid_filter_value") {
		t.Fatalf("expected 400 invalid_filter_value on 101 IN filter values, got %d: %s", resp.StatusCode, body)
	}

	// =========================================================================
	// 5. Collab WebSocket Immediately Disconnected on Logout!
	// =========================================================================
	ticket := mintCollabToken(t, adminBase+"/admin-api/v1/sites/default/collections/posts/entries/"+pvTarget.Entry.ID+"/collab-token", ownerHdr)
	wsURL := "ws://" + srv.Addr("admin") + ticket.WSPath + "?ticket=" + ticket.Ticket
	wsConn := mustDialWS(t, wsURL, nil)
	_ = readTextMsgUntil(t, wsConn, func(m wsTextMsg) bool { return m.Type == "presence.state" })

	// Owner logs out -> active collab WS MUST be closed promptly by Hub.DisconnectSession!
	resp, body = doAuthReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/logout", map[string]any{
		"refreshToken": ownerSetup.RefreshToken,
	}, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout expected 200, got %d: %s", resp.StatusCode, body)
	}
	_ = wsConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, readErr := wsConn.ReadMessage(); readErr == nil {
		t.Fatal("SECURITY VIOLATION: collab WebSocket remained open after session Logout")
	}

	_ = ctx
}

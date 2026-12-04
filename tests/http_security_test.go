package tests_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/cache"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/server"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func setupSecurityTestServer(t *testing.T, modifyCfg func(*config.Config)) (*server.Server, *core.Engine) {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "r2.db")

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
	cfg.MediaLocalDir = filepath.Join(tmp, "media")
	cfg.AuthRequired = true
	cfg.CookieSecure = false
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"
	cfg.Planes = []string{config.PlaneDelivery, config.PlaneAgent, config.PlaneAdmin}
	cfg.DeliveryBind = "127.0.0.1:0"
	cfg.AgentBind = "127.0.0.1:0"
	cfg.AdminBind = "127.0.0.1:0"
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
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			t.Errorf("shutdown server: %v", err)
		}
	})
	return srv, engine
}

func doJSONReq(t *testing.T, method, url string, body any, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	var r io.Reader
	switch v := body.(type) {
	case nil:
	case string:
		r = strings.NewReader(v)
	case []byte:
		r = bytes.NewReader(v)
	default:
		b, err := json.Marshal(v)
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

func assertAPIError(t *testing.T, resp *http.Response, body []byte, wantStatus int, wantCode string) {
	t.Helper()
	if resp.StatusCode != wantStatus {
		t.Fatalf("expected status %d, got %d: %s", wantStatus, resp.StatusCode, string(body))
	}
	var env domain.ErrorEnvelope
	if err := json.Unmarshal(body, &env); err != nil || env.Error == nil {
		t.Fatalf("expected canonical error envelope, got: %s", string(body))
	}
	if wantCode != "" && env.Error.Code != wantCode {
		t.Fatalf("expected error code %q, got %q (body=%s)", wantCode, env.Error.Code, string(body))
	}
}

func TestHTTPPlanesAndMCPSecurity(t *testing.T) {
	srv, engine := setupSecurityTestServer(t, nil)
	deliveryBase := "http://" + srv.Addr("delivery")
	agentBase := "http://" + srv.Addr("agent")
	adminBase := "http://" + srv.Addr("admin")

	now := time.Date(2026, 11, 25, 15, 0, 0, 0, time.UTC)
	engine.SetClock(func() time.Time { return now })

	// Bootstrap Owner and enroll TOTP MFA.
	resp, body := doJSONReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/setup", map[string]any{
		"setupToken":  "test-only-owner-setup-token-0123456789",
		"email":       "owner@r2.test",
		"password":    "OwnerPass#2026!",
		"displayName": "Site Owner",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup owner: %d %s", resp.StatusCode, body)
	}
	var ownerSetup core.AuthResult
	_ = json.Unmarshal(body, &ownerSetup)
	ownerHdr := map[string]string{"Authorization": "Bearer " + ownerSetup.AccessToken}

	// Enable multi-locale (en, fr).
	resp, body = doJSONReq(t, http.MethodPatch, adminBase+"/admin-api/v1/sites/default", map[string]any{
		"locales":       []string{"en", "fr"},
		"defaultLocale": "en",
	}, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update site locales: %d %s", resp.StatusCode, body)
	}

	// Create post types: posts (with aiWritable:false field) & secret-notes.
	falseVal := false
	resp, body = doJSONReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/post-types", map[string]any{
		"slug":         "posts",
		"singularName": "Post",
		"pluralName":   "Posts",
		"kind":         "collection",
		"fields": []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: "string", Required: true},
			{Key: "slug", Label: "Slug", Type: "slug"},
			{Key: "editorialNote", Label: "Editorial Note", Type: "string", AIWritable: &falseVal},
			{Key: "systemCode", Label: "System Code", Type: "string", ReadOnly: true},
		},
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create posts post type: %d %s", resp.StatusCode, body)
	}

	resp, body = doJSONReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/post-types", map[string]any{
		"slug":         "secret-notes",
		"singularName": "Secret Note",
		"pluralName":   "Secret Notes",
		"kind":         "collection",
		"fields": []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: "string", Required: true},
			{Key: "slug", Label: "Slug", Type: "slug"},
		},
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create secret-notes post type: %d %s", resp.StatusCode, body)
	}

	// Enroll Owner in TOTP MFA and check Cache-Control: no-store on /auth/mfa/totp/confirm.
	resp, body = doJSONReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/mfa/totp/enroll", nil, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("totp enroll: %d %s", resp.StatusCode, body)
	}
	var totpEnroll auth.TOTPEnrollment
	_ = json.Unmarshal(body, &totpEnroll)

	code0, _ := auth.GenerateTOTPCode(totpEnroll.SecretBase32, now.Unix()/30)
	resp, body = doJSONReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/mfa/totp/confirm", map[string]any{
		"code": code0,
	}, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("totp confirm: %d %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Pragma") != "no-cache" {
		t.Fatalf("expected no-store headers on /auth/mfa/totp/confirm, got cc=%q pragma=%q",
			resp.Header.Get("Cache-Control"), resp.Header.Get("Pragma"))
	}

	// Verify /auth/webauthn/login/begin also emits Cache-Control: no-store & Pragma: no-cache.
	resp, _ = doJSONReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/webauthn/login/begin", map[string]any{}, ownerHdr)
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Pragma") != "no-cache" {
		t.Fatalf("expected no-store headers on /auth/webauthn/login/begin, got cc=%q pragma=%q",
			resp.Header.Get("Cache-Control"), resp.Header.Get("Pragma"))
	}

	// Login with TOTP so Owner has fresh MFA, then obtain fresh step-up helper.
	now = now.Add(30 * time.Second)
	code1, _ := auth.GenerateTOTPCode(totpEnroll.SecretBase32, now.Unix()/30)
	resp, body = doJSONReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/login", map[string]any{
		"email":    "owner@r2.test",
		"password": "OwnerPass#2026!",
		"totpCode": code1,
	}, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("owner login: %d %s", resp.StatusCode, body)
	}
	extractRefreshCookie := func(r *http.Response) string {
		for _, c := range r.Cookies() {
			if c.Name == httpx.CookieRefreshToken && c.Value != "" {
				return c.Value
			}
		}
		return ""
	}
	var ownerAuth core.AuthResult
	_ = json.Unmarshal(body, &ownerAuth)
	if ownerAuth.RefreshToken != "" {
		t.Fatalf("L1 violation: /auth/login exposed refreshToken in JSON body")
	}
	ownerAuth.RefreshToken = extractRefreshCookie(resp)
	ownerHdr = map[string]string{"Authorization": "Bearer " + ownerAuth.AccessToken}

	inviteAndAccept := func(email, role string, allowedPT []string) core.AuthResult {
		r, b := doJSONReq(t, http.MethodPost, adminBase+"/admin-api/v1/invitations", map[string]any{
			"email":            email,
			"role":             role,
			"allowedPostTypes": allowedPT,
		}, ownerHdr)
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("invite %s: %d %s", email, r.StatusCode, b)
		}
		var inv core.CreateInvitationResult
		_ = json.Unmarshal(b, &inv)

		r, b = doJSONReq(t, http.MethodPost, adminBase+"/admin-api/v1/invitations/accept", map[string]any{
			"token":       inv.InviteToken,
			"password":    "MemberPass#2026!",
			"displayName": email,
		}, nil)
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("accept invite %s: %d %s", email, r.StatusCode, b)
		}
		var res core.AuthResult
		_ = json.Unmarshal(b, &res)
		if res.RefreshToken != "" {
			t.Fatalf("L1 violation: /invitations/accept exposed refreshToken in JSON body")
		}
		res.RefreshToken = extractRefreshCookie(r)
		return res
	}

	writerAuth := inviteAndAccept("writer@r2.test", auth.RoleWriter, []string{"posts"})
	restrictedAdminAuth := inviteAndAccept("radmin@r2.test", auth.RoleAdmin, []string{"posts"})

	createAPIKey := func(payload map[string]any) core.CreateAPIKeyResult {
		r, b := doJSONReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/api-keys", payload, ownerHdr)
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("create api key: %d %s", r.StatusCode, b)
		}
		var out core.CreateAPIKeyResult
		_ = json.Unmarshal(b, &out)
		return out
	}

	drafterKey := createAPIKey(map[string]any{
		"name":               "Drafter Key",
		"preset":             auth.PresetAgentDrafter,
		"dailyMediaBytesCap": 10000,
	})
	publisherKey := createAPIKey(map[string]any{
		"name":   "Publisher Key",
		"preset": auth.PresetAgentPublisher,
	})
	drafterHdr := map[string]string{"Authorization": "Bearer " + drafterKey.PlaintextKey}
	publisherHdr := map[string]string{"Authorization": "Bearer " + publisherKey.PlaintextKey}

	// =========================================================================
	// PATCH /users/{id}/role unconditional step-up MFA, self-modification,
	// and allowedPostTypes subset enforcement on role update & invitations
	// =========================================================================
	refreshAccess := func(refreshTok string) string {
		r, b := doJSONReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/refresh", map[string]any{
			"refreshToken": refreshTok,
		}, nil)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("refresh token: %d %s", r.StatusCode, b)
		}
		var out core.AuthResult
		_ = json.Unmarshal(b, &out)
		return out.AccessToken
	}

	// Advance clock >15 min so Owner's MFA is stale, and refresh access tokens so JWTs remain valid.
	now = now.Add(20 * time.Minute)
	ownerHdr = map[string]string{"Authorization": "Bearer " + refreshAccess(ownerAuth.RefreshToken)}
	writerHdr := map[string]string{"Authorization": "Bearer " + refreshAccess(writerAuth.RefreshToken)}
	restrictedAdminHdr := map[string]string{"Authorization": "Bearer " + refreshAccess(restrictedAdminAuth.RefreshToken)}

	t.Run("RoleStepUpSelfModAndAllowedPostTypes", func(t *testing.T) {
		// Stale MFA MUST block even non-admin/non-owner role updates (unconditional step-up MFA).
		resp, body := doJSONReq(t, http.MethodPatch, adminBase+"/admin-api/v1/users/"+writerAuth.User.ID+"/role", map[string]any{
			"role": auth.RoleEditor,
		}, ownerHdr)
		assertAPIError(t, resp, body, http.StatusForbidden, "step_up_mfa_required")

		// Refresh Owner step-up MFA.
		stepCode, _ := auth.GenerateTOTPCode(totpEnroll.SecretBase32, now.Unix()/30)
		resp, body = doJSONReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/mfa/step-up", map[string]any{
			"method":   "totp",
			"totpCode": stepCode,
		}, ownerHdr)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("step-up: %d %s", resp.StatusCode, body)
		}
		var su core.StepUpMFAResult
		_ = json.Unmarshal(body, &su)
		ownerHdr = map[string]string{"Authorization": "Bearer " + su.AccessToken}

		// Self-modification MUST be rejected (403).
		resp, body = doJSONReq(t, http.MethodPatch, adminBase+"/admin-api/v1/users/"+ownerAuth.User.ID+"/role", map[string]any{
			"role": auth.RoleOwner,
		}, ownerHdr)
		assertAPIError(t, resp, body, http.StatusForbidden, "self_role_modification_forbidden")

		resp, body = doJSONReq(t, http.MethodPatch, adminBase+"/admin-api/v1/users/"+restrictedAdminAuth.User.ID+"/role", map[string]any{
			"allowedPostTypes": []string{},
		}, restrictedAdminHdr)
		assertAPIError(t, resp, body, http.StatusForbidden, "self_role_modification_forbidden")

		// Restricted admin (allowedPostTypes: ["posts"]) cannot assign empty/unrestricted, "*", or "secret-notes" on role update.
		for _, badPTs := range [][]string{{}, {"*"}, {"posts", "secret-notes"}} {
			resp, body = doJSONReq(t, http.MethodPatch, adminBase+"/admin-api/v1/users/"+writerAuth.User.ID+"/role", map[string]any{
				"allowedPostTypes": badPTs,
			}, restrictedAdminHdr)
			assertAPIError(t, resp, body, http.StatusForbidden, "post_type_not_allowed")
		}
		// Subset ["posts"] succeeds.
		resp, body = doJSONReq(t, http.MethodPatch, adminBase+"/admin-api/v1/users/"+writerAuth.User.ID+"/role", map[string]any{
			"allowedPostTypes": []string{"posts"},
		}, restrictedAdminHdr)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected restricted admin subset role update 200, got %d: %s", resp.StatusCode, body)
		}

		// Restricted admin cannot invite with unrestricted/empty or out-of-scope allowedPostTypes.
		for _, badPTs := range [][]string{{}, {"*"}, {"secret-notes"}} {
			resp, body = doJSONReq(t, http.MethodPost, adminBase+"/admin-api/v1/invitations", map[string]any{
				"email":            "blocked-invite@r2.test",
				"role":             auth.RoleWriter,
				"allowedPostTypes": badPTs,
			}, restrictedAdminHdr)
			assertAPIError(t, resp, body, http.StatusForbidden, "post_type_not_allowed")
		}
		// Restricted admin inviting within subset ["posts"] succeeds.
		resp, body = doJSONReq(t, http.MethodPost, adminBase+"/admin-api/v1/invitations", map[string]any{
			"email":            "allowed-invite@r2.test",
			"role":             auth.RoleWriter,
			"allowedPostTypes": []string{"posts"},
		}, restrictedAdminHdr)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("expected restricted admin subset invite 201, got %d: %s", resp.StatusCode, body)
		}
	})

	// =========================================================================
	// RestoreEntryVersion (scheduled blocked for non-publisher,
	// aiWritable:false blocked for agent, audit logged)
	// =========================================================================
	t.Run("RestoreEntryVersionAuthorization", func(t *testing.T) {
		// Writer creates a draft entry (v1) with aiWritable:false field (allowed for human users) and Owner updates it (v2).
		resp, body := doJSONReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/collections/posts/entries", map[string]any{
			"data": map[string]any{
				"title":         "V1 Title",
				"slug":          "restore-target",
				"editorialNote": "v1-note",
			},
		}, writerHdr)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("writer create draft: %d %s", resp.StatusCode, body)
		}
		var created core.CreateEntryResult
		_ = json.Unmarshal(body, &created)
		entryID := created.Entry.ID

		// Owner updates editorialNote (v2).
		resp, body = doJSONReq(t, http.MethodPatch, adminBase+"/admin-api/v1/sites/default/collections/posts/entries/"+entryID, map[string]any{
			"expectedVersion": 1,
			"data": map[string]any{
				"title":         "V2 Title",
				"editorialNote": "protected-v2-note",
			},
		}, ownerHdr)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("owner update v2: %d %s", resp.StatusCode, body)
		}

		// Agent publisher tries to tamper with aiWritable:false field via version 1 restore -> 422!
		resp, body = doJSONReq(t, http.MethodPost, agentBase+"/agent/v1/collections/posts/entries/"+entryID+"/versions/1/restore", map[string]any{
			"expectedVersion": 2,
		}, publisherHdr)
		if resp.StatusCode != http.StatusUnprocessableEntity {
			t.Fatalf("expected 422 when agent restores version modifying aiWritable:false field, got %d: %s", resp.StatusCode, body)
		}

		// Owner schedules the entry (v3).
		schedAt := now.Add(2 * time.Hour)
		resp, body = doJSONReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/collections/posts/entries/"+entryID+"/schedule", map[string]any{
			"expectedVersion": 2,
			"scheduledAt":     schedAt,
		}, ownerHdr)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("owner schedule entry: %d %s", resp.StatusCode, body)
		}

		// Admin Writer (non-publisher) tries to restore version 1 on scheduled entry -> 403!
		resp, body = doJSONReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/collections/posts/entries/"+entryID+"/versions/1/restore", map[string]any{
			"expectedVersion": 3,
		}, writerHdr)
		assertAPIError(t, resp, body, http.StatusForbidden, "publish_permission_required")

		// Agent Drafter (non-publisher) tries to restore version 1 on scheduled entry -> 403!
		resp, body = doJSONReq(t, http.MethodPost, agentBase+"/agent/v1/collections/posts/entries/"+entryID+"/versions/1/restore", map[string]any{
			"expectedVersion": 3,
		}, drafterHdr)
		assertAPIError(t, resp, body, http.StatusForbidden, "publish_permission_required")

		// Owner (authorized publisher) restores version 1 -> succeeds AND logs audit event!
		resp, body = doJSONReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/collections/posts/entries/"+entryID+"/versions/1/restore", map[string]any{
			"expectedVersion": 3,
		}, ownerHdr)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("owner restore version expected 200, got %d: %s", resp.StatusCode, body)
		}

		// Verify audit log recorded entry.restore_version.
		resp, body = doJSONReq(t, http.MethodGet, adminBase+"/admin-api/v1/audit-logs?action=entry.restore_version&resourceId="+entryID, nil, ownerHdr)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("list audit logs: %d %s", resp.StatusCode, body)
		}
		var auditRes core.ListAuditLogsResult
		_ = json.Unmarshal(body, &auditRes)
		if len(auditRes.Logs) == 0 {
			t.Fatalf("expected entry.restore_version audit event for entry %s, got none", entryID)
		}
	})

	// =========================================================================
	// httpx.Idempotency isDryRunJSONBody with "DRYRUN": true and "\u0064ryRun": true
	// =========================================================================
	t.Run("DryRunCaseAndUnicodeEscapeIdempotency", func(t *testing.T) {
		// Pause agent writes to prove dryRun requests bypass write pause AND never write operations!
		resp, body := doJSONReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/agent-writes/pause", nil, ownerHdr)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("pause writes: %d %s", resp.StatusCode, body)
		}
		defer func() {
			// Resume agent writes with fresh step-up MFA.
			now = now.Add(30 * time.Second)
			code, _ := auth.GenerateTOTPCode(totpEnroll.SecretBase32, now.Unix()/30)
			r, b := doJSONReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/mfa/step-up", map[string]any{
				"method":   "totp",
				"totpCode": code,
			}, ownerHdr)
			if r.StatusCode == http.StatusOK {
				var su core.StepUpMFAResult
				_ = json.Unmarshal(b, &su)
				ownerHdr = map[string]string{"Authorization": "Bearer " + su.AccessToken}
			}
			r, b = doJSONReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/agent-writes/resume", nil, ownerHdr)
			if r.StatusCode != http.StatusOK {
				t.Fatalf("resume writes: %d %s", r.StatusCode, b)
			}
		}()

		cases := []struct {
			name string
			key  string
			raw  string
		}{
			{
				name: "uppercase_DRYRUN",
				key:  "r2-dry-upper-key",
				raw:  `{"DRYRUN": true, "data": {"title": "Dry Upper", "slug": "dry-upper"}}`,
			},
			{
				name: "unicode_escaped_dryRun",
				key:  "r2-dry-unicode-key",
				raw:  `{"\u0064ryRun": true, "data": {"title": "Dry Unicode", "slug": "dry-unicode"}}`,
			},
		}
		for _, tc := range cases {
			hdrs := map[string]string{
				"Authorization":   drafterHdr["Authorization"],
				"Idempotency-Key": tc.key,
			}
			resp, body = doJSONReq(t, http.MethodPost, agentBase+"/agent/v1/collections/posts/entries", tc.raw, hdrs)
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s: expected 200 dry-run while writes paused, got %d: %s", tc.name, resp.StatusCode, body)
			}
			var res core.CreateEntryResult
			_ = json.Unmarshal(body, &res)
			if !res.DryRun || !res.Valid {
				t.Fatalf("%s: expected dryRun=true valid=true, got %+v", tc.name, res)
			}

			// Verify ZERO operation record was written to DB!
			opResp, opBody := doJSONReq(t, http.MethodGet, agentBase+"/agent/v1/operations/"+tc.key, nil, drafterHdr)
			assertAPIError(t, opResp, opBody, http.StatusNotFound, "operation_not_found")
		}
	})

	// =========================================================================
	// unpublishAt smuggling rejected on draft creation (Admin, Agent, MCP)
	// =========================================================================
	t.Run("UnpublishAtRejectedOnDraftCreate", func(t *testing.T) {
		futureUnpub := now.Add(48 * time.Hour)

		// Admin Writer (non-publisher)
		resp, body := doJSONReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/collections/posts/entries", map[string]any{
			"status":      "draft",
			"unpublishAt": futureUnpub,
			"data":        map[string]any{"title": "Smuggled Admin", "slug": "smuggled-admin"},
		}, writerHdr)
		assertAPIError(t, resp, body, http.StatusForbidden, "publish_permission_required")

		// Agent Drafter (non-publisher)
		resp, body = doJSONReq(t, http.MethodPost, agentBase+"/agent/v1/collections/posts/entries", map[string]any{
			"status":      "draft",
			"unpublishAt": futureUnpub,
			"data":        map[string]any{"title": "Smuggled Agent", "slug": "smuggled-agent"},
		}, drafterHdr)
		assertAPIError(t, resp, body, http.StatusForbidden, "publish_permission_required")

		// MCP Drafter (cms_create_entry)
		resp, body = doJSONReq(t, http.MethodPost, agentBase+"/mcp", map[string]any{
			"jsonrpc": "2.0",
			"id":      101,
			"method":  "tools/call",
			"params": map[string]any{
				"name": "cms_create_entry",
				"arguments": map[string]any{
					"postType":    "posts",
					"status":      "draft",
					"unpublishAt": futureUnpub,
					"data":        map[string]any{"title": "Smuggled MCP", "slug": "smuggled-mcp"},
				},
			},
		}, drafterHdr)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("mcp create entry status=%d body=%s", resp.StatusCode, body)
		}
		var rpcOut map[string]any
		_ = json.Unmarshal(body, &rpcOut)
		resMap := rpcOut["result"].(map[string]any)
		if resMap["isError"] != true {
			t.Fatalf("expected MCP cms_create_entry with unpublishAt to fail for drafter, got %+v", resMap)
		}
		text := resMap["content"].([]any)[0].(map[string]any)["text"].(string)
		if !strings.Contains(text, "publish_permission_required") {
			t.Fatalf("expected publish_permission_required in MCP error, got %s", text)
		}
	})

	// =========================================================================
	// Agent PATCH .../entries/{slug}?locale=fr returns 404 & does NOT mutate en
	// =========================================================================
	t.Run("AgentPatchMissingLocaleReturns404WithoutMutatingEN", func(t *testing.T) {
		resp, body := doJSONReq(t, http.MethodPost, agentBase+"/agent/v1/collections/posts/entries", map[string]any{
			"locale": "en",
			"data":   map[string]any{"title": "Original English", "slug": "locale-safe-post"},
		}, publisherHdr)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create en entry: %d %s", resp.StatusCode, body)
		}

		// PATCH with ?locale=fr when fr does NOT exist -> MUST 404!
		resp, body = doJSONReq(t, http.MethodPatch, agentBase+"/agent/v1/collections/posts/entries/locale-safe-post?locale=fr", map[string]any{
			"data": map[string]any{"title": "Corrupted By FR Patch"},
		}, publisherHdr)
		assertAPIError(t, resp, body, http.StatusNotFound, "entry_not_found")

		// Verify English entry was untouched!
		resp, body = doJSONReq(t, http.MethodGet, agentBase+"/agent/v1/collections/posts/entries/locale-safe-post?locale=en", nil, publisherHdr)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("get en entry: %d %s", resp.StatusCode, body)
		}
		var got struct {
			Entry domain.Entry `json:"entry"`
		}
		_ = json.Unmarshal(body, &got)
		if got.Entry.DraftData["title"] != "Original English" {
			t.Fatalf("SECURITY VIOLATION: en entry was mutated to %v!", got.Entry.DraftData["title"])
		}
	})

	// =========================================================================
	// VerifyCSRFOriginWithOptions + MCP case-sensitive JSON-RPC "id"
	// =========================================================================
	t.Run("CSRFOptionsAndMCPCaseSensitiveID", func(t *testing.T) {
		mkReq := func(host, origin string) *http.Request {
			r := httptest.NewRequest(http.MethodPost, "http://"+host+"/admin-api/v1/auth/refresh", nil)
			r.Host = host
			if origin != "" {
				r.Header.Set("Origin", origin)
			}
			return r
		}

		// cookieSecure=true without TLS/X-Forwarded-Proto MUST reject http:// and accept https://.
		if err := httpx.VerifyCSRFOriginWithOptions(mkReq("cms.example.com", "http://cms.example.com"), nil, true); err == nil {
			t.Fatal("expected http Origin rejected when cookieSecure=true")
		}
		if err := httpx.VerifyCSRFOriginWithOptions(mkReq("cms.example.com", "https://cms.example.com"), nil, true); err != nil {
			t.Fatalf("expected https Origin accepted when cookieSecure=true, got %v", err)
		}

		// Origins with path, userinfo, query, or fragment MUST be rejected.
		for _, badOrigin := range []string{
			"https://cms.example.com/evil",
			"https://user@cms.example.com",
			"https://user:pass@cms.example.com",
			"https://cms.example.com?x=1",
			"https://cms.example.com#frag",
		} {
			if err := httpx.VerifyCSRFOriginWithOptions(mkReq("cms.example.com", badOrigin), []string{"https://cms.example.com"}, true); err == nil {
				t.Fatalf("expected malformed Origin %q to be rejected", badOrigin)
			}
		}

		// MCP JSON-RPC case-sensitive "id":
		// 1. {"jsonrpc":"2.0","ID":1,"method":"ping"} -> NOT folded into "id" -> treated as notification (202)!
		resp, body := doJSONReq(t, http.MethodPost, agentBase+"/mcp", `{"jsonrpc":"2.0","ID":1,"method":"ping"}`, drafterHdr)
		if resp.StatusCode != http.StatusAccepted || len(bytes.TrimSpace(body)) != 0 {
			t.Fatalf("expected 202 empty body for uppercase ID (notification), got status=%d body=%s", resp.StatusCode, body)
		}

		// 2. {"jsonrpc":"1.0","ID":1,"method":"ping"} -> error response id MUST be null (not 1).
		resp, body = doJSONReq(t, http.MethodPost, agentBase+"/mcp", `{"jsonrpc":"1.0","ID":1,"method":"ping"}`, drafterHdr)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 JSON-RPC error envelope, got %d: %s", resp.StatusCode, body)
		}
		var errRPC map[string]any
		_ = json.Unmarshal(body, &errRPC)
		if errRPC["id"] != nil {
			t.Fatalf("expected id:null when only uppercase ID was supplied, got %#v", errRPC["id"])
		}

		// 3. {"jsonrpc":"2.0","id":7,"ID":99,"method":"ping"} -> exact lowercase id=7 wins (not overwritten by ID=99).
		resp, body = doJSONReq(t, http.MethodPost, agentBase+"/mcp", `{"jsonrpc":"2.0","id":7,"ID":99,"method":"ping"}`, drafterHdr)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 ping, got %d: %s", resp.StatusCode, body)
		}
		var okRPC map[string]any
		_ = json.Unmarshal(body, &okRPC)
		if okRPC["id"] != float64(7) {
			t.Fatalf("expected id:7 (not folded ID:99), got %#v", okRPC["id"])
		}
	})

	// =========================================================================
	// HandleMediaUploadIntent validates byteSize before charging daily quota
	// =========================================================================
	t.Run("MediaUploadIntentByteSizeBeforeQuota", func(t *testing.T) {
		resp, body := doJSONReq(t, http.MethodPost, agentBase+"/agent/v1/media/upload-intent", map[string]any{
			"filename":    "overflow.png",
			"contentType": "image/png",
			"byteSize":    int64(9223372036854775807),
		}, drafterHdr)
		assertAPIError(t, resp, body, http.StatusUnprocessableEntity, "media_too_large")

		// Immediately verify daily media quota (10,000 bytes) was NOT corrupted or exhausted!
		resp, body = doJSONReq(t, http.MethodPost, agentBase+"/agent/v1/media/upload-intent", map[string]any{
			"filename":    "small.png",
			"contentType": "image/png",
			"byteSize":    1024,
		}, drafterHdr)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("expected valid upload-intent 201 after rejected huge byteSize, got %d: %s", resp.StatusCode, body)
		}
	})

	// =========================================================================
	// Fixes 9 & 11: Delivery cache duplicate query param poisoning, route-specific
	// cache keys, and strict ParseFilterQueryParamsStrict across Delivery/Agent/Admin
	// =========================================================================
	t.Run("Fix9And11_DeliveryCachePoisoningRouteKeysAndStrictFilters", func(t *testing.T) {
		// Publish same slug in "en" and "fr".
		resp, body := doJSONReq(t, http.MethodPost, agentBase+"/agent/v1/collections/posts/entries", map[string]any{
			"locale": "en",
			"status": "published",
			"data":   map[string]any{"title": "English Title", "slug": "bilingual-post"},
		}, publisherHdr)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create en published: %d %s", resp.StatusCode, body)
		}
		var enCreated core.CreateEntryResult
		_ = json.Unmarshal(body, &enCreated)

		resp, body = doJSONReq(t, http.MethodPost, agentBase+"/agent/v1/collections/posts/entries", map[string]any{
			"locale":             "fr",
			"translationGroupId": enCreated.Entry.TranslationGroupID,
			"status":             "published",
			"data":               map[string]any{"title": "French Title", "slug": "bilingual-post"},
		}, publisherHdr)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create fr published: %d %s", resp.StatusCode, body)
		}

		// Request ?locale=fr&locale=en -> MUST serve French Title (MISS).
		resp, body = doJSONReq(t, http.MethodGet, deliveryBase+"/delivery/v1/posts/bilingual-post?locale=fr&locale=en", nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("delivery fr&en: %d %s", resp.StatusCode, body)
		}
		if !strings.Contains(string(body), "French Title") {
			t.Fatalf("expected French Title for ?locale=fr&locale=en, got %s", body)
		}

		// Request ?locale=en&locale=fr -> MUST serve English Title (NOT poisoned by fr cache entry!).
		resp, body = doJSONReq(t, http.MethodGet, deliveryBase+"/delivery/v1/posts/bilingual-post?locale=en&locale=fr", nil, nil)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("delivery en&fr: %d %s", resp.StatusCode, body)
		}
		if resp.Header.Get("X-OvertCMS-Cache") != "MISS" {
			t.Fatalf("expected cache MISS (distinct key) for ?locale=en&locale=fr, got %q", resp.Header.Get("X-OvertCMS-Cache"))
		}
		if !strings.Contains(string(body), "English Title") {
			t.Fatalf("CACHE POISONING: expected English Title for ?locale=en&locale=fr, got %s", body)
		}

		// Route-specific cache keys: /delivery/v1/site ignores ?filter[rand]=1&locale=fr.
		resp, _ = doJSONReq(t, http.MethodGet, deliveryBase+"/delivery/v1/site", nil, nil)
		if resp.StatusCode != http.StatusOK || resp.Header.Get("X-OvertCMS-Cache") != "MISS" {
			t.Fatalf("expected /delivery/v1/site MISS, got status=%d cache=%q", resp.StatusCode, resp.Header.Get("X-OvertCMS-Cache"))
		}
		resp, _ = doJSONReq(t, http.MethodGet, deliveryBase+"/delivery/v1/site?filter[rand]=1&locale=fr", nil, nil)
		if resp.StatusCode != http.StatusOK || resp.Header.Get("X-OvertCMS-Cache") != "HIT" {
			t.Fatalf("expected /delivery/v1/site?filter[rand]=1&locale=fr to HIT same cache key, got status=%d cache=%q", resp.StatusCode, resp.Header.Get("X-OvertCMS-Cache"))
		}

		// Strict filter query param parsing across Delivery, Agent, and Admin.
		resp, body = doJSONReq(t, http.MethodGet, deliveryBase+"/delivery/v1/posts?filter[]=1", nil, nil)
		assertAPIError(t, resp, body, http.StatusBadRequest, "invalid_filter")

		resp, body = doJSONReq(t, http.MethodGet, agentBase+"/agent/v1/collections/posts/entries?filter[]=1", nil, drafterHdr)
		assertAPIError(t, resp, body, http.StatusBadRequest, "invalid_filter")

		resp, body = doJSONReq(t, http.MethodGet, adminBase+"/admin-api/v1/sites/default/collections/posts/entries?filter[]=1", nil, ownerHdr)
		assertAPIError(t, resp, body, http.StatusBadRequest, "invalid_filter")
	})
}

func TestAuthRateLimitsOnConfirmAndWebAuthn(t *testing.T) {
	srv, _ := setupSecurityTestServer(t, nil)
	adminBase := "http://" + srv.Addr("admin")

	// Exceed adminAuthRateLimit (30 rpm) on /auth/webauthn/login/begin -> MUST return 429 with Retry-After & no-store.
	got429 := false
	for i := 0; i < 35; i++ {
		resp, _ := doJSONReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/webauthn/login/begin", map[string]any{}, nil)
		if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Pragma") != "no-cache" {
			t.Fatalf("expected no-store on /auth/webauthn/login/begin attempt %d", i)
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			if resp.Header.Get("Retry-After") == "" {
				t.Fatal("expected Retry-After header on 429")
			}
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected /auth/webauthn/login/begin to enforce IP rate limit and return 429")
	}

	// Separate server instance for /auth/mfa/totp/confirm rate limit test.
	srv2, _ := setupSecurityTestServer(t, nil)
	adminBase2 := "http://" + srv2.Addr("admin")
	resp, body := doJSONReq(t, http.MethodPost, adminBase2+"/admin-api/v1/auth/setup", map[string]any{
		"setupToken":  "test-only-owner-setup-token-0123456789",
		"email":       "rl@r2.test",
		"password":    "RateLimitPass#2026!",
		"displayName": "RateLimit Owner",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup owner: %d %s", resp.StatusCode, body)
	}
	var ownerSetup core.AuthResult
	_ = json.Unmarshal(body, &ownerSetup)
	ownerHdr := map[string]string{"Authorization": "Bearer " + ownerSetup.AccessToken}

	got429 = false
	for i := 0; i < 35; i++ {
		// Send invalid JSON so the request exercises the IP rate limit before the per-user TOTP window limit.
		resp, _ = doJSONReq(t, http.MethodPost, adminBase2+"/admin-api/v1/auth/mfa/totp/confirm", "{invalid", ownerHdr)
		if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Pragma") != "no-cache" {
			t.Fatalf("expected no-store on /auth/mfa/totp/confirm attempt %d", i)
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			if resp.Header.Get("Retry-After") == "" {
				t.Fatal("expected Retry-After header on 429")
			}
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected /auth/mfa/totp/confirm to enforce IP rate limit and return 429")
	}
}

type spyingVersionedCache struct {
	inner             *cache.MemoryDeliveryCache
	snapshotCalls     atomic.Int64
	setVersionedCalls atomic.Int64
	onSnapshot        func(ctx context.Context, tags []string)
}

func (s *spyingVersionedCache) Get(ctx context.Context, key string) (*cache.CachedResponse, bool) {
	return s.inner.Get(ctx, key)
}

func (s *spyingVersionedCache) Set(ctx context.Context, key string, resp cache.CachedResponse, ttl time.Duration) {
	s.inner.Set(ctx, key, resp, ttl)
}

func (s *spyingVersionedCache) InvalidateTags(ctx context.Context, tags []string) error {
	return s.inner.InvalidateTags(ctx, tags)
}

func (s *spyingVersionedCache) Close() error {
	return s.inner.Close()
}

func (s *spyingVersionedCache) SnapshotTagVersions(ctx context.Context, tags []string) map[string]int64 {
	s.snapshotCalls.Add(1)
	snap := s.inner.SnapshotTagVersions(ctx, tags)
	if s.onSnapshot != nil {
		s.onSnapshot(ctx, tags)
	}
	return snap
}

func (s *spyingVersionedCache) SetWithTagVersions(ctx context.Context, key string, resp cache.CachedResponse, ttl time.Duration, tagVersions map[string]int64) error {
	s.setVersionedCalls.Add(1)
	return s.inner.SetWithTagVersions(ctx, key, resp, ttl, tagVersions)
}

func TestDeliveryAPIKeyScopeAndVersionedCache(t *testing.T) {
	srv, engine := setupSecurityTestServer(t, func(cfg *config.Config) {
		cfg.DeliveryRequireAPIKey = true
	})
	deliveryBase := "http://" + srv.Addr("delivery")
	adminBase := "http://" + srv.Addr("admin")
	agentBase := "http://" + srv.Addr("agent")

	spyCache := &spyingVersionedCache{inner: cache.NewMemoryDeliveryCache(1024)}
	engine.SetDeliveryCache(spyCache)

	// Setup owner & create post types: secret-authors and posts (referencing secret-authors).
	resp, body := doJSONReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/setup", map[string]any{
		"setupToken":  "test-only-owner-setup-token-0123456789",
		"email":       "owner@delivery.test",
		"password":    "OwnerPass#2026!",
		"displayName": "Owner",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup: %d %s", resp.StatusCode, body)
	}
	var ownerSetup core.AuthResult
	_ = json.Unmarshal(body, &ownerSetup)
	ownerHdr := map[string]string{"Authorization": "Bearer " + ownerSetup.AccessToken}

	resp, body = doJSONReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/post-types", map[string]any{
		"slug":         "secret-authors",
		"singularName": "Author",
		"pluralName":   "Authors",
		"kind":         "collection",
		"urlTemplate":  "/authors/{slug}",
		"fields": []schema.FieldDefinition{
			{Key: "name", Label: "Name", Type: "string", Required: true},
			{Key: "slug", Label: "Slug", Type: "slug"},
		},
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create secret-authors: %d %s", resp.StatusCode, body)
	}

	resp, body = doJSONReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/post-types", map[string]any{
		"slug":         "posts",
		"singularName": "Post",
		"pluralName":   "Posts",
		"kind":         "collection",
		"urlTemplate":  "/posts/{slug}",
		"fields": []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: "string", Required: true},
			{Key: "slug", Label: "Slug", Type: "slug"},
			{Key: "author", Label: "Author", Type: "reference", Constraints: schema.FieldConstraints{Targets: []string{"secret-authors"}}},
		},
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create posts: %d %s", resp.StatusCode, body)
	}

	// Create unrestricted publisher key + restricted posts-only public_read key.
	createKey := func(payload map[string]any) core.CreateAPIKeyResult {
		r, b := doJSONReq(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/api-keys", payload, ownerHdr)
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("create key: %d %s", r.StatusCode, b)
		}
		var out core.CreateAPIKeyResult
		_ = json.Unmarshal(b, &out)
		return out
	}
	unrestrictedKey := createKey(map[string]any{
		"name":   "Unrestricted Delivery",
		"preset": auth.PresetAgentPublisher,
	})
	postsOnlyKey := createKey(map[string]any{
		"name":             "Posts Only Delivery",
		"preset":           auth.PresetPublicRead,
		"allowedPostTypes": map[string]string{"posts": "read"},
	})
	unrestrictedHdr := map[string]string{"Authorization": "Bearer " + unrestrictedKey.PlaintextKey}
	postsOnlyHdr := map[string]string{"Authorization": "Bearer " + postsOnlyKey.PlaintextKey}

	// Publish one secret-author and one post referencing that author.
	resp, body = doJSONReq(t, http.MethodPost, agentBase+"/agent/v1/collections/secret-authors/entries", map[string]any{
		"status": "published",
		"data":   map[string]any{"name": "Confidential Author", "slug": "secret-alice"},
	}, unrestrictedHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create author: %d %s", resp.StatusCode, body)
	}
	var authorRes core.CreateEntryResult
	_ = json.Unmarshal(body, &authorRes)

	resp, body = doJSONReq(t, http.MethodPost, agentBase+"/agent/v1/collections/posts/entries", map[string]any{
		"status": "published",
		"data": map[string]any{
			"title":  "Public Post",
			"slug":   "public-post",
			"author": authorRes.Entry.ID,
		},
	}, unrestrictedHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create post: %d %s", resp.StatusCode, body)
	}

	// 1. Warm L2 cache with unrestrictedKey on ?expand=author and /sitemap.json.
	resp, body = doJSONReq(t, http.MethodGet, deliveryBase+"/delivery/v1/posts/public-post?expand=author", nil, unrestrictedHdr)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-OvertCMS-Cache") != "MISS" {
		t.Fatalf("unrestricted expand expected 200 MISS, got %d cache=%q body=%s", resp.StatusCode, resp.Header.Get("X-OvertCMS-Cache"), body)
	}
	if !strings.Contains(string(body), "Confidential Author") {
		t.Fatalf("expected unrestricted key to see expanded author, got %s", body)
	}

	resp, body = doJSONReq(t, http.MethodGet, deliveryBase+"/delivery/v1/sitemap.json", nil, unrestrictedHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unrestricted sitemap: %d %s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "/authors/secret-alice") || !strings.Contains(string(body), "/posts/public-post") {
		t.Fatalf("expected unrestricted sitemap to contain both post types, got %s", body)
	}

	// 2. Call the EXACT SAME URLs with postsOnlyKey -> MUST partition cache (MISS) AND filter out secret-authors!
	resp, body = doJSONReq(t, http.MethodGet, deliveryBase+"/delivery/v1/posts/public-post?expand=author", nil, postsOnlyHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("restricted expand: %d %s", resp.StatusCode, body)
	}
	if resp.Header.Get("X-OvertCMS-Cache") != "MISS" {
		t.Fatalf("CROSS-KEY CACHE LEAK: expected MISS for restricted key on ?expand=author, got %q", resp.Header.Get("X-OvertCMS-Cache"))
	}
	if strings.Contains(string(body), "Confidential Author") || strings.Contains(string(body), authorRes.Entry.ID) {
		t.Fatalf("SECURITY VIOLATION: restricted key received disallowed expanded author: %s", body)
	}

	// Second call with postsOnlyKey hits its own cache partition!
	resp, _ = doJSONReq(t, http.MethodGet, deliveryBase+"/delivery/v1/posts/public-post?expand=author", nil, postsOnlyHdr)
	if resp.Header.Get("X-OvertCMS-Cache") != "HIT" {
		t.Fatalf("expected second restricted key call to HIT its own partition, got %q", resp.Header.Get("X-OvertCMS-Cache"))
	}

	// Sitemap with postsOnlyKey MUST NOT include secret-authors and MUST partition cache!
	resp, body = doJSONReq(t, http.MethodGet, deliveryBase+"/delivery/v1/sitemap.json", nil, postsOnlyHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("restricted sitemap: %d %s", resp.StatusCode, body)
	}
	if resp.Header.Get("X-OvertCMS-Cache") != "MISS" {
		t.Fatalf("CROSS-KEY CACHE LEAK: expected MISS for restricted key on sitemap, got %q", resp.Header.Get("X-OvertCMS-Cache"))
	}
	if strings.Contains(string(body), "/authors/secret-alice") {
		t.Fatalf("SECURITY VIOLATION: restricted sitemap leaked secret-authors: %s", body)
	}
	if !strings.Contains(string(body), "/posts/public-post") {
		t.Fatalf("expected restricted sitemap to include /posts/public-post, got %s", body)
	}

	// 3. Verify VersionedDeliveryCache wiring: SnapshotTagVersions & SetWithTagVersions were called,
	// and if an invalidation occurs between snapshot and SetWithTagVersions, the stale response is NOT cached!
	if spyCache.snapshotCalls.Load() == 0 || spyCache.setVersionedCalls.Load() == 0 {
		t.Fatalf("expected VersionedDeliveryCache methods to be invoked, got snapshot=%d set=%d",
			spyCache.snapshotCalls.Load(), spyCache.setVersionedCalls.Load())
	}

	// Simulate concurrent invalidation during compute() on /delivery/v1/site.
	var invalidatedOnce atomic.Bool
	spyCache.onSnapshot = func(ctx context.Context, tags []string) {
		if invalidatedOnce.CompareAndSwap(false, true) {
			_ = spyCache.InvalidateTags(ctx, tags)
		}
	}
	resp, _ = doJSONReq(t, http.MethodGet, deliveryBase+"/delivery/v1/site", nil, unrestrictedHdr)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-OvertCMS-Cache") != "MISS" {
		t.Fatalf("expected MISS during raced compute, got %d %q", resp.StatusCode, resp.Header.Get("X-OvertCMS-Cache"))
	}
	// Because tag version changed during compute, SetWithTagVersions MUST have rejected caching the stale response,
	// so the very next request MUST also be a MISS (NOT a stale HIT)!
	spyCache.onSnapshot = nil
	resp, _ = doJSONReq(t, http.MethodGet, deliveryBase+"/delivery/v1/site", nil, unrestrictedHdr)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-OvertCMS-Cache") != "MISS" {
		t.Fatalf("expected stale response NOT cached after concurrent invalidation (expected MISS, got %q)", resp.Header.Get("X-OvertCMS-Cache"))
	}
}

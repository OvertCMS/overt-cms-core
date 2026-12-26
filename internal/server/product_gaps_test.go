package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
	"github.com/OvertCMS/overt-cms-core/internal/worker"
)

func TestManagedSSOHandoffSingleUseAndSecurity(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate sqlite: %v", err)
	}

	secretKey := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cfg := config.Default()
	cfg.DBDriver = config.DriverSQLite
	cfg.DBDSN = ":memory:"
	cfg.SecretKey = secretKey
	cfg.AuthRequired = true
	cfg.CookieSecure = false
	cfg.ManagedMode = true
	cfg.SetupToken = "test-setup-token-123456"
	cfg.MediaLocalDir = t.TempDir()

	engine := core.NewEngine(st, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(func() { _ = engine.Close() })
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap default site: %v", err)
	}
	if _, err := engine.SetupInitialOwner(ctx, core.SetupOwnerInput{
		Email:       "owner@example.com",
		DisplayName: "Site Owner",
		Password:    "StrongPass!2026",
		SetupToken:  "test-setup-token-123456",
	}); err != nil {
		t.Fatalf("setup owner: %v", err)
	}

	router := buildPlaneHandler(config.PlaneAdmin, engine, slog.New(slog.NewTextHandler(io.Discard, nil)))
	now := engine.Now().UTC()

	// 1. Valid token with fallback email & safe next=/admin sets HttpOnly cookies and redirects 303.
	tok, err := auth.SignManagedSSOToken(auth.ManagedSSOClaims{
		Email:         "org-admin@example.com",
		FallbackEmail: "owner@example.com",
		CloudUserID:   "cloud-user-admin-1",
		JTI:           "jti-managed-sso-1",
		IssuedAt:      now.Unix(),
		ExpiresAt:     now.Add(60 * time.Second).Unix(),
	}, []byte(secretKey))
	if err != nil {
		t.Fatalf("sign managed sso token: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/admin-api/v1/auth/managed-sso?token="+tok+"&next=/admin", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 See Other, got %d (%s)", rec.Code, rec.Body.String())
	}
	if loc := rec.Header().Get("Location"); loc != "/admin" {
		t.Fatalf("expected redirect to /admin, got %q", loc)
	}
	var accessCookie, refreshCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "overtcms_access" {
			accessCookie = c
		}
		if c.Name == "overtcms_refresh" {
			refreshCookie = c
		}
	}
	if accessCookie == nil || accessCookie.Value == "" || !accessCookie.HttpOnly {
		t.Fatalf("expected HttpOnly overtcms_access cookie, got %+v", accessCookie)
	}

	// Verify the issued cookie actually authenticates /admin-api/v1/auth/me.
	meReq := httptest.NewRequest(http.MethodGet, "/admin-api/v1/auth/me", nil)
	meReq.AddCookie(accessCookie)
	meRec := httptest.NewRecorder()
	router.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK {
		t.Fatalf("expected /auth/me 200 with SSO cookie, got %d (%s)", meRec.Code, meRec.Body.String())
	}

	// Capture the initial session expiry from /auth/me to confirm refresh preserves the fixed ceiling.
	var initialMe struct {
		Session struct {
			ExpiresAt time.Time `json:"expiresAt"`
		} `json:"session"`
	}
	if err := json.Unmarshal(meRec.Body.Bytes(), &initialMe); err != nil {
		t.Fatalf("decode initial /auth/me response: %v", err)
	}

	// 1b. Managed SSO sessions MUST rotate cleanly within their bounded RefreshTokenTTL ceiling
	// (so users are not signed out when the 15-minute access token expires), without sliding ExpiresAt.
	if refreshCookie == nil || refreshCookie.Value == "" {
		t.Fatalf("expected HttpOnly overtcms_refresh cookie on managed SSO login")
	}
	refReq := httptest.NewRequest(http.MethodPost, "/admin-api/v1/auth/refresh", strings.NewReader(`{"refreshToken":"`+refreshCookie.Value+`"}`))
	refReq.Header.Set("Content-Type", "application/json")
	refRec := httptest.NewRecorder()
	router.ServeHTTP(refRec, refReq)
	if refRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK refreshing active managed SSO session, got %d (%s)", refRec.Code, refRec.Body.String())
	}
	var refreshedResp struct {
		Session struct {
			FamilyID  string    `json:"familyId"`
			ExpiresAt time.Time `json:"expiresAt"`
		} `json:"session"`
	}
	if err := json.Unmarshal(refRec.Body.Bytes(), &refreshedResp); err != nil {
		t.Fatalf("decode refresh response: %v", err)
	}
	if !strings.HasPrefix(refreshedResp.Session.FamilyID, "msso:") {
		t.Fatalf("expected rotated session to keep msso: family prefix, got %q", refreshedResp.Session.FamilyID)
	}
	if !initialMe.Session.ExpiresAt.IsZero() && !refreshedResp.Session.ExpiresAt.Equal(initialMe.Session.ExpiresAt) {
		t.Fatalf("managed SSO refresh must preserve fixed ExpiresAt ceiling (%v), got %v", initialMe.Session.ExpiresAt, refreshedResp.Session.ExpiresAt)
	}
	var rotatedAccessCookie *http.Cookie
	for _, c := range refRec.Result().Cookies() {
		if c.Name == "overtcms_access" {
			rotatedAccessCookie = c
		}
	}
	if rotatedAccessCookie == nil || rotatedAccessCookie.Value == "" {
		t.Fatalf("expected rotated overtcms_access cookie from refresh")
	}
	meAfterRefreshReq := httptest.NewRequest(http.MethodGet, "/admin-api/v1/auth/me", nil)
	meAfterRefreshReq.AddCookie(rotatedAccessCookie)
	meAfterRefreshRec := httptest.NewRecorder()
	router.ServeHTTP(meAfterRefreshRec, meAfterRefreshReq)
	if meAfterRefreshRec.Code != http.StatusOK {
		t.Fatalf("expected /auth/me 200 with rotated SSO cookie, got %d (%s)", meAfterRefreshRec.Code, meAfterRefreshRec.Body.String())
	}
	accessCookie = rotatedAccessCookie

	// 1c. Revoking the control-plane user's managed-SSO sessions MUST immediately invalidate
	// their session while leaving the real owner's own password login session intact!
	ownerLogin, err := engine.Login(ctx, core.LoginInput{
		Email: "owner@example.com", Password: "StrongPass!2026",
	})
	if err != nil {
		t.Fatalf("owner password login: %v", err)
	}
	revTok, err := auth.SignManagedSSORevokeToken(auth.ManagedSSOClaims{
		CloudUserID: "cloud-user-admin-1",
		Email:       "org-admin@example.com",
		JTI:         "jti-managed-sso-revoke-1",
		IssuedAt:    now.Unix(),
		ExpiresAt:   now.Add(60 * time.Second).Unix(),
	}, []byte(secretKey))
	if err != nil {
		t.Fatalf("sign revoke token: %v", err)
	}
	revReq := httptest.NewRequest(http.MethodPost, "/admin-api/v1/auth/managed-sso/revoke", strings.NewReader(`{"token":"`+revTok+`"}`))
	revReq.Header.Set("Content-Type", "application/json")
	revRec := httptest.NewRecorder()
	router.ServeHTTP(revRec, revReq)
	if revRec.Code != http.StatusOK {
		t.Fatalf("managed-sso revoke failed: %d (%s)", revRec.Code, revRec.Body.String())
	}
	meAfterRevReq := httptest.NewRequest(http.MethodGet, "/admin-api/v1/auth/me", nil)
	meAfterRevReq.AddCookie(accessCookie)
	meAfterRevRec := httptest.NewRecorder()
	router.ServeHTTP(meAfterRevRec, meAfterRevReq)
	if meAfterRevRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected revoked managed-SSO session to return 401, got %d", meAfterRevRec.Code)
	}
	ownerMeReq := httptest.NewRequest(http.MethodGet, "/admin-api/v1/auth/me", nil)
	ownerMeReq.Header.Set("Authorization", "Bearer "+ownerLogin.AccessToken)
	ownerMeRec := httptest.NewRecorder()
	router.ServeHTTP(ownerMeRec, ownerMeReq)
	if ownerMeRec.Code != http.StatusOK {
		t.Fatalf("expected real owner's normal session to remain active, got %d", ownerMeRec.Code)
	}

	// 2. Replaying the same single-use token must fail!
	replayReq := httptest.NewRequest(http.MethodGet, "/admin-api/v1/auth/managed-sso?token="+tok, nil)
	replayReq.Header.Set("Accept", "application/json")
	replayRec := httptest.NewRecorder()
	router.ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on token replay, got %d (%s)", replayRec.Code, replayRec.Body.String())
	}

	// 3. Open-redirect attempt in ?next=https://evil.example must be sanitized to "/".
	tok2, err := auth.SignManagedSSOToken(auth.ManagedSSOClaims{
		Email:     "owner@example.com",
		JTI:       "jti-managed-sso-2",
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(60 * time.Second).Unix(),
	}, []byte(secretKey))
	if err != nil {
		t.Fatalf("sign token 2: %v", err)
	}
	evilReq := httptest.NewRequest(http.MethodGet, "/admin-api/v1/auth/managed-sso?token="+tok2+"&next=//evil.example/phish", nil)
	evilRec := httptest.NewRecorder()
	router.ServeHTTP(evilRec, evilReq)
	if evilRec.Code != http.StatusSeeOther || evilRec.Header().Get("Location") != "/" {
		t.Fatalf("expected open redirect sanitized to '/', got %d loc=%q", evilRec.Code, evilRec.Header().Get("Location"))
	}

	// 4. Disabled when ManagedMode=false.
	cfgOff := cfg
	cfgOff.ManagedMode = false
	engineOff := core.NewEngine(st, cfgOff, slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(func() { _ = engineOff.Close() })
	routerOff := buildPlaneHandler(config.PlaneAdmin, engineOff, slog.New(slog.NewTextHandler(io.Discard, nil)))
	offReq := httptest.NewRequest(http.MethodGet, "/admin-api/v1/auth/managed-sso?token="+tok2, nil)
	offRec := httptest.NewRecorder()
	routerOff.ServeHTTP(offRec, offReq)
	if offRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when ManagedMode=false, got %d", offRec.Code)
	}
}

func TestWebhookCustomHeadersEncryptedAndDelivered(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate sqlite: %v", err)
	}

	var (
		mu              sync.Mutex
		receivedHeaders http.Header
	)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		receivedHeaders = r.Header.Clone()
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(target.Close)

	keyV1 := "1111111111111111111111111111111111111111111111111111111111111111"
	cfg := config.Default()
	cfg.DBDriver = config.DriverSQLite
	cfg.DBDSN = ":memory:"
	cfg.SecretKey = keyV1
	cfg.AuthRequired = false
	cfg.WebhookAllowPrivateIPs = true
	cfg.MediaLocalDir = t.TempDir()

	engine := core.NewEngine(st, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(func() { _ = engine.Close() })
	_, site, err := engine.BootstrapDefaultSite(ctx)
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Owner"}

	// Reserved header must be rejected.
	if _, err := engine.CreateWebhook(ctx, site.Slug, actor, core.CreateWebhookInput{
		Name:   "Bad",
		URL:    target.URL,
		Events: []string{"entry.published"},
		Headers: map[string]string{
			"X-OvertCMS-Signature": "forged",
		},
	}); err == nil {
		t.Fatal("expected reserved X-OvertCMS-* header to be rejected")
	}

	// Create webhook with Authorization + custom GitHub header.
	created, err := engine.CreateWebhook(ctx, site.Slug, actor, core.CreateWebhookInput{
		Name:   "GitHub Dispatch",
		URL:    target.URL,
		Events: []string{"entry.published"},
		Headers: map[string]string{
			"Authorization":        "Bearer ghp_supersecret",
			"X-GitHub-Api-Version": "2022-11-28",
		},
	})
	if err != nil {
		t.Fatalf("create webhook: %v", err)
	}

	// Serialized JSON must include headerKeys and NEVER include plaintext secret values.
	rawJSON, err := json.Marshal(created.Webhook)
	if err != nil {
		t.Fatalf("marshal webhook: %v", err)
	}
	if strings.Contains(string(rawJSON), "ghp_supersecret") {
		t.Fatalf("webhook JSON leaked custom header value: %s", string(rawJSON))
	}
	if len(created.Webhook.HeaderKeys) != 2 || created.Webhook.HeaderKeys[0] != "Authorization" || created.Webhook.HeaderKeys[1] != "X-Github-Api-Version" {
		t.Fatalf("unexpected headerKeys: %+v", created.Webhook.HeaderKeys)
	}

	// Emit an outbox event and run one worker pass to verify headers are delivered.
	ev := &domain.OutboxEvent{
		ID:            domain.NewID(),
		SiteID:        site.ID,
		EventType:     "entry.published",
		ResourceType:  "entry",
		ResourceID:    "e1",
		Payload:       json.RawMessage(`{"event":"entry.published"}`),
		Status:        domain.OutboxStatusPending,
		NextAttemptAt: engine.Now().Add(-time.Second),
		CreatedAt:     engine.Now(),
	}
	if err := st.Outbox().Create(ctx, ev); err != nil {
		t.Fatalf("create outbox event: %v", err)
	}
	wk := worker.New(engine, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	_ = wk.RunOnce(ctx)

	mu.Lock()
	gotAuth := receivedHeaders.Get("Authorization")
	gotGH := receivedHeaders.Get("X-Github-Api-Version")
	gotSig := receivedHeaders.Get("X-Overtcms-Signature")
	mu.Unlock()

	if gotAuth != "Bearer ghp_supersecret" {
		t.Fatalf("expected Authorization header delivered, got %q", gotAuth)
	}
	if gotGH != "2022-11-28" {
		t.Fatalf("expected X-Github-Api-Version delivered, got %q", gotGH)
	}
	if !strings.HasPrefix(gotSig, "sha256=") {
		t.Fatalf("expected X-OvertCMS-Signature header preserved, got %q", gotSig)
	}

	// PATCH omitting Headers must preserve existing custom headers.
	newName := "GitHub Dispatch v2"
	upd, err := engine.UpdateWebhook(ctx, site.Slug, created.Webhook.ID, actor, core.UpdateWebhookInput{
		Name: &newName,
	})
	if err != nil {
		t.Fatalf("update webhook without headers: %v", err)
	}
	if len(upd.Webhook.HeaderKeys) != 2 {
		t.Fatalf("expected headerKeys preserved when Headers omitted, got %+v", upd.Webhook.HeaderKeys)
	}

	// Secret rotation must re-encrypt HeadersEncrypted cleanly under the new secret key.
	keyV2 := "2222222222222222222222222222222222222222222222222222222222222222"
	cfgV2 := cfg
	cfgV2.SecretKey = keyV2
	cfgV2.PreviousSecretKey = keyV1
	engineV2 := core.NewEngine(st, cfgV2, slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(func() { _ = engineV2.Close() })
	if _, err := engineV2.RotateEncryptedSecrets(ctx); err != nil {
		t.Fatalf("rotate encrypted secrets: %v", err)
	}
	whRotated, err := st.Webhooks().GetByIDAnySite(ctx, created.Webhook.ID)
	if err != nil {
		t.Fatalf("reload rotated webhook: %v", err)
	}
	hdrsAfter, err := engineV2.DecryptWebhookHeadersForWebhook(ctx, whRotated)
	if err != nil || hdrsAfter["Authorization"] != "Bearer ghp_supersecret" {
		t.Fatalf("expected rotated custom headers decryptable under v2 key, got %v err=%v", hdrsAfter, err)
	}

	// PATCH with empty map clears custom headers.
	empty := map[string]string{}
	cleared, err := engineV2.UpdateWebhook(ctx, site.Slug, created.Webhook.ID, actor, core.UpdateWebhookInput{
		Headers: &empty,
	})
	if err != nil {
		t.Fatalf("clear webhook headers: %v", err)
	}
	if len(cleared.Webhook.HeaderKeys) != 0 || cleared.Webhook.HeadersEncrypted != "" {
		t.Fatalf("expected custom headers cleared, got keys=%v enc=%q", cleared.Webhook.HeaderKeys, cleared.Webhook.HeadersEncrypted)
	}
}

func TestDefaultBlueprintBootstrapAndBreakingChangeQueryConfirm(t *testing.T) {
	ctx := context.Background()
	for _, bp := range []string{"editorial-blog", "docs-hub", "company-marketing"} {
		st, err := sqlite.Open(ctx, ":memory:")
		if err != nil {
			t.Fatalf("open sqlite (%s): %v", bp, err)
		}
		if err := st.Migrate(ctx); err != nil {
			_ = st.Close()
			t.Fatalf("migrate sqlite (%s): %v", bp, err)
		}
		cfg := config.Default()
		cfg.DBDriver = config.DriverSQLite
		cfg.DBDSN = ":memory:"
		cfg.AuthRequired = false
		cfg.DefaultBlueprint = bp
		cfg.MediaLocalDir = t.TempDir()
		engine := core.NewEngine(st, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
		_, site, err := engine.BootstrapDefaultSite(ctx)
		if err != nil {
			_ = engine.Close()
			_ = st.Close()
			t.Fatalf("bootstrap blueprint %q: %v", bp, err)
		}
		pts, err := engine.ListPostTypes(ctx, site.Slug)
		if err != nil || len(pts) == 0 {
			_ = engine.Close()
			_ = st.Close()
			t.Fatalf("expected post types for blueprint %q, got len=%d err=%v", bp, len(pts), err)
		}

		// Verify breaking PATCH confirmation works via ?confirmBreakingChange=true URL query param!
		if bp == "editorial-blog" {
			router := buildPlaneHandler(config.PlaneAdmin, engine, slog.New(slog.NewTextHandler(io.Discard, nil)))
			// Try removing excerpt field from posts without confirm -> 409 mentioning both JSON body & URL query.
			narrowFields := []schema.FieldDefinition{
				{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true, RequiredOn: schema.RequiredOnDraft, Writable: schema.BoolPtr(true), AIWritable: schema.BoolPtr(true)},
				{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, RequiredOn: schema.RequiredOnPublish, Unique: true, Writable: schema.BoolPtr(true), AIWritable: schema.BoolPtr(true)},
			}
			bodyBytes, _ := json.Marshal(map[string]any{"fields": narrowFields})

			req1 := httptest.NewRequest(http.MethodPatch, "/admin-api/v1/sites/default/post-types/posts", bytes.NewReader(bodyBytes))
			req1.Header.Set("Content-Type", "application/json")
			rec1 := httptest.NewRecorder()
			router.ServeHTTP(rec1, req1)
			if rec1.Code != http.StatusConflict {
				t.Fatalf("expected 409 on unconfirmed breaking PATCH, got %d (%s)", rec1.Code, rec1.Body.String())
			}
			if !strings.Contains(rec1.Body.String(), "JSON body") || !strings.Contains(rec1.Body.String(), "?confirmBreakingChange=true") {
				t.Fatalf("expected 409 message to explain both body and query confirmation, got: %s", rec1.Body.String())
			}

			// Retry the exact same JSON body with ?confirmBreakingChange=true in the URL -> 200 OK!
			req2 := httptest.NewRequest(http.MethodPatch, "/admin-api/v1/sites/default/post-types/posts?confirmBreakingChange=true", bytes.NewReader(bodyBytes))
			req2.Header.Set("Content-Type", "application/json")
			rec2 := httptest.NewRecorder()
			router.ServeHTTP(rec2, req2)
			if rec2.Code != http.StatusOK {
				t.Fatalf("expected 200 on PATCH confirmed via query param, got %d (%s)", rec2.Code, rec2.Body.String())
			}
		}

		_ = engine.Close()
		_ = st.Close()
	}
}

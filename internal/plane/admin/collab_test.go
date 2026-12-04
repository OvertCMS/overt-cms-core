package admin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gorilla/websocket"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/collab"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func TestCheckCollabOriginTrustedProxyXForwardedProto(t *testing.T) {
	t.Run("untrusted peer spoofing X-Forwarded-Proto:https is NOT honored when TrustProxyHeaders is false", func(t *testing.T) {
		cfg := config.Default()
		cfg.CookieSecure = false
		cfg.TrustProxyHeaders = false

		req := httptest.NewRequest(http.MethodGet, "http://cms.example.com/admin-api/v1/sites/default/collections/posts/entries/1/collab", nil)
		req.Host = "cms.example.com"
		req.RemoteAddr = "203.0.113.50:44321"
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("Origin", "https://cms.example.com")

		// Without TLS, CookieSecure=false, and TrustProxyHeaders=false, expected scheme is http:// (not spoofed https://).
		if err := checkCollabOrigin(req, cfg, true); err == nil {
			t.Fatal("expected untrusted X-Forwarded-Proto:https to be ignored and origin rejected")
		}
	})

	t.Run("untrusted peer IP spoofing X-Forwarded-Proto:https is NOT honored even when TrustProxyHeaders is true", func(t *testing.T) {
		cfg := config.Default()
		cfg.CookieSecure = false
		cfg.TrustProxyHeaders = true
		cfg.TrustedProxyCIDRs = []string{"10.0.0.0/8"}

		req := httptest.NewRequest(http.MethodGet, "http://cms.example.com/admin-api/v1/sites/default/collections/posts/entries/1/collab", nil)
		req.Host = "cms.example.com"
		req.RemoteAddr = "203.0.113.50:44321"
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("Origin", "https://cms.example.com")

		if err := checkCollabOrigin(req, cfg, true); err == nil {
			t.Fatal("expected non-trusted-CIDR peer X-Forwarded-Proto:https to be ignored")
		}
	})

	t.Run("trusted proxy peer IP honors X-Forwarded-Proto:https when TrustProxyHeaders is true", func(t *testing.T) {
		cfg := config.Default()
		cfg.CookieSecure = false
		cfg.TrustProxyHeaders = true
		cfg.TrustedProxyCIDRs = []string{"10.0.0.0/8"}

		req := httptest.NewRequest(http.MethodGet, "http://cms.example.com/admin-api/v1/sites/default/collections/posts/entries/1/collab", nil)
		req.Host = "cms.example.com"
		req.RemoteAddr = "10.1.2.3:44321"
		req.Header.Set("X-Forwarded-Proto", "https")
		req.Header.Set("Origin", "https://cms.example.com")

		if err := checkCollabOrigin(req, cfg, true); err != nil {
			t.Fatalf("expected trusted proxy X-Forwarded-Proto:https to allow https origin, got %v", err)
		}
	})
}

func TestPostJoinCollabVerifierRejectsRoleAndCanEditDowngrade(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	st, err := sqlite.Open(ctx, filepath.Join(tmp, "collab_verify.db"))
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
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"
	cfg.MediaLocalDir = filepath.Join(tmp, "media")
	eng := core.NewEngine(st, cfg, nil)
	t.Cleanup(func() { _ = eng.Close() })
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap default site: %v", err)
	}

	ownerRes, err := eng.SetupInitialOwner(ctx, core.SetupOwnerInput{
		SetupToken:  eng.Config().SetupToken,
		Email:       "owner@example.com",
		Password:    "StrongPassword#123",
		DisplayName: "Owner",
	})
	if err != nil {
		t.Fatalf("setup owner: %v", err)
	}
	ownerActor := domain.Actor{Kind: domain.ActorKindUser, ID: ownerRes.User.ID, Name: ownerRes.User.DisplayName}

	invRes, err := eng.CreateInvitation(ctx, ownerActor, core.CreateInvitationInput{
		Email: "editor@example.com",
		Role:  auth.RoleEditor,
	})
	if err != nil {
		t.Fatalf("invite editor: %v", err)
	}
	editorAuth, err := eng.AcceptInvitation(ctx, core.AcceptInvitationInput{
		Token:       invRes.InviteToken,
		Password:    "StrongPassword#456",
		DisplayName: "Editor",
	})
	if err != nil {
		t.Fatalf("accept invite: %v", err)
	}

	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "article",
		SingularName: "Article",
		PluralName:   "Articles",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
		},
	}); err != nil {
		t.Fatalf("create post type: %v", err)
	}
	created, err := eng.CreateEntry(ctx, "default", "article", ownerActor, core.CreateEntryInput{
		Slug: "collab-post",
		Data: map[string]any{"title": "Collab"},
	})
	if err != nil {
		t.Fatalf("create entry: %v", err)
	}

	identity := collab.PeerIdentity{
		UserID:    editorAuth.User.ID,
		SessionID: editorAuth.Session.ID,
		Name:      editorAuth.User.DisplayName,
		Email:     editorAuth.User.Email,
		Role:      auth.RoleEditor,
		CanEdit:   true,
	}
	verifier := buildPostJoinCollabVerifier(ctx, eng, identity, "article", created.Entry, false)
	if verifier == nil {
		t.Fatal("expected non-nil post-join verifier when AuthRequired=true")
	}

	// Unchanged editor role & edit capability passes verification.
	if err := verifier(); err != nil {
		t.Fatalf("expected verifier to succeed before role downgrade, got %v", err)
	}

	// Demote editor -> viewer (viewer still has CapEntryRead, but loses CanEdit).
	viewerRole := auth.RoleViewer
	if _, err := eng.UpdateUserRole(ctx, editorAuth.User.ID, ownerActor, core.UpdateUserRoleInput{
		Role: &viewerRole,
	}); err != nil {
		t.Fatalf("demote user to viewer: %v", err)
	}

	// Post-join verifier MUST reject the stale editable identity with 403 permissions_changed.
	err = verifier()
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusForbidden || apiErr.Code != "permissions_changed" {
		t.Fatalf("expected 403 permissions_changed after role downgrade, got %v", err)
	}
}

func TestCookieCollabWebSocketRateLimitEnforced(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	st, err := sqlite.Open(ctx, filepath.Join(tmp, "collab_cookie_rl.db"))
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
	cfg.CookieSecure = false
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"
	cfg.MediaLocalDir = filepath.Join(tmp, "media")
	eng := core.NewEngine(st, cfg, nil)
	t.Cleanup(func() { _ = eng.Close() })
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap default site: %v", err)
	}

	ownerRes, err := eng.SetupInitialOwner(ctx, core.SetupOwnerInput{
		SetupToken:  eng.Config().SetupToken,
		Email:       "owner@example.com",
		Password:    "StrongPassword#123",
		DisplayName: "Owner",
	})
	if err != nil {
		t.Fatalf("setup owner: %v", err)
	}
	ownerActor := domain.Actor{Kind: domain.ActorKindUser, ID: ownerRes.User.ID, Name: ownerRes.User.DisplayName}

	invRes, err := eng.CreateInvitation(ctx, ownerActor, core.CreateInvitationInput{
		Email: "viewer@example.com",
		Role:  auth.RoleViewer,
	})
	if err != nil {
		t.Fatalf("invite viewer: %v", err)
	}
	viewerAuth, err := eng.AcceptInvitation(ctx, core.AcceptInvitationInput{
		Token:       invRes.InviteToken,
		Password:    "StrongPassword#456",
		DisplayName: "Viewer",
	})
	if err != nil {
		t.Fatalf("accept invite: %v", err)
	}

	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "article",
		SingularName: "Article",
		PluralName:   "Articles",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
		},
	}); err != nil {
		t.Fatalf("create post type: %v", err)
	}
	created, err := eng.CreateEntry(ctx, "default", "article", ownerActor, core.CreateEntryInput{
		Slug: "rate-limit-post",
		Data: map[string]any{"title": "Rate Limit Post"},
	})
	if err != nil {
		t.Fatalf("create entry: %v", err)
	}

	srv := httptest.NewServer(NewRouter(eng, nil))
	defer srv.Close()

	path := fmt.Sprintf("/admin-api/v1/sites/default/collections/article/entries/%s/collab", created.Entry.ID)
	httpURL := srv.URL + path
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + path

	// First request with real cookie-authenticated WebSocket succeeds and consumes 1 rate-limit slot.
	hdr := http.Header{}
	hdr.Set("Origin", srv.URL)
	hdr.Set("Cookie", httpx.CookieAccessToken+"="+viewerAuth.AccessToken)
	conn, resp, err := websocket.DefaultDialer.Dial(wsURL, hdr)
	if err != nil {
		status := 0
		if resp != nil {
			status = resp.StatusCode
		}
		t.Fatalf("initial cookie WS dial failed (status=%d): %v", status, err)
	}
	_ = conn.Close()

	// Consume remaining collabTokenMintRateLimitPerMin-1 slots via cookie-authenticated requests
	// (without Upgrade header they pass auth + rate limit and fail at Upgrade with 400).
	for i := 1; i < collabTokenMintRateLimitPerMin; i++ {
		req, rErr := http.NewRequestWithContext(ctx, http.MethodGet, httpURL, nil)
		if rErr != nil {
			t.Fatalf("new request %d: %v", i, rErr)
		}
		req.Header.Set("Origin", srv.URL)
		req.Header.Set("Cookie", httpx.CookieAccessToken+"="+viewerAuth.AccessToken)
		res, doErr := srv.Client().Do(req)
		if doErr != nil {
			t.Fatalf("request %d failed: %v", i, doErr)
		}
		_ = res.Body.Close()
		if res.StatusCode == http.StatusTooManyRequests {
			t.Fatalf("request %d/%d was rate limited prematurely", i+1, collabTokenMintRateLimitPerMin)
		}
	}

	// Next cookie-authenticated WebSocket dial MUST be rejected with 429 rate_limited + Retry-After!
	connOver, respOver, dialErr := websocket.DefaultDialer.Dial(wsURL, hdr)
	if dialErr == nil {
		_ = connOver.Close()
		t.Fatal("expected cookie-authenticated WebSocket exceeding rate limit to be rejected with 429")
	}
	if respOver == nil || respOver.StatusCode != http.StatusTooManyRequests {
		status := 0
		if respOver != nil {
			status = respOver.StatusCode
		}
		t.Fatalf("expected HTTP 429 Too Many Requests on cookie WS rate limit, got status=%d err=%v", status, dialErr)
	}
	defer func() { _ = respOver.Body.Close() }()
	if respOver.Header.Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on 429 cookie WS response")
	}
	var env domain.ErrorEnvelope
	if err := json.NewDecoder(respOver.Body).Decode(&env); err != nil {
		t.Fatalf("decode 429 body: %v", err)
	}
	if env.Error == nil || env.Error.Applied || env.Error.Code != "rate_limited" {
		t.Fatalf("expected error with applied=false code=rate_limited, got %+v", env.Error)
	}
}

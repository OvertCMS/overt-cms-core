package core_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func makeSamplePNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, color.RGBA{R: 20, G: 140, B: 200, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func newSecurityTestEngine(t *testing.T) (*core.Engine, *time.Time) {
	t.Helper()
	return newSecurityTestEngineWithConfig(t, nil)
}

func newSecurityTestEngineWithConfig(t *testing.T, mutate func(*config.Config)) (*core.Engine, *time.Time) {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "security_test.db")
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
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"
	cfg.AuthRequired = true
	if mutate != nil {
		mutate(&cfg)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng := core.NewEngine(st, cfg, logger)
	now := time.Date(2026, 8, 1, 12, 0, 0, 0, time.UTC)
	eng.SetClock(func() time.Time { return now })
	t.Cleanup(func() { _ = eng.Close() })
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap default site: %v", err)
	}
	return eng, &now
}

func TestAuthMFAAndOIDCSecurity(t *testing.T) {
	ctx := context.Background()
	eng, now := newSecurityTestEngineWithConfig(t, func(cfg *config.Config) {
		cfg.OIDCAutoProvision = true
	})

	// 1. Setup initial owner
	ownerRes, err := eng.SetupInitialOwner(ctx, core.SetupOwnerInput{
		SetupToken:  eng.Config().SetupToken,
		Email:       "owner@example.com",
		Password:    "StrongOwnerPass!2026",
		DisplayName: "Owner",
	})
	if err != nil {
		t.Fatalf("setup owner: %v", err)
	}

	// 2. Refresh rotates session; OLD access token must be rejected!
	refreshed, err := eng.RefreshSession(ctx, ownerRes.RefreshToken, "127.0.0.1", "ua")
	if err != nil {
		t.Fatalf("refresh session: %v", err)
	}
	if _, err := eng.AuthenticateAccessToken(ctx, ownerRes.AccessToken); err == nil {
		t.Fatal("expected rotated access token to be rejected")
	}
	au, err := eng.AuthenticateAccessToken(ctx, refreshed.AccessToken)
	if err != nil {
		t.Fatalf("authenticate refreshed token: %v", err)
	}

	// 3. Enroll & confirm TOTP 2FA, then begin re-enrollment -> active 2FA must remain enabled!
	enroll1, err := eng.BeginTOTPEnrollment(ctx, au)
	if err != nil {
		t.Fatalf("begin totp 1: %v", err)
	}
	code1, _ := auth.GenerateTOTPCode(enroll1.SecretBase32, now.Unix()/30)
	if _, err := eng.ConfirmTOTPEnrollment(ctx, au, code1); err != nil {
		t.Fatalf("confirm totp 1: %v", err)
	}
	au, err = eng.AuthenticateAccessToken(ctx, refreshed.AccessToken)
	if err != nil || !au.HasMFAEnabled {
		t.Fatalf("expected HasMFAEnabled=true, got %+v err=%v", au, err)
	}

	// Begin TOTP re-enrollment without confirming -> must NOT disable active 2FA!
	enroll2, err := eng.BeginTOTPEnrollment(ctx, au)
	if err != nil {
		t.Fatalf("begin totp 2: %v", err)
	}
	loginAttempt, err := eng.Login(ctx, core.LoginInput{
		Email:    "owner@example.com",
		Password: "StrongOwnerPass!2026",
	})
	if err != nil || !loginAttempt.MFARequired {
		t.Fatalf("expected active 2FA preserved during pending TOTP re-enrollment, got %+v err=%v", loginAttempt, err)
	}

	// Confirming TOTP re-enrollment or starting WebAuthn registration without fresh step-up must fail!
	*now = now.Add(20 * time.Minute)
	refreshed2, err := eng.RefreshSession(ctx, refreshed.RefreshToken, "127.0.0.1", "ua")
	if err != nil {
		t.Fatalf("refresh session at T+20m: %v", err)
	}
	auStale, err := eng.AuthenticateAccessToken(ctx, refreshed2.AccessToken)
	if err != nil {
		t.Fatalf("auth stale: %v", err)
	}
	code2, _ := auth.GenerateTOTPCode(enroll2.SecretBase32, now.Unix()/30)
	if _, err := eng.ConfirmTOTPEnrollment(ctx, auStale, code2); err == nil {
		t.Fatal("expected ConfirmTOTPEnrollment on already-MFA-enabled user to require step-up MFA")
	}
	if _, err := eng.BeginWebAuthnRegistration(ctx, auStale); err == nil {
		t.Fatal("expected BeginWebAuthnRegistration on already-MFA-enabled user to require step-up MFA")
	}

	// 4. Logout must revoke entire session family so refresh token fails!
	if err := eng.Logout(ctx, auStale.Session.ID, domain.Actor{Kind: domain.ActorKindUser, ID: auStale.User.ID, Name: auStale.User.DisplayName}); err != nil {
		t.Fatalf("logout: %v", err)
	}
	if _, err := eng.RefreshSession(ctx, refreshed2.RefreshToken, "127.0.0.1", "ua"); err == nil {
		t.Fatal("expected refresh token in logged-out family to be rejected")
	}

	// 5. OIDC: unverified email uses @oidc.local, never promotes to owner, and enforces local MFA!
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	var idpURL, capturedNonce, nextSub, nextEmail string
	var nextEmailVerified bool
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 idpURL,
			"authorization_endpoint": idpURL + "/auth",
			"token_endpoint":         idpURL + "/token",
			"jwks_uri":               idpURL + "/jwks",
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		eBytes := big.NewInt(int64(rsaKey.E)).Bytes()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
				"n": base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(eBytes),
			}},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		hb, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "k1"})
		cb, _ := json.Marshal(map[string]any{
			"iss": idpURL, "sub": nextSub, "aud": "overtcms-app",
			"exp": time.Now().UTC().Add(5 * time.Minute).Unix(), "nonce": capturedNonce,
			"email": nextEmail, "email_verified": nextEmailVerified, "name": "OIDC User",
		})
		in := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
		d := sha256.Sum256([]byte(in))
		s, _ := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, d[:])
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": in + "." + base64.RawURLEncoding.EncodeToString(s)})
	})
	idpSrv := httptest.NewServer(mux)
	defer idpSrv.Close()
	idpURL = idpSrv.URL

	oidcClient, err := auth.NewOIDCClient(auth.OIDCConfig{
		Issuer:      idpURL,
		ClientID:    "overtcms-app",
		RedirectURL: "http://localhost:8080/admin-api/v1/auth/oidc/callback",
		HTTPClient:  idpSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewOIDCClient: %v", err)
	}
	eng.SetOIDCClient(oidcClient)

	nextSub = "unverified-sub-1"
	nextEmail = "spoof@example.com"
	nextEmailVerified = false
	st1, err := eng.StartOIDCLogin(ctx)
	if err != nil {
		t.Fatalf("start oidc 1: %v", err)
	}
	u1, _ := url.Parse(st1.AuthURL)
	capturedNonce = u1.Query().Get("nonce")
	res1, err := eng.CompleteOIDCCallback(ctx, st1.State, "code-1", "127.0.0.1", "ua")
	if err != nil {
		t.Fatalf("complete oidc 1: %v", err)
	}
	if res1.User.Email == "spoof@example.com" || !strings.HasSuffix(res1.User.Email, "@oidc.local") {
		t.Fatalf("expected unverified email rejected and replaced with @oidc.local, got %q", res1.User.Email)
	}
	if res1.User.Role != auth.RoleViewer {
		t.Fatalf("expected OIDC user provisioned as viewer, got %q", res1.User.Role)
	}

	// Enable local TOTP on this OIDC user -> next OIDC login must require local MFA!
	oidcAU, err := eng.AuthenticateAccessToken(ctx, res1.AccessToken)
	if err != nil {
		t.Fatalf("auth oidc user: %v", err)
	}
	oidcEnroll, err := eng.BeginTOTPEnrollment(ctx, oidcAU)
	if err != nil {
		t.Fatalf("begin totp for oidc user: %v", err)
	}
	oidcCode, _ := auth.GenerateTOTPCode(oidcEnroll.SecretBase32, now.Unix()/30)
	if _, err := eng.ConfirmTOTPEnrollment(ctx, oidcAU, oidcCode); err != nil {
		t.Fatalf("confirm totp for oidc user: %v", err)
	}
	st2, _ := eng.StartOIDCLogin(ctx)
	u2, _ := url.Parse(st2.AuthURL)
	capturedNonce = u2.Query().Get("nonce")
	res2, err := eng.CompleteOIDCCallback(ctx, st2.State, "code-2", "127.0.0.1", "ua")
	if err != nil {
		t.Fatalf("complete oidc 2: %v", err)
	}
	if !res2.MFARequired || res2.AccessToken != "" {
		t.Fatalf("expected OIDC login to enforce local MFA challenge, got %+v", res2)
	}

	// 6. Batch daily write rate limit charges N writes instead of 1.
	key := &domain.APIKey{
		ID:            "key-batch-quota",
		DailyWriteCap: 5,
	}
	if err := eng.CheckAPIKeyDailyWriteN(ctx, key, 3); err != nil {
		t.Fatalf("first batch of 3 should pass: %v", err)
	}
	if err := eng.CheckAPIKeyDailyWriteN(ctx, key, 3); err == nil {
		t.Fatal("second batch of 3 should exceed dailyWriteCap=5")
	}
}

func TestIdempotencyActorScopingAndNoCache403(t *testing.T) {
	ctx := context.Background()
	eng, _ := newSecurityTestEngine(t)

	actorA := domain.Actor{Kind: domain.ActorKindAPIKey, ID: "key-a", Name: "Agent A"}
	actorB := domain.Actor{Kind: domain.ActorKindAPIKey, ID: "key-b", Name: "Agent B"}

	// Actor A claims and completes "req-1"
	resA, err := eng.ExecuteIdempotent(ctx, "default", actorA, "req-1", "POST", "/entries", []byte(`{"a":1}`), func(ctx context.Context) (int, any) {
		return http.StatusCreated, map[string]any{"owner": "A"}
	})
	if err != nil || resA.Status != http.StatusCreated {
		t.Fatalf("actor A execute: %+v err=%v", resA, err)
	}

	// Actor B using the exact same Idempotency-Key "req-1" gets its own isolated execution!
	resB, err := eng.ExecuteIdempotent(ctx, "default", actorB, "req-1", "POST", "/entries", []byte(`{"b":2}`), func(ctx context.Context) (int, any) {
		return http.StatusCreated, map[string]any{"owner": "B"}
	})
	if err != nil || resB.Replayed || !strings.Contains(string(resB.Body), `"owner":"B"`) {
		t.Fatalf("actor B must not collide with actor A: %+v err=%v", resB, err)
	}

	// GetOperationForActor isolates Actor B's view to Actor B's response
	opB, err := eng.GetOperationForActor(ctx, "default", "req-1", actorB, false)
	if err != nil || opB.IdempotencyKey != "req-1" || !strings.Contains(string(opB.ResponseBody), `"owner":"B"`) {
		t.Fatalf("unexpected GetOperationForActor for B: %+v err=%v", opB, err)
	}

	// 403 error responses must NOT be cached for 24h!
	calls := 0
	_, err = eng.ExecuteIdempotent(ctx, "default", actorA, "req-403", "POST", "/entries", []byte(`{"x":1}`), func(ctx context.Context) (int, any) {
		calls++
		return http.StatusForbidden, map[string]any{"error": "paused"}
	})
	if err != nil {
		t.Fatalf("first 403 execution returned unexpected err: %v", err)
	}
	resRetry, err := eng.ExecuteIdempotent(ctx, "default", actorA, "req-403", "POST", "/entries", []byte(`{"x":1}`), func(ctx context.Context) (int, any) {
		calls++
		return http.StatusCreated, map[string]any{"ok": true}
	})
	if err != nil || calls != 2 || resRetry.Replayed || resRetry.Status != http.StatusCreated {
		t.Fatalf("expected 403 not cached and retry to succeed, calls=%d res=%+v err=%v", calls, resRetry, err)
	}
}

func TestEntriesDeliveryAndMediaStaging(t *testing.T) {
	ctx := context.Background()
	eng, _ := newSecurityTestEngine(t)
	owner := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}
	writableFalse := false
	minWidth16 := 16

	// Create Authors and Posts post types with readOnly/writable:false field, unique field, cross-ref, and image minWidth constraint.
	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "authors",
		SingularName: "Author",
		PluralName:   "Authors",
		URLTemplate:  "/authors/{slug}",
		Fields: []schema.FieldDefinition{
			{Key: "name", Label: "Name", Type: schema.FieldTypeString, Required: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
			{Key: "favoritePost", Label: "Favorite Post", Type: schema.FieldTypeReference, Constraints: schema.FieldConstraints{Targets: []string{"posts"}}},
		},
	}); err != nil {
		t.Fatalf("create authors: %v", err)
	}
	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "posts",
		SingularName: "Post",
		PluralName:   "Posts",
		URLTemplate:  "/posts/{slug}",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
			{Key: "code", Label: "External Code", Type: schema.FieldTypeString, Unique: true},
			{Key: "internalTag", Label: "Internal Tag", Type: schema.FieldTypeString, Writable: &writableFalse},
			{Key: "author", Label: "Author", Type: schema.FieldTypeReference, Constraints: schema.FieldConstraints{Targets: []string{"authors"}}},
			{Key: "hero", Label: "Hero", Type: schema.FieldTypeImage, Constraints: schema.FieldConstraints{MinWidth: &minWidth16}},
			{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML},
		},
	}); err != nil {
		t.Fatalf("create posts: %v", err)
	}

	// 1. Presigned Staging Flow: intent targets _staging/, CompleteUploadIntent promotes to final serving key!
	bigPNG := makeSamplePNG(t, 32, 32)
	intent, err := eng.CreateUploadIntent(ctx, "default", owner, core.UploadIntentInput{
		Filename:    "hero.png",
		ContentType: "image/png",
		ByteSize:    int64(len(bigPNG)),
	})
	if err != nil {
		t.Fatalf("create upload intent: %v", err)
	}
	if !strings.HasPrefix(intent.Asset.StorageKey, "_staging/") {
		t.Fatalf("expected staging storage key, got %q", intent.Asset.StorageKey)
	}
	parsedUpload, _ := url.Parse(intent.Upload.URL)
	if err := eng.UploadLocalIntentBytes(ctx, "default", intent.Asset.ID, parsedUpload.Query().Get("token"), bytes.NewReader(bigPNG)); err != nil {
		t.Fatalf("upload staging bytes: %v", err)
	}
	completedRes, err := eng.CompleteUploadIntent(ctx, "default", owner, intent.Asset.ID)
	if err != nil {
		t.Fatalf("complete upload intent: %v", err)
	}
	completed := completedRes.Asset
	if strings.HasPrefix(completed.StorageKey, "_staging/") || completed.Status != domain.MediaStatusReady {
		t.Fatalf("expected promoted ready asset, got %+v", completed)
	}

	// Upload a tiny 4x4 PNG to verify MinWidth: 16 media constraint enforcement!
	smallPNG := makeSamplePNG(t, 4, 4)
	smallMedia, err := eng.UploadMedia(ctx, "default", owner, core.UploadMediaInput{
		Filename: "tiny.png",
		Data:     smallPNG,
	})
	if err != nil {
		t.Fatalf("upload small png: %v", err)
	}

	// Create draft author & published author
	pubAuthor, err := eng.CreateEntry(ctx, "default", "authors", owner, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"name": "Ada", "slug": "ada"},
	})
	if err != nil {
		t.Fatalf("create pub author: %v", err)
	}
	draftAuthor, err := eng.CreateEntry(ctx, "default", "authors", owner, core.CreateEntryInput{
		Status: domain.EntryStatusDraft,
		Data:   map[string]any{"name": "Unpublished Draft Author", "slug": "draft-author"},
	})
	if err != nil {
		t.Fatalf("create draft author: %v", err)
	}

	// 2. Tiny image must fail hero MinWidth: 16 constraint!
	if _, err := eng.CreateEntry(ctx, "default", "posts", owner, core.CreateEntryInput{
		Status: domain.EntryStatusDraft,
		Data: map[string]any{
			"title": "Bad Hero",
			"slug":  "bad-hero",
			"hero":  map[string]any{"assetId": smallMedia.Asset.ID, "alt": "tiny"},
		},
	}); err == nil {
		t.Fatal("expected hero image smaller than minWidth=16 to be rejected")
	}

	// 3. Inline <img data-asset-id="..."> with spoofed external src must be canonicalized to asset.URL!
	post1, err := eng.CreateEntry(ctx, "default", "posts", owner, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data: map[string]any{
			"title":  "Canonical Post",
			"slug":   "canonical-post",
			"code":   "CODE-001",
			"author": pubAuthor.Entry.ID,
			"hero":   map[string]any{"assetId": completed.ID, "alt": "hero"},
			"body":   fmt.Sprintf(`<p>Hi</p><img data-asset-id="%s" src="https://evil.tracker.invalid/pixel.png" alt="x">`, completed.ID),
		},
	})
	if err != nil {
		t.Fatalf("create canonical post: %v", err)
	}
	bodyStr, _ := post1.Entry.DraftData["body"].(string)
	if strings.Contains(bodyStr, "evil.tracker.invalid") || !strings.Contains(bodyStr, completed.URL) {
		t.Fatalf("expected inline data-asset-id src canonicalized to %q, got %q", completed.URL, bodyStr)
	}

	// 4. Dual-snapshot refs: editing draft to remove author & hero MUST NOT allow deleting published media or author!
	if _, err := eng.UpdateEntry(ctx, "default", "posts", post1.Entry.ID, owner, core.UpdateEntryInput{
		ExpectedVersion: post1.Entry.Version,
		ClearFields:     []string{"author", "hero", "body"},
	}); err != nil {
		t.Fatalf("update draft clearing refs: %v", err)
	}
	if err := eng.DeleteMedia(ctx, "default", owner, completed.ID, false); err == nil {
		t.Fatal("expected DeleteMedia blocked because published snapshot still references asset")
	}

	// 5. Unique non-slug field enforcement!
	if _, err := eng.CreateEntry(ctx, "default", "posts", owner, core.CreateEntryInput{
		Status: domain.EntryStatusDraft,
		Data: map[string]any{
			"title": "Duplicate Code",
			"slug":  "dup-code",
			"code":  "CODE-001",
		},
	}); err == nil {
		t.Fatal("expected duplicate unique field 'code' to fail with unique_violation")
	}

	// 6. Cross-post-type reference cycle detection (Author -> Post -> Author)!
	post2, err := eng.CreateEntry(ctx, "default", "posts", owner, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data: map[string]any{
			"title":  "Cycle Post",
			"slug":   "cycle-post",
			"author": draftAuthor.Entry.ID,
		},
	})
	if err != nil {
		t.Fatalf("create cycle post: %v", err)
	}
	if _, err := eng.UpdateEntry(ctx, "default", "authors", draftAuthor.Entry.ID, owner, core.UpdateEntryInput{
		ExpectedVersion: draftAuthor.Entry.Version,
		Data:            map[string]any{"favoritePost": post2.Entry.ID},
	}); err == nil {
		t.Fatal("expected cross-post-type cycle (author -> post -> author) to be rejected")
	}

	// 7. Delivery fields+expand ordering & unpublished single-ref becomes nil!
	delEntry, err := eng.GetDeliveryEntry(ctx, "default", "posts", "cycle-post", core.DeliveryGetInput{
		Fields: []string{"title"},
		Expand: []string{"author"},
	})
	if err != nil {
		t.Fatalf("get delivery entry: %v", err)
	}
	authorVal, hasAuthor := delEntry.Entry.Data["author"]
	if !hasAuthor || authorVal != nil {
		t.Fatalf("expected expanded unpublished single-ref 'author' to be present and nil (never raw ID), got present=%v val=%#v", hasAuthor, authorVal)
	}

	// 8. >20 unique external <img> URLs rejected in dryRun without making HTTP calls!
	var imgHTML strings.Builder
	for i := 0; i < 21; i++ {
		fmt.Fprintf(&imgHTML, `<img src="https://example.com/img-%d.png" alt="i%d">`, i, i)
	}
	_, err = eng.CreateEntry(ctx, "default", "posts", owner, core.CreateEntryInput{
		DryRun: true,
		Data: map[string]any{
			"title": "Too Many Images",
			"slug":  "too-many-images",
			"body":  imgHTML.String(),
		},
	})
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != "too_many_inline_images" {
		t.Fatalf("expected too_many_inline_images error, got %v", err)
	}
}

func TestPortableImportDryRunAndMediaDedup(t *testing.T) {
	ctx := context.Background()
	srcEng, _ := newSecurityTestEngine(t)
	dstEng, _ := newSecurityTestEngine(t)
	owner := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	// Seed source site with image + published post referencing that image
	if _, err := srcEng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "posts",
		SingularName: "Post",
		PluralName:   "Posts",
		URLTemplate:  "/posts/{slug}",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
			{Key: "hero", Label: "Hero", Type: schema.FieldTypeImage},
		},
	}); err != nil {
		t.Fatalf("create posts: %v", err)
	}
	pngData := makeSamplePNG(t, 8, 8)
	srcMedia, err := srcEng.UploadMedia(ctx, "default", owner, core.UploadMediaInput{
		Filename: "shared.png",
		Data:     pngData,
	})
	if err != nil {
		t.Fatalf("upload src media: %v", err)
	}
	if _, err := srcEng.CreateEntry(ctx, "default", "posts", owner, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data: map[string]any{
			"title": "Portable Post",
			"slug":  "portable-post",
			"hero":  map[string]any{"assetId": srcMedia.Asset.ID, "alt": "shared"},
		},
	}); err != nil {
		t.Fatalf("create src entry: %v", err)
	}

	var archive bytes.Buffer
	if _, err := srcEng.ExportSiteNDJSON(ctx, "default", &archive); err != nil {
		t.Fatalf("export: %v", err)
	}

	// 1. Invalid archive in dryRun=true MUST return non-nil error!
	badArchive := `{"type":"media","data":{"id":"m1","storageKey":"../escape.png","mimeType":"text/html"}}` + "\n"
	badSummary, err := dstEng.ImportSiteNDJSON(ctx, "default", strings.NewReader(badArchive), true)
	if err == nil || badSummary == nil || len(badSummary.Errors) < 2 {
		t.Fatalf("expected dry-run error on bad storageKey & mimeType, got summary=%+v err=%v", badSummary, err)
	}

	// 2. Pre-upload identical PNG bytes on destination site (different asset ID!) -> import must remap entry hero.assetId!
	dstMedia, err := dstEng.UploadMedia(ctx, "default", owner, core.UploadMediaInput{
		Filename: "preexisting.png",
		Data:     pngData,
	})
	if err != nil {
		t.Fatalf("upload dst media: %v", err)
	}
	if dstMedia.Asset.ID == srcMedia.Asset.ID {
		t.Fatal("expected distinct media IDs across independent sites")
	}

	// Strip site record from archive so target site's custom BaseURL is preserved and PublicURL is recomputed for it.
	newBase := "https://target.example.org"
	if _, err := dstEng.UpdateSite(ctx, "default", core.UpdateSiteInput{BaseURL: &newBase}); err != nil {
		t.Fatalf("update dst base url: %v", err)
	}
	var filtered bytes.Buffer
	for _, line := range strings.Split(strings.TrimSpace(archive.String()), "\n") {
		if strings.Contains(line, `"type":"site"`) {
			continue
		}
		filtered.WriteString(line + "\n")
	}

	if _, err := dstEng.ImportSiteNDJSON(ctx, "default", bytes.NewReader(filtered.Bytes()), false); err != nil {
		t.Fatalf("import with media dedup failed: %v", err)
	}

	imported, err := dstEng.GetEntry(ctx, "default", "posts", "portable-post", "")
	if err != nil {
		t.Fatalf("get imported post: %v", err)
	}
	if imported.PublicURL != "https://target.example.org/posts/portable-post" {
		t.Fatalf("expected PublicURL recomputed for target BaseURL, got %q", imported.PublicURL)
	}
	heroObj, _ := imported.PublishedData["hero"].(map[string]any)
	if heroObj["assetId"] != dstMedia.Asset.ID {
		t.Fatalf("expected deduplicated media ID remapped from %q to %q, got %#v", srcMedia.Asset.ID, dstMedia.Asset.ID, heroObj)
	}
	// Dual-snapshot media ref must also point to dstMedia.Asset.ID so DeleteMedia is blocked!
	if err := dstEng.DeleteMedia(ctx, "default", owner, dstMedia.Asset.ID, false); err == nil {
		t.Fatal("expected DeleteMedia blocked for remapped imported media reference")
	}
}

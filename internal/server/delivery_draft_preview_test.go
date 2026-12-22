package server_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/delivery"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func TestDeliveryAuthenticatedDraftPreviewIsolationAndNoCacheLeak(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}

	cfg := config.Default()
	cfg.AuthRequired = true
	cfg.SecretKey = "draft-preview-test-secret-0123456789abcdef"
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng := core.NewEngine(st, cfg, logger)
	t.Cleanup(func() { _ = eng.Close() })
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("BootstrapDefaultSite: %v", err)
	}
	if _, err := eng.CreateSite(ctx, core.CreateSiteInput{Slug: "other", Name: "Other"}); err != nil {
		t.Fatalf("CreateSite other: %v", err)
	}
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u-owner", Name: "Owner"}

	// Create posts collection + home singleton.
	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "posts",
		SingularName: "Post",
		PluralName:   "Posts",
		Kind:         schema.PostTypeKindCollection,
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
		},
	}); err != nil {
		t.Fatalf("CreatePostType posts: %v", err)
	}
	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "home",
		SingularName: "Home",
		PluralName:   "Home",
		Kind:         schema.PostTypeKindSingleton,
		Fields: []schema.FieldDefinition{
			{Key: "headline", Label: "Headline", Type: schema.FieldTypeString, Required: true},
		},
	}); err != nil {
		t.Fatalf("CreatePostType home: %v", err)
	}

	// Create 1 draft post and 1 draft singleton (neither published).
	if _, err := eng.CreateEntry(ctx, "default", "posts", actor, core.CreateEntryInput{
		Slug: "upcoming-launch",
		Data: map[string]any{"title": "Draft Launch Post"},
	}); err != nil {
		t.Fatalf("CreateEntry post: %v", err)
	}
	if _, err := eng.CreateEntry(ctx, "default", "home", actor, core.CreateEntryInput{
		Slug: "home",
		Data: map[string]any{"headline": "Draft Home Headline"},
	}); err != nil {
		t.Fatalf("CreateEntry singleton: %v", err)
	}

	pubKey, err := eng.CreateAPIKey(ctx, "default", actor, core.CreateAPIKeyInput{Name: "PubRead", Preset: auth.PresetPublicRead})
	if err != nil {
		t.Fatalf("CreateAPIKey pub: %v", err)
	}
	otherKey, err := eng.CreateAPIKey(ctx, "other", actor, core.CreateAPIKeyInput{Name: "OtherDraft", Preset: auth.PresetAgentDrafter})
	if err != nil {
		t.Fatalf("CreateAPIKey other: %v", err)
	}
	draftKey, err := eng.CreateAPIKey(ctx, "default", actor, core.CreateAPIKeyInput{Name: "DraftRead", Preset: auth.PresetAgentDrafter})
	if err != nil {
		t.Fatalf("CreateAPIKey draft: %v", err)
	}

	router := delivery.NewRouter(eng, logger)

	// 1. Public list MUST return 0 items (no draft leak).
	rPub := httptest.NewRequest(http.MethodGet, "/delivery/v1/posts", nil)
	wPub := httptest.NewRecorder()
	router.ServeHTTP(wPub, rPub)
	if wPub.Code != http.StatusOK {
		t.Fatalf("public list status=%d body=%s", wPub.Code, wPub.Body.String())
	}
	var pubList struct {
		Items []map[string]any `json:"items"`
	}
	_ = json.Unmarshal(wPub.Body.Bytes(), &pubList)
	if len(pubList.Items) != 0 {
		t.Fatalf("expected 0 published items, got %d", len(pubList.Items))
	}

	// 2. Draft preview without auth -> 401.
	rNoAuth := httptest.NewRequest(http.MethodGet, "/delivery/v1/posts?preview=draft", nil)
	wNoAuth := httptest.NewRecorder()
	router.ServeHTTP(wNoAuth, rNoAuth)
	if wNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d: %s", wNoAuth.Code, wNoAuth.Body.String())
	}

	// 3. Draft preview with public_read key (missing entries:read) -> 403.
	rWrongScope := httptest.NewRequest(http.MethodGet, "/delivery/v1/posts", nil)
	rWrongScope.Header.Set("X-OvertCMS-Preview", "draft")
	rWrongScope.Header.Set("Authorization", "Bearer "+pubKey.PlaintextKey)
	wWrongScope := httptest.NewRecorder()
	router.ServeHTTP(wWrongScope, rWrongScope)
	if wWrongScope.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for public_read key, got %d: %s", wWrongScope.Code, wWrongScope.Body.String())
	}

	// 4. Draft preview with wrong-site key -> 403.
	rWrongSite := httptest.NewRequest(http.MethodGet, "/delivery/v1/posts?preview=draft", nil)
	rWrongSite.Header.Set("Authorization", "Bearer "+otherKey.PlaintextKey)
	wWrongSite := httptest.NewRecorder()
	router.ServeHTTP(wWrongSite, rWrongSite)
	if wWrongSite.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong-site key, got %d: %s", wWrongSite.Code, wWrongSite.Body.String())
	}

	// 5. Draft preview with valid same-site entries:read key returns draft list, single entry, and singleton with no-store!
	rDraftList := httptest.NewRequest(http.MethodGet, "/delivery/v1/posts", nil)
	rDraftList.Header.Set("X-OvertCMS-Preview", "draft")
	rDraftList.Header.Set("Authorization", "Bearer "+draftKey.PlaintextKey)
	wDraftList := httptest.NewRecorder()
	router.ServeHTTP(wDraftList, rDraftList)
	if wDraftList.Code != http.StatusOK {
		t.Fatalf("draft list status=%d body=%s", wDraftList.Code, wDraftList.Body.String())
	}
	if wDraftList.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("expected Cache-Control private, no-store, got %q", wDraftList.Header().Get("Cache-Control"))
	}
	var draftList struct {
		Items []struct {
			Slug string         `json:"slug"`
			Data map[string]any `json:"data"`
		} `json:"items"`
	}
	_ = json.Unmarshal(wDraftList.Body.Bytes(), &draftList)
	if len(draftList.Items) != 1 || draftList.Items[0].Slug != "upcoming-launch" || draftList.Items[0].Data["title"] != "Draft Launch Post" {
		t.Fatalf("unexpected draft list: %+v", draftList.Items)
	}

	rDraftEntry := httptest.NewRequest(http.MethodGet, "/delivery/v1/posts/upcoming-launch?preview=draft", nil)
	rDraftEntry.Header.Set("Authorization", "Bearer "+draftKey.PlaintextKey)
	wDraftEntry := httptest.NewRecorder()
	router.ServeHTTP(wDraftEntry, rDraftEntry)
	if wDraftEntry.Code != http.StatusOK || wDraftEntry.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("draft entry failed: code=%d cc=%q body=%s", wDraftEntry.Code, wDraftEntry.Header().Get("Cache-Control"), wDraftEntry.Body.String())
	}

	rDraftSingle := httptest.NewRequest(http.MethodGet, "/delivery/v1/singletons/home", nil)
	rDraftSingle.Header.Set("X-OvertCMS-Preview", "draft")
	rDraftSingle.Header.Set("Authorization", "Bearer "+draftKey.PlaintextKey)
	wDraftSingle := httptest.NewRecorder()
	router.ServeHTTP(wDraftSingle, rDraftSingle)
	if wDraftSingle.Code != http.StatusOK || wDraftSingle.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("draft singleton failed: code=%d body=%s", wDraftSingle.Code, wDraftSingle.Body.String())
	}

	// 6. Immediately re-querying public list MUST still return 0 items (zero cache contamination!).
	rPubAfter := httptest.NewRequest(http.MethodGet, "/delivery/v1/posts", nil)
	wPubAfter := httptest.NewRecorder()
	router.ServeHTTP(wPubAfter, rPubAfter)
	var pubAfter struct {
		Items []map[string]any `json:"items"`
	}
	_ = json.Unmarshal(wPubAfter.Body.Bytes(), &pubAfter)
	if len(pubAfter.Items) != 0 {
		t.Fatalf("CACHE LEAK: public list returned %d items after draft preview", len(pubAfter.Items))
	}
}

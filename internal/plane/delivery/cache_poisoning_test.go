package delivery_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

// TestDeliveryCachePoisoningOver10000QueryParamsRejected verifies Finding #6:
// Sending >10,000 query parameters alongside allowlisted parameters (e.g. locale=fr&filter[category]=x)
// MUST return 400 invalid_query and MUST NOT poison the L2 delivery cache for the clean URL.
func TestDeliveryCachePoisoningOver10000QueryParamsRejected(t *testing.T) {
	eng, handler := setupDeliveryEngine(t)
	ctx := context.Background()
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Editor"}

	locales := []string{"en", "fr"}
	if _, err := eng.UpdateSite(ctx, "default", core.UpdateSiteInput{
		Locales: &locales,
	}); err != nil {
		t.Fatalf("UpdateSite locales: %v", err)
	}
	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "articles",
		SingularName: "Article",
		PluralName:   "Articles",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true, Localized: true},
			{Key: "category", Label: "Category", Type: schema.FieldTypeString, Filterable: true},
		},
	}); err != nil {
		t.Fatalf("CreatePostType: %v", err)
	}

	if _, err := eng.CreateEntry(ctx, "default", "articles", actor, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Slug:   "en-news",
		Locale: "en",
		Data:   map[string]any{"title": "English News", "category": "other"},
	}); err != nil {
		t.Fatalf("create en entry: %v", err)
	}
	if _, err := eng.CreateEntry(ctx, "default", "articles", actor, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Slug:   "fr-tech",
		Locale: "fr",
		Data:   map[string]any{"title": "Tech Francais", "category": "x"},
	}); err != nil {
		t.Fatalf("create fr entry: %v", err)
	}

	// Attempt cache poisoning with >10,000 query parameters.
	poisonURL := "/delivery/v1/articles?locale=fr&filter[category]=x" + strings.Repeat("&a=1", 10005)
	poisonReq := httptest.NewRequest(http.MethodGet, poisonURL, nil)
	poisonRec := httptest.NewRecorder()
	handler.ServeHTTP(poisonRec, poisonReq)
	if poisonRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for >10,000 query params, got %d body=%s", poisonRec.Code, poisonRec.Body.String())
	}

	// Clean request MUST return the genuine French filtered article, NOT poisoned default-locale output.
	cleanReq := httptest.NewRequest(http.MethodGet, "/delivery/v1/articles?locale=fr&filter[category]=x", nil)
	cleanRec := httptest.NewRecorder()
	handler.ServeHTTP(cleanRec, cleanReq)
	if cleanRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for clean request, got %d body=%s", cleanRec.Code, cleanRec.Body.String())
	}
	var payload struct {
		Items []struct {
			Slug string         `json:"slug"`
			Data map[string]any `json:"data"`
		} `json:"items"`
	}
	if err := json.Unmarshal(cleanRec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode clean response: %v", err)
	}
	if len(payload.Items) != 1 || payload.Items[0].Slug != "fr-tech" {
		t.Fatalf("delivery cache was poisoned or filtered incorrectly: got %+v", payload.Items)
	}
}

package core_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

type stubEntryCounter struct {
	counts map[string]int64
}

func (s stubEntryCounter) CountByPostType(_ context.Context, _, postTypeSlug string) (int64, error) {
	return s.counts[postTypeSlug], nil
}

func TestComponentInUseGuards(t *testing.T) {
	ctx := context.Background()
	engine := newTestEngine(t)
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	// Create leaf component + parent component referencing leaf.
	if _, err := engine.CreateComponent(ctx, "default", core.CreateComponentInput{
		Slug:        "badge",
		Label:       "Badge",
		Instruction: "Small status badge.",
		Fields:      []schema.FieldDefinition{{Key: "label", Label: "Label", Type: schema.FieldTypeString, Required: true}},
	}); err != nil {
		t.Fatalf("create badge component: %v", err)
	}
	if _, err := engine.CreateComponent(ctx, "default", core.CreateComponentInput{
		Slug:        "callout",
		Label:       "Callout",
		Instruction: "Callout box.",
		Fields: []schema.FieldDefinition{
			{Key: "body", Label: "Body", Type: schema.FieldTypeText, Required: true},
			{Key: "badge", Label: "Badge", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "badge"}},
		},
	}); err != nil {
		t.Fatalf("create callout component: %v", err)
	}

	// Deleting "badge" must fail 409 component_in_use because "callout" references it.
	err := engine.DeleteComponent(ctx, "default", "badge")
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.Code != "component_in_use" {
		t.Fatalf("expected 409 component_in_use deleting badge, got %+v", err)
	}

	// Create a post type referencing "callout" via rich_html.allowedComponents.
	if _, err := engine.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "article",
		SingularName: "Article",
		PluralName:   "Articles",
		Fields: []schema.FieldDefinition{
			{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{AllowedComponents: []string{"callout"}}},
		},
	}); err != nil {
		t.Fatalf("create article post type: %v", err)
	}

	// Deleting "callout" must fail 409 component_in_use because "article" allows it in rich_html.
	err = engine.DeleteComponent(ctx, "default", "callout")
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.Code != "component_in_use" {
		t.Fatalf("expected 409 component_in_use deleting callout, got %+v", err)
	}

	// Delete article (confirmed), then callout, then badge — all succeed cleanly.
	if err := engine.DeletePostType(ctx, "default", "article", true); err != nil {
		t.Fatalf("delete article: %v", err)
	}
	if err := engine.DeleteComponent(ctx, "default", "callout"); err != nil {
		t.Fatalf("delete callout: %v", err)
	}
	if err := engine.DeleteComponent(ctx, "default", "badge"); err != nil {
		t.Fatalf("delete badge: %v", err)
	}
}

func TestPostTypeInUseAndBreakingConfirmationFlow(t *testing.T) {
	ctx := context.Background()
	engine := newTestEngine(t)
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	engine.SetEntryCounter(stubEntryCounter{counts: map[string]int64{"article": 42, "author": 7}})

	// Create author post type.
	if _, err := engine.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "author",
		SingularName: "Author",
		PluralName:   "Authors",
		Instruction:  "Editorial author bios.",
		Fields: []schema.FieldDefinition{
			{Key: "name", Label: "Name", Type: schema.FieldTypeString, Required: true, Instruction: "Full name."},
		},
	}); err != nil {
		t.Fatalf("create author: %v", err)
	}

	// Create article post type referencing author AND self-referencing article.
	article, err := engine.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:            "article",
		SingularName:    "Article",
		PluralName:      "Articles",
		Instruction:     "News articles.",
		DisplayField:    "title",
		SlugSourceField: "title",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true, Instruction: "Headline.", Constraints: schema.FieldConstraints{MaxLength: schema.IntPtr(120)}},
			{Key: "author", Label: "Author", Type: schema.FieldTypeReference, Required: true, Instruction: "Primary author.", Constraints: schema.FieldConstraints{Targets: []string{"author"}}},
			{Key: "parent", Label: "Parent", Type: schema.FieldTypeReference, Constraints: schema.FieldConstraints{Targets: []string{"article"}}},
		},
	})
	if err != nil {
		t.Fatalf("create article: %v", err)
	}
	if article.SchemaVersion != 1 || article.Fields[0].FieldID == "" {
		t.Fatalf("unexpected created article: %+v", article)
	}
	origTitleFieldID := article.Fields[0].FieldID
	origAuthorFieldID := article.Fields[1].FieldID

	// Deleting "author" must fail 409 post_type_in_use because "article" targets it.
	err = engine.DeletePostType(ctx, "default", "author", true)
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.Code != "post_type_in_use" {
		t.Fatalf("expected 409 post_type_in_use deleting author, got %+v", err)
	}

	// Non-breaking update (add optional field) succeeds without confirmBreakingChange and preserves FieldIDs.
	fieldsV2 := []schema.FieldDefinition{
		{Key: "title", Label: "Headline", Type: schema.FieldTypeString, Required: true, Instruction: "Headline.", Constraints: schema.FieldConstraints{MaxLength: schema.IntPtr(140)}},
		{Key: "author", Label: "Author", Type: schema.FieldTypeReference, Required: true, Instruction: "Primary author.", Constraints: schema.FieldConstraints{Targets: []string{"author"}}},
		{Key: "parent", Label: "Parent", Type: schema.FieldTypeReference, Constraints: schema.FieldConstraints{Targets: []string{"article"}}},
		{Key: "subtitle", Label: "Subtitle", Type: schema.FieldTypeString, Required: false, Instruction: "Optional deck."},
	}
	updatedV2, driftV2, err := engine.UpdatePostType(ctx, "default", "article", core.UpdatePostTypeInput{
		Fields: &fieldsV2,
	})
	if err != nil {
		t.Fatalf("non-breaking update failed: %v", err)
	}
	if driftV2.Breaking {
		t.Fatalf("expected non-breaking drift, got %+v", driftV2)
	}
	if updatedV2.SchemaVersion != 2 {
		t.Fatalf("expected schemaVersion 2, got %d", updatedV2.SchemaVersion)
	}
	if updatedV2.Fields[0].FieldID != origTitleFieldID || updatedV2.Fields[1].FieldID != origAuthorFieldID {
		t.Fatalf("expected immutable FieldIDs preserved: got (%s, %s), want (%s, %s)",
			updatedV2.Fields[0].FieldID, updatedV2.Fields[1].FieldID, origTitleFieldID, origAuthorFieldID)
	}
	if updatedV2.Fields[3].FieldID == "" {
		t.Fatal("expected newly added subtitle field to get UUIDv7 FieldID")
	}

	// Breaking update (tighten maxLength + remove subtitle) WITHOUT confirmBreakingChange returns 409 with affectedEntriesCount=42.
	fieldsV3 := []schema.FieldDefinition{
		{Key: "title", Label: "Headline", Type: schema.FieldTypeString, Required: true, Constraints: schema.FieldConstraints{MaxLength: schema.IntPtr(60)}},
		{Key: "author", Label: "Author", Type: schema.FieldTypeReference, Required: true, Constraints: schema.FieldConstraints{Targets: []string{"author"}}},
	}
	_, _, err = engine.UpdatePostType(ctx, "default", "article", core.UpdatePostTypeInput{
		Fields: &fieldsV3,
	})
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.Code != "breaking_schema_change_confirmation_required" {
		t.Fatalf("expected 409 breaking_schema_change_confirmation_required, got %+v", err)
	}
	if apiErr.Details["affectedEntriesCount"] != int64(42) {
		t.Fatalf("expected affectedEntriesCount=42, got %+v", apiErr.Details)
	}

	// Repeating with ConfirmBreakingChange: true succeeds and bumps schemaVersion to 3.
	updatedV3, driftV3, err := engine.UpdatePostType(ctx, "default", "article", core.UpdatePostTypeInput{
		Fields:                &fieldsV3,
		ConfirmBreakingChange: true,
	})
	if err != nil {
		t.Fatalf("confirmed breaking update failed: %v", err)
	}
	if !driftV3.Breaking || updatedV3.SchemaVersion != 3 {
		t.Fatalf("expected breaking=true and schemaVersion=3, got %+v / v%d", driftV3, updatedV3.SchemaVersion)
	}

	versions, err := engine.ListPostTypeSchemaVersions(ctx, "default", "article")
	if err != nil || len(versions) != 3 || versions[0].Version != 3 {
		t.Fatalf("expected 3 schema versions newest first, got %+v (err %v)", versions, err)
	}

	// Deleting "article" without confirmBreakingChange returns 409.
	err = engine.DeletePostType(ctx, "default", "article", false)
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.Code != "breaking_schema_change_confirmation_required" {
		t.Fatalf("expected 409 confirmation required for delete, got %+v", err)
	}

	// Deleting "article" with confirmBreakingChange=true succeeds (self-reference does NOT block!).
	if err := engine.DeletePostType(ctx, "default", "article", true); err != nil {
		t.Fatalf("expected confirmed delete of self-referencing article to succeed, got %v", err)
	}
	// Now "author" is unreferenced and can be deleted.
	if err := engine.DeletePostType(ctx, "default", "author", true); err != nil {
		t.Fatalf("expected confirmed delete of author to succeed, got %v", err)
	}
}

func TestCheckSchemaFingerprintAndSiteSchemaContract(t *testing.T) {
	ctx := context.Background()
	engine := newTestEngine(t)
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	// Capture initial empty site fingerprint.
	initialSite, err := engine.GetSite(ctx, "default")
	if err != nil {
		t.Fatalf("get site: %v", err)
	}
	fpEmpty := initialSite.SchemaFingerprint

	// Empty header -> nil, nil.
	if warnings, err := engine.CheckSchemaFingerprint(ctx, "default", ""); err != nil || len(warnings) != 0 {
		t.Fatalf("expected nil/nil for empty fingerprint, got %+v, %v", warnings, err)
	}

	// Create article post type (non-breaking capability gain over empty site!).
	ptV1, err := engine.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "article",
		SingularName: "Article",
		PluralName:   "Articles",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true, Constraints: schema.FieldConstraints{MaxLength: schema.IntPtr(100)}},
			{Key: "author", Label: "Author", Type: schema.FieldTypeReference, Constraints: schema.FieldConstraints{Targets: []string{"article"}}},
		},
	})
	if err != nil {
		t.Fatalf("create article: %v", err)
	}

	siteAfterCreate, err := engine.GetSite(ctx, "default")
	if err != nil {
		t.Fatalf("get site: %v", err)
	}
	fpV1 := siteAfterCreate.SchemaFingerprint

	// Exact match -> nil, nil.
	if warnings, err := engine.CheckSchemaFingerprint(ctx, "default", fpV1); err != nil || len(warnings) != 0 {
		t.Fatalf("expected nil/nil on exact match, got %+v, %v", warnings, err)
	}

	// Empty site fingerprint -> non-breaking capability gain warning!
	warnings, err := engine.CheckSchemaFingerprint(ctx, "default", fpEmpty)
	if err != nil || len(warnings) != 1 || warnings[0].Code != "schema_capability_gain" {
		t.Fatalf("expected schema_capability_gain warning from empty fp, got warnings=%+v err=%v", warnings, err)
	}

	// Non-breaking update (add optional summary field) -> old fpV1 yields warning, not 409!
	fieldsV2 := append([]schema.FieldDefinition{}, ptV1.Fields...)
	fieldsV2 = append(fieldsV2, schema.FieldDefinition{Key: "summary", Label: "Summary", Type: schema.FieldTypeText})
	if _, _, err := engine.UpdatePostType(ctx, "default", "article", core.UpdatePostTypeInput{Fields: &fieldsV2}); err != nil {
		t.Fatalf("update v2: %v", err)
	}
	siteV2, _ := engine.GetSite(ctx, "default")
	fpV2 := siteV2.SchemaFingerprint

	warnings, err = engine.CheckSchemaFingerprint(ctx, "default", fpV1)
	if err != nil || len(warnings) != 1 || warnings[0].CurrentFingerprint != fpV2 {
		t.Fatalf("expected non-breaking warning from fpV1 to fpV2, got warnings=%+v err=%v", warnings, err)
	}

	// Breaking update (tighten maxLength 100 -> 50) -> old fpV2 returns 409 schema_drift_detected!
	fieldsV3 := append([]schema.FieldDefinition{}, fieldsV2...)
	fieldsV3[0].Constraints.MaxLength = schema.IntPtr(50)
	if _, _, err := engine.UpdatePostType(ctx, "default", "article", core.UpdatePostTypeInput{
		Fields:                &fieldsV3,
		ConfirmBreakingChange: true,
	}); err != nil {
		t.Fatalf("update v3: %v", err)
	}
	siteV3, _ := engine.GetSite(ctx, "default")

	_, err = engine.CheckSchemaFingerprint(ctx, "default", fpV2)
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.Code != "schema_drift_detected" {
		t.Fatalf("expected 409 schema_drift_detected after breaking change, got %+v", err)
	}
	if apiErr.Details["currentFingerprint"] != siteV3.SchemaFingerprint {
		t.Fatalf("expected currentFingerprint %s, got %+v", siteV3.SchemaFingerprint, apiErr.Details)
	}

	// Unknown fingerprint returns 409 schema_drift_detected.
	_, err = engine.CheckSchemaFingerprint(ctx, "default", "sha256:0000000000000000000000000000000000000000000000000000000000000000")
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.Code != "schema_drift_detected" {
		t.Fatalf("expected 409 schema_drift_detected for unknown fingerprint, got %+v", err)
	}

	// Verify GetSiteSchema populates searchEndpoint on reference fields.
	contract, err := engine.GetSiteSchema(ctx, "default")
	if err != nil {
		t.Fatalf("get site schema: %v", err)
	}
	if len(contract.PostTypes) != 1 {
		t.Fatalf("expected 1 post type, got %d", len(contract.PostTypes))
	}
	authorField := contract.PostTypes[0].Fields[1]
	wantEndpoint := "/agent/v1/collections/article/fields/author/options"
	if authorField.SearchEndpoint != wantEndpoint {
		t.Fatalf("expected searchEndpoint %q, got %q", wantEndpoint, authorField.SearchEndpoint)
	}
}

func TestSchemaStateMachineAndReconciliation(t *testing.T) {
	ctx := context.Background()
	engine := newTestEngine(t)
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	adminActor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}
	agentCtx := core.WithActor(ctx, domain.Actor{Kind: domain.ActorKindMCP, ID: "key-1", Name: "Schema Agent"})

	// 1. Create baseline component and post types for kill-switch, reference, and drift tests.
	if _, err := engine.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "author",
		SingularName: "Author",
		PluralName:   "Authors",
		Fields: []schema.FieldDefinition{
			{Key: "name", Label: "Name", Type: schema.FieldTypeString, Required: true},
		},
	}); err != nil {
		t.Fatalf("create author: %v", err)
	}
	if _, err := engine.CreateComponent(ctx, "default", core.CreateComponentInput{
		Slug:  "author_card",
		Label: "Author Card",
		Fields: []schema.FieldDefinition{
			{Key: "authorRef", Label: "Author Ref", Type: schema.FieldTypeReference, Constraints: schema.FieldConstraints{Targets: []string{"author"}}},
		},
	}); err != nil {
		t.Fatalf("create author_card component: %v", err)
	}

	// 2. DeletePostType MUST scan standalone components for dangling reference.targets!
	if err := engine.DeletePostType(ctx, "default", "author", true); err == nil {
		t.Fatal("expected 409 post_type_in_use when standalone component references author")
	} else {
		var apiErr *domain.APIError
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.Code != "post_type_in_use" {
			t.Fatalf("expected 409 post_type_in_use, got %+v", err)
		}
	}

	// 3. Kill switch MUST block all 6 schema mutation methods for agent actors inside core/schema.go.
	if _, err := engine.SetAgentWritesPaused(ctx, "default", adminActor, true); err != nil {
		t.Fatalf("pause agent writes: %v", err)
	}
	assertPaused := func(name string, err error) {
		t.Helper()
		var apiErr *domain.APIError
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusServiceUnavailable || apiErr.Code != "agent_writes_paused" {
			t.Fatalf("%s: expected 503 agent_writes_paused, got %+v", name, err)
		}
	}
	lbl := "Updated"
	assertPaused("CreateComponent", func() error {
		_, err := engine.CreateComponent(agentCtx, "default", core.CreateComponentInput{
			Slug:   "blocked_comp",
			Label:  "Blocked",
			Fields: []schema.FieldDefinition{{Key: "x", Label: "X", Type: schema.FieldTypeString}},
		})
		return err
	}())
	assertPaused("UpdateComponent", func() error {
		_, err := engine.UpdateComponent(agentCtx, "default", "author_card", core.UpdateComponentInput{Label: &lbl})
		return err
	}())
	assertPaused("DeleteComponent", engine.DeleteComponent(agentCtx, "default", "author_card"))
	assertPaused("CreatePostType", func() error {
		_, err := engine.CreatePostType(agentCtx, "default", core.CreatePostTypeInput{
			Slug:         "blocked_pt",
			SingularName: "Blocked",
			PluralName:   "Blockeds",
		})
		return err
	}())
	assertPaused("UpdatePostType", func() error {
		_, _, err := engine.UpdatePostType(agentCtx, "default", "author", core.UpdatePostTypeInput{SingularName: &lbl})
		return err
	}())
	assertPaused("DeletePostType", engine.DeletePostType(agentCtx, "default", "author", true))

	if _, err := engine.SetAgentWritesPaused(ctx, "default", adminActor, false); err != nil {
		t.Fatalf("resume agent writes: %v", err)
	}

	// 4. DeletePostType preserves post_type_schema_versions so post_type_removed drift works!
	if err := engine.DeleteComponent(ctx, "default", "author_card"); err != nil {
		t.Fatalf("delete author_card: %v", err)
	}
	authorPT, err := engine.GetPostType(ctx, "default", "author")
	if err != nil {
		t.Fatalf("get author: %v", err)
	}
	authorFP := authorPT.SchemaFingerprint
	if err := engine.DeletePostType(ctx, "default", "author", true); err != nil {
		t.Fatalf("delete author: %v", err)
	}
	_, err = engine.CheckSchemaFingerprintForPostType(ctx, "default", "author", authorFP)
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.Code != "schema_drift_detected" {
		t.Fatalf("expected 409 schema_drift_detected for deleted post type fp, got %+v", err)
	}
	changes, _ := apiErr.Details["breakingChanges"].([]schema.DriftChange)
	if len(changes) == 0 || changes[0].Kind != "post_type_removed" {
		t.Fatalf("expected post_type_removed breaking change after deletion, got details=%+v", apiErr.Details)
	}

	// 5. Cross-post-type fingerprint scoping + list reference search endpoints.
	alphaPT, err := engine.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "alpha",
		SingularName: "Alpha",
		PluralName:   "Alphas",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "code", Label: "Code", Type: schema.FieldTypeString},
			{Key: "rank", Label: "Rank", Type: schema.FieldTypeNumber},
		},
	})
	if err != nil {
		t.Fatalf("create alpha: %v", err)
	}
	betaPT, err := engine.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "beta",
		SingularName: "Beta",
		PluralName:   "Betas",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{
				Key:   "relatedAlphas",
				Label: "Related Alphas",
				Type:  schema.FieldTypeList,
				Constraints: schema.FieldConstraints{
					Of: &schema.ListItemSpec{
						Type:        schema.FieldTypeReference,
						Constraints: &schema.FieldConstraints{Targets: []string{"alpha"}},
					},
				},
			},
			{
				Key:   "cards",
				Label: "Cards",
				Type:  schema.FieldTypeList,
				Constraints: schema.FieldConstraints{
					Of: &schema.ListItemSpec{
						Type: schema.FieldTypeObject,
						Constraints: &schema.FieldConstraints{
							Fields: []schema.FieldDefinition{
								{Key: "target", Label: "Target", Type: schema.FieldTypeReference, Constraints: schema.FieldConstraints{Targets: []string{"alpha"}}},
							},
						},
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("create beta: %v", err)
	}
	if _, err := engine.CheckSchemaFingerprintForPostType(ctx, "default", "beta", alphaPT.SchemaFingerprint); err == nil {
		t.Fatal("expected cross-post-type fingerprint to be rejected for beta")
	} else if !errors.As(err, &apiErr) || apiErr.Code != "schema_drift_detected" || apiErr.Details["reason"] != "post_type_fingerprint_mismatch" {
		t.Fatalf("expected post_type_fingerprint_mismatch, got %+v", err)
	}
	if w, err := engine.CheckSchemaFingerprintForPostType(ctx, "default", "beta", betaPT.SchemaFingerprint); err != nil || len(w) != 0 {
		t.Fatalf("expected exact beta fp match, got w=%+v err=%v", w, err)
	}

	betaSchema, err := engine.GetPostTypeSchema(ctx, "default", "beta")
	if err != nil {
		t.Fatalf("get beta schema: %v", err)
	}
	if betaSchema.PostType.Fields[1].SearchEndpoint != "/agent/v1/collections/beta/fields/relatedAlphas/options" {
		t.Fatalf("expected list-of-reference searchEndpoint, got %q", betaSchema.PostType.Fields[1].SearchEndpoint)
	}
	if betaSchema.PostType.Fields[2].Constraints.Of.Constraints.Fields[0].SearchEndpoint != "/agent/v1/collections/beta/fields/cards.target/options" {
		t.Fatalf("expected list.of.constraints.fields searchEndpoint, got %q", betaSchema.PostType.Fields[2].Constraints.Of.Constraints.Fields[0].SearchEndpoint)
	}

	// 6. Entry invariant reconciliation on UpdatePostType:
	//  - collection -> singleton cardinality guard & __singleton__ backfill
	//  - enabling Unique conflict rollback, backfill, and disable pruning
	//  - enabling Filterable/Sortable field-index backfill
	e1, err := engine.CreateEntry(ctx, "default", "alpha", adminActor, core.CreateEntryInput{
		Slug: "a-1",
		Data: map[string]any{"title": "One", "code": "DUP", "rank": 10},
	})
	if err != nil {
		t.Fatalf("create e1: %v", err)
	}
	e2, err := engine.CreateEntry(ctx, "default", "alpha", adminActor, core.CreateEntryInput{
		Slug: "a-2",
		Data: map[string]any{"title": "Two", "code": "DUP", "rank": 20},
	})
	if err != nil {
		t.Fatalf("create e2: %v", err)
	}

	// 6a. Enabling Unique on "code" must fail 409 unique_field_conflict and roll back cleanly.
	uniqueFields := []schema.FieldDefinition{
		{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
		{Key: "code", Label: "Code", Type: schema.FieldTypeString, Unique: true},
		{Key: "rank", Label: "Rank", Type: schema.FieldTypeNumber, Filterable: true, Sortable: true},
	}
	if _, _, err := engine.UpdatePostType(ctx, "default", "alpha", core.UpdatePostTypeInput{
		Fields:                &uniqueFields,
		ConfirmBreakingChange: true,
	}); err == nil {
		t.Fatal("expected 409 unique_field_conflict enabling Unique on duplicate existing data")
	} else if !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.Code != "unique_field_conflict" {
		t.Fatalf("expected 409 unique_field_conflict, got %+v", err)
	}

	// Fix duplicate on e2, then enabling Unique + Filterable/Sortable must succeed and backfill indexes.
	if _, err := engine.UpdateEntry(ctx, "default", "alpha", e2.Entry.ID, adminActor, core.UpdateEntryInput{
		ExpectedVersion: e2.Entry.Version,
		Data:            map[string]any{"code": "UNIQ-2"},
	}); err != nil {
		t.Fatalf("update e2 code: %v", err)
	}
	if _, _, err := engine.UpdatePostType(ctx, "default", "alpha", core.UpdatePostTypeInput{
		Fields:                &uniqueFields,
		ConfirmBreakingChange: true,
	}); err != nil {
		t.Fatalf("enable unique+filterable+sortable: %v", err)
	}

	// Verify backfilled unique constraint blocks duplicate create.
	if _, err := engine.CreateEntry(ctx, "default", "alpha", adminActor, core.CreateEntryInput{
		Slug: "a-3",
		Data: map[string]any{"title": "Three", "code": "DUP", "rank": 30},
	}); err == nil {
		t.Fatal("expected unique conflict on backfilled code=DUP")
	}

	// Verify backfilled filterable/sortable index finds pre-existing e2.
	filtered, err := engine.ListEntries(ctx, "default", "alpha", core.ListEntriesInput{
		Filters: map[string]map[string]string{"rank": {"eq": "20"}},
		Sort:    "-rank",
	})
	if err != nil {
		t.Fatalf("list filtered entries: %v", err)
	}
	if len(filtered.Entries) != 1 || filtered.Entries[0].ID != e2.Entry.ID {
		t.Fatalf("expected backfilled rank index to return e2, got %+v", filtered.Entries)
	}

	// 6b. collection -> singleton rejected while 2 active entries exist in "en".
	singletonKind := schema.PostTypeKindSingleton
	if _, _, err := engine.UpdatePostType(ctx, "default", "alpha", core.UpdatePostTypeInput{
		Kind:                  &singletonKind,
		ConfirmBreakingChange: true,
	}); err == nil {
		t.Fatal("expected 409 singleton_cardinality_violation converting collection with 2 active entries")
	} else if !errors.As(err, &apiErr) || apiErr.Status != http.StatusConflict || apiErr.Code != "singleton_cardinality_violation" {
		t.Fatalf("expected 409 singleton_cardinality_violation, got %+v", err)
	}

	// Trash e2, then convert to singleton and verify __singleton__ backfill prevents a second entry.
	e2Fresh, err := engine.GetEntry(ctx, "default", "alpha", e2.Entry.ID, "en")
	if err != nil {
		t.Fatalf("reload e2: %v", err)
	}
	if _, err := engine.TrashEntry(ctx, "default", "alpha", e2Fresh.ID, adminActor, core.TrashEntryInput{
		ExpectedVersion: e2Fresh.Version,
	}); err != nil {
		t.Fatalf("trash e2: %v", err)
	}
	if _, _, err := engine.UpdatePostType(ctx, "default", "alpha", core.UpdatePostTypeInput{
		Kind:                  &singletonKind,
		ConfirmBreakingChange: true,
	}); err != nil {
		t.Fatalf("convert alpha to singleton: %v", err)
	}
	if _, err := engine.CreateEntry(ctx, "default", "alpha", adminActor, core.CreateEntryInput{
		Slug: "second-singleton",
		Data: map[string]any{"title": "Second", "code": "NEW", "rank": 5},
	}); err == nil {
		t.Fatal("expected 409 singleton_already_exists after collection -> singleton backfill")
	}
	_ = e1

	// 7. Concurrent schema mutations (-race safety & monotonic site schema version).
	siteBefore, err := engine.GetSite(ctx, "default")
	if err != nil {
		t.Fatalf("get site before race: %v", err)
	}
	const workers = 6
	var wg sync.WaitGroup
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := engine.CreateComponent(ctx, "default", core.CreateComponentInput{
				Slug:  fmt.Sprintf("race_comp_%d", i),
				Label: fmt.Sprintf("Race Comp %d", i),
				Fields: []schema.FieldDefinition{
					{Key: "text", Label: "Text", Type: schema.FieldTypeString},
				},
			})
			if err != nil {
				errCh <- err
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent CreateComponent failed: %v", err)
	}
	siteAfter, err := engine.GetSite(ctx, "default")
	if err != nil {
		t.Fatalf("get site after race: %v", err)
	}
	if siteAfter.SchemaVersion != siteBefore.SchemaVersion+workers {
		t.Fatalf("expected site schemaVersion=%d, got %d", siteBefore.SchemaVersion+workers, siteAfter.SchemaVersion)
	}
}

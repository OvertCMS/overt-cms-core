package core_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

func TestBatchIdempotencyLocaleAndUpfrontAuth(t *testing.T) {
	ctx := context.Background()
	engine := newTestEngine(t)
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	locales := []string{"en", "fr"}
	if _, err := engine.UpdateSite(ctx, "default", core.UpdateSiteInput{Locales: &locales}); err != nil {
		t.Fatalf("enable locales: %v", err)
	}
	adminActor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	if _, err := engine.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "articles",
		SingularName: "Article",
		PluralName:   "Articles",
		Capabilities: &schema.PostTypeCapabilities{Draft: true, Publish: true, Schedule: true, Delete: true, Localize: true},
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug},
		},
	}); err != nil {
		t.Fatalf("create articles post type: %v", err)
	}

	// Create EN and FR entries sharing the same slug "bonjour".
	enCreated, err := engine.CreateEntry(ctx, "default", "articles", adminActor, core.CreateEntryInput{
		Locale: "en",
		Slug:   "bonjour",
		Data:   map[string]any{"title": "Hello EN"},
	})
	if err != nil {
		t.Fatalf("create en entry: %v", err)
	}
	frCreated, err := engine.CreateEntry(ctx, "default", "articles", adminActor, core.CreateEntryInput{
		Locale: "fr",
		Slug:   "bonjour",
		Data:   map[string]any{"title": "Bonjour FR"},
	})
	if err != nil {
		t.Fatalf("create fr entry: %v", err)
	}

	// 1. Batch update + publish with Locale: "fr" and slug "bonjour" MUST target FR, not EN.
	res, err := engine.BatchEntries(ctx, "default", "articles", adminActor, core.BatchEntriesInput{
		Items: []core.BatchEntryItem{
			{
				Op:              "update",
				ID:              "bonjour",
				Locale:          "fr",
				ExpectedVersion: frCreated.Entry.Version,
				Data:            map[string]any{"title": "Bonjour Modifie"},
			},
			{
				Op:              "publish",
				ID:              "bonjour",
				Locale:          "fr",
				ExpectedVersion: frCreated.Entry.Version + 1,
			},
			{
				Op:              "schedule",
				ID:              "bonjour",
				Locale:          "en",
				ExpectedVersion: enCreated.Entry.Version,
				// ScheduledAt intentionally omitted -> must return missing_scheduled_at
			},
		},
	})
	if err != nil {
		t.Fatalf("batch locale+schedule: %v", err)
	}
	if len(res.Results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(res.Results))
	}
	if res.Results[0].Error != nil || res.Results[0].ID != frCreated.Entry.ID {
		t.Fatalf("item 0 should have updated FR entry %s, got %+v", frCreated.Entry.ID, res.Results[0])
	}
	if res.Results[1].Error != nil || res.Results[1].ID != frCreated.Entry.ID || res.Results[1].Status != domain.EntryStatusPublished {
		t.Fatalf("item 1 should have published FR entry, got %+v", res.Results[1])
	}
	if res.Results[2].Error == nil || res.Results[2].Error.Code != "missing_scheduled_at" || res.Results[2].Error.Applied {
		t.Fatalf("item 2 expected 422 missing_scheduled_at (applied:false), got %+v", res.Results[2])
	}
	enAfter, err := engine.GetEntry(ctx, "default", "articles", enCreated.Entry.ID, "en")
	if err != nil {
		t.Fatalf("reload en entry: %v", err)
	}
	if enAfter.Status != domain.EntryStatusDraft || enAfter.DraftData["title"] != "Hello EN" {
		t.Fatalf("EN entry should be untouched, got status=%s data=%+v", enAfter.Status, enAfter.DraftData)
	}

	// 2. Upfront DisallowPublishMutations pre-check MUST reject before item #0 commits!
	future := time.Now().UTC().Add(2 * time.Hour)
	abortedRes, err := engine.BatchEntries(ctx, "default", "articles", adminActor, core.BatchEntriesInput{
		DisallowPublishMutations: true,
		Items: []core.BatchEntryItem{
			{
				Op:   "create",
				Slug: "should-never-commit",
				Data: map[string]any{"title": "Draft Zero"},
			},
			{
				Op:          "create",
				Slug:        "forbidden-scheduled",
				ScheduledAt: &future,
				Data:        map[string]any{"title": "Scheduled One"},
			},
		},
	})
	if err != nil {
		t.Fatalf("unexpected top-level batch error: %v", err)
	}
	if len(abortedRes.Results) != 2 ||
		abortedRes.Results[0].Error == nil || abortedRes.Results[0].Error.Status != http.StatusForbidden ||
		abortedRes.Results[1].Error == nil || abortedRes.Results[1].Error.Status != http.StatusForbidden || abortedRes.Results[1].Error.Code != "insufficient_scope" {
		t.Fatalf("expected 403 per-item upfront rejection, got %+v", abortedRes.Results)
	}
	if _, getErr := engine.GetEntry(ctx, "default", "articles", "should-never-commit", "en"); getErr == nil {
		t.Fatal("item #0 was committed despite item #1 failing upfront DisallowPublishMutations pre-check")
	}

	// 3. Batch IdempotencyKey retry after partial failure MUST NOT duplicate item #0!
	idemInput := core.BatchEntriesInput{
		IdempotencyKey: "batch-idem-1",
		Items: []core.BatchEntryItem{
			{
				Op:   "create",
				Slug: "idem-created",
				Data: map[string]any{"title": "Created Once"},
			},
			{
				Op:              "update",
				ID:              enCreated.Entry.ID,
				ExpectedVersion: 999, // deliberate version conflict
				Data:            map[string]any{"title": "Conflict"},
			},
		},
	}
	firstRes, err := engine.BatchEntries(ctx, "default", "articles", adminActor, idemInput)
	if err != nil {
		t.Fatalf("first idempotent batch: %v", err)
	}
	if firstRes.Results[0].Error != nil || firstRes.Results[0].ID == "" {
		t.Fatalf("expected first batch item 0 to succeed, got %+v", firstRes.Results[0])
	}
	if firstRes.Results[1].Error == nil {
		t.Fatalf("expected first batch item 1 to fail version conflict, got %+v", firstRes.Results[1])
	}

	retryRes, err := engine.BatchEntries(ctx, "default", "articles", adminActor, idemInput)
	if err != nil {
		t.Fatalf("retry idempotent batch: %v", err)
	}
	if retryRes.Results[0].Error != nil || retryRes.Results[0].ID != firstRes.Results[0].ID {
		t.Fatalf("expected item 0 retry to replay id %q without slug conflict, got %+v", firstRes.Results[0].ID, retryRes.Results[0])
	}
}

func TestPromptAnnotationsAndComponentFiltering(t *testing.T) {
	ctx := context.Background()
	engine := newTestEngine(t)
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	adminActor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}
	fFalse := false

	if _, err := engine.CreateComponent(ctx, "default", core.CreateComponentInput{
		Slug:  "callout",
		Label: "Callout",
		Fields: []schema.FieldDefinition{
			{Key: "text", Label: "Text", Type: schema.FieldTypeString, Required: true},
		},
	}); err != nil {
		t.Fatalf("create callout: %v", err)
	}
	if _, err := engine.CreateComponent(ctx, "default", core.CreateComponentInput{
		Slug:       "secret_widget",
		Label:      "Secret Widget",
		AIWritable: &fFalse,
		Fields: []schema.FieldDefinition{
			{Key: "code", Label: "Code", Type: schema.FieldTypeString},
		},
	}); err != nil {
		t.Fatalf("create secret_widget: %v", err)
	}

	if _, err := engine.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "public_news",
		SingularName: "News",
		PluralName:   "News",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{AllowedComponents: []string{"callout"}}},
			{Key: "auditNote", Label: "Audit Note", Type: schema.FieldTypeString, ReadOnly: true},
			{Key: "systemTag", Label: "System Tag", Type: schema.FieldTypeString, Writable: &fFalse},
			{Key: "editorLock", Label: "Editor Lock", Type: schema.FieldTypeString, AIWritable: &fFalse},
			{Key: "legacySlug", Label: "Legacy Slug", Type: schema.FieldTypeString, Deprecated: true, ReplacedBy: "title"},
		},
	}); err != nil {
		t.Fatalf("create public_news: %v", err)
	}
	if _, err := engine.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "internal_docs",
		SingularName: "Internal Doc",
		PluralName:   "Internal Docs",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "widget", Label: "Widget", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "secret_widget"}},
		},
	}); err != nil {
		t.Fatalf("create internal_docs: %v", err)
	}

	// Unrestricted prompt must include field write-permission & deprecation annotations and [aiWritable=false] component tag.
	fullPrompt, err := engine.RenderAgentPrompt(ctx, "default", nil)
	if err != nil {
		t.Fatalf("render full prompt: %v", err)
	}
	for _, want := range []string{
		"readOnly",
		"writable=false",
		"aiWritable=false",
		"deprecated (replacedBy=title)",
		"**`secret_widget`** (Secret Widget) [aiWritable=false]",
	} {
		if !strings.Contains(fullPrompt.Prompt, want) {
			t.Fatalf("expected full prompt to contain %q, got:\n%s", want, fullPrompt.Prompt)
		}
	}

	// Restricted API key allowed only on "public_news" MUST NOT see "internal_docs" or "secret_widget".
	keyRes, err := engine.CreateAPIKey(ctx, "default", adminActor, core.CreateAPIKeyInput{
		Name:             "News Only",
		Preset:           auth.PresetAgentDrafter,
		AllowedPostTypes: map[string]string{"public_news": "write"},
	})
	if err != nil {
		t.Fatalf("create restricted key: %v", err)
	}

	restrictedPrompt, err := engine.RenderAgentPrompt(ctx, "default", keyRes.APIKey)
	if err != nil {
		t.Fatalf("render restricted prompt: %v", err)
	}
	if !strings.Contains(restrictedPrompt.Prompt, "callout") {
		t.Fatalf("expected restricted prompt to include callout component")
	}
	if strings.Contains(restrictedPrompt.Prompt, "secret_widget") || strings.Contains(restrictedPrompt.Prompt, "internal_docs") {
		t.Fatalf("SECURITY LEAK: restricted prompt exposed inaccessible post type or component:\n%s", restrictedPrompt.Prompt)
	}

	restrictedLLMs, err := engine.RenderLLMsTxtForKey(ctx, "default", keyRes.APIKey)
	if err != nil {
		t.Fatalf("render restricted llms.txt: %v", err)
	}
	if !strings.Contains(restrictedLLMs, "callout") {
		t.Fatalf("expected restricted llms.txt to include callout")
	}
	if strings.Contains(restrictedLLMs, "secret_widget") || strings.Contains(restrictedLLMs, "internal_docs") {
		t.Fatalf("SECURITY LEAK: restricted llms.txt exposed inaccessible post type or component:\n%s", restrictedLLMs)
	}
}

func TestBatchSavepointIsolationAndAtomicAuditLogs(t *testing.T) {
	ctx := context.Background()
	engine := newTestEngine(t)
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("BootstrapDefaultSite: %v", err)
	}
	actor := domain.Actor{Kind: domain.ActorKindAPIKey, ID: "key_batch_sp", Name: "Batch Agent"}

	if _, err := engine.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "articles",
		SingularName: "Article",
		PluralName:   "Articles",
		Kind:         schema.PostTypeKindCollection,
		URLTemplate:  "/articles/{slug}",
		DisplayField: "title",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true},
		},
	}); err != nil {
		t.Fatalf("create articles post type: %v", err)
	}

	// Batch with item 0 valid, item 1 colliding on item 0's slug (triggers DB SAVEPOINT rollback), item 2 valid.
	res, err := engine.BatchEntries(ctx, "default", "articles", actor, core.BatchEntriesInput{
		Items: []core.BatchEntryItem{
			{Op: "create", Status: domain.EntryStatusPublished, Data: map[string]any{"title": "First Good", "slug": "first-good"}},
			{Op: "create", Status: domain.EntryStatusPublished, Data: map[string]any{"title": "Duplicate Slug", "slug": "first-good"}},
			{Op: "create", Status: domain.EntryStatusPublished, Data: map[string]any{"title": "Third Good", "slug": "third-good"}},
		},
	})
	if err != nil {
		t.Fatalf("BatchEntries failed: %v", err)
	}
	if len(res.Results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(res.Results))
	}
	if res.Results[0].Error != nil || res.Results[0].ID == "" {
		t.Fatalf("expected item 0 succeeded, got %+v", res.Results[0])
	}
	if res.Results[1].Error == nil {
		t.Fatalf("expected item 1 failed on duplicate slug, got %+v", res.Results[1])
	}
	if res.Results[2].Error != nil || res.Results[2].ID == "" {
		t.Fatalf("expected item 2 succeeded despite item 1 savepoint rollback, got %+v", res.Results[2])
	}

	// Verify items 0 and 2 persisted and item 0's title was untouched by item 1's rollback.
	first, err := engine.GetEntry(ctx, "default", "articles", "first-good", "")
	if err != nil || first.DraftData["title"] != "First Good" {
		t.Fatalf("expected item 0 persisted untouched: entry=%+v err=%v", first, err)
	}
	if _, err := engine.GetEntry(ctx, "default", "articles", "third-good", ""); err != nil {
		t.Fatalf("expected item 2 persisted: %v", err)
	}

	// Verify atomic audit logs were persisted for items 0 and 2.
	auditRes, err := engine.ListAuditLogs(ctx, core.ListAuditLogsInput{Action: "entry.created", Limit: 10})
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	seenIDs := map[string]bool{}
	for _, l := range auditRes.Logs {
		seenIDs[l.ResourceID] = true
	}
	if !seenIDs[res.Results[0].ID] || !seenIDs[res.Results[2].ID] {
		t.Fatalf("expected atomic audit logs for items 0 and 2, got %+v", seenIDs)
	}
}

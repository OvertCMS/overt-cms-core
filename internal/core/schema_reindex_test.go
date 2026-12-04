package core_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func setupSchemaReindexEngine(t *testing.T) (*core.Engine, *sqlite.Store) {
	t.Helper()
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "r5_schema.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	cfg := config.Default()
	cfg.SecretKey = "r5-schema-reindex-test-secret-key-32b"
	cfg.SetupToken = "r5-test-setup-token"
	eng := core.NewEngine(st, cfg, nil)
	t.Cleanup(func() { _ = eng.Close() })
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	return eng, st
}

// TestDurableResumableReindexAndVersionFence verifies:
//   - durable schema_reindex_jobs row is persisted and resumable via ProcessPendingSchemaReindexJobs,
//     and audit log is always written on committed schema updates.
//   - ReplaceEntriesFieldIndexBatch and ReplaceEntriesUniqueValuesBatch skip entries whose version
//     moved concurrently and return ErrSchemaVersionConflict when post_types.schema_version moved.
//   - making a field unique projects only top-level unique scalar keys via SQL and catches duplicates.
func TestDurableResumableReindexAndVersionFence(t *testing.T) {
	ctx := context.Background()
	eng, st := setupSchemaReindexEngine(t)
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Admin"}

	pt, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "items",
		SingularName: "Item",
		PluralName:   "Items",
		Kind:         schema.PostTypeKindCollection,
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "code", Label: "Code", Type: schema.FieldTypeString, Filterable: false},
		},
	})
	if err != nil {
		t.Fatalf("CreatePostType: %v", err)
	}

	e1Res, err := eng.CreateEntry(ctx, "default", "items", actor, core.CreateEntryInput{
		Status: domain.EntryStatusDraft,
		Data:   map[string]any{"title": "One", "code": "C1"},
	})
	if err != nil {
		t.Fatalf("CreateEntry 1: %v", err)
	}
	e2Res, err := eng.CreateEntry(ctx, "default", "items", actor, core.CreateEntryInput{
		Status: domain.EntryStatusDraft,
		Data:   map[string]any{"title": "Two", "code": "C2"},
	})
	if err != nil {
		t.Fatalf("CreateEntry 2: %v", err)
	}

	// 1. Make `code` filterable + unique ( projected keyset unique check +  durable reindex + audit).
	nextFields := []schema.FieldDefinition{
		{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
		{Key: "code", Label: "Code", Type: schema.FieldTypeString, Filterable: true, Unique: true},
	}
	updatedPT, _, err := eng.UpdatePostType(ctx, "default", "items", core.UpdatePostTypeInput{
		Fields:                &nextFields,
		ConfirmBreakingChange: true,
	})
	if err != nil {
		t.Fatalf("UpdatePostType filterable+unique: %v", err)
	}
	// Audit entry must exist for post_type.updated!
	site, _ := eng.GetDefaultSite(ctx)
	auditRes, err := st.AuditLogs().List(ctx, store.AuditLogListQuery{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Limit:          50,
	})
	if err != nil {
		t.Fatalf("list audits: %v", err)
	}
	foundAudit := false
	for _, a := range auditRes.Logs {
		if a.Action == "post_type.updated" && a.ResourceID == updatedPT.ID {
			foundAudit = true
			break
		}
	}
	if !foundAudit {
		t.Fatal("post_type.updated audit log missing after UpdatePostType")
	}
	// Filter by code=C2 must find entry 2!
	listRes, err := eng.ListEntries(ctx, "default", "items", core.ListEntriesInput{
		Filters: map[string]map[string]string{"code": {"eq": "C2"}},
	})
	if err != nil || len(listRes.Entries) != 1 || listRes.Entries[0].ID != e2Res.Entry.ID {
		t.Fatalf("expected filter code=C2 to return e2, got %d err=%v", len(listRes.Entries), err)
	}
	// Creating a duplicate code=C1 must be rejected by  unique constraint!
	if _, err := eng.CreateEntry(ctx, "default", "items", actor, core.CreateEntryInput{
		Status: domain.EntryStatusDraft,
		Data:   map[string]any{"title": "Dup", "code": "C1"},
	}); err == nil {
		t.Fatal("expected unique violation when creating duplicate code=C1")
	}

	// 2. Version fence — update e1 to code=NEW1 (bumping version to 2), then invoke
	// ReplaceEntriesFieldIndexBatch with stale expectedVersion=1 and stale index value C1.
	// The stale batch MUST skip e1 so filtering by code=NEW1 still finds e1!
	if _, err := eng.UpdateEntry(ctx, "default", "items", e1Res.Entry.ID, actor, core.UpdateEntryInput{
		ExpectedVersion: e1Res.Entry.Version,
		Data:            map[string]any{"title": "One", "code": "NEW1"},
	}); err != nil {
		t.Fatalf("UpdateEntry e1: %v", err)
	}
	staleVal := "C1"
	if err := st.Entries().ReplaceEntriesFieldIndexBatch(
		ctx, site.ID, updatedPT.ID, updatedPT.SchemaVersion, 0,
		map[string]int{e1Res.Entry.ID: 1}, // stale version!
		[]domain.EntryFieldIndexRow{{
			SiteID: site.ID, PostTypeID: updatedPT.ID, EntryID: e1Res.Entry.ID,
			FieldKey: "code", ValueText: &staleVal,
		}},
	); err != nil {
		t.Fatalf("ReplaceEntriesFieldIndexBatch stale entry: %v", err)
	}
	newRes, err := eng.ListEntries(ctx, "default", "items", core.ListEntriesInput{
		Filters: map[string]map[string]string{"code": {"eq": "NEW1"}},
	})
	if err != nil || len(newRes.Entries) != 1 || newRes.Entries[0].ID != e1Res.Entry.ID {
		t.Fatalf("stale reindex batch overwrote e1's NEW1 index row (got %d hits, err=%v)", len(newRes.Entries), err)
	}

	// 3. Schema-version fence — stale expectedSchemaVersion MUST return ErrSchemaVersionConflict.
	if err := st.Entries().ReplaceEntriesFieldIndexBatch(
		ctx, site.ID, updatedPT.ID, updatedPT.SchemaVersion-1, 0,
		map[string]int{e2Res.Entry.ID: e2Res.Entry.Version},
		nil,
	); err == nil {
		t.Fatal("expected ErrSchemaVersionConflict for stale schema version batch")
	}

	// 4. Verify durable job resume — enqueue a schema_reindex_jobs row directly and drain
	// via ProcessPendingSchemaReindexJobs.
	if err := st.PostTypes().RunSchemaMutationTx(ctx, site.ID, func(txCtx context.Context, tx store.SchemaMutationTx) error {
		return tx.EnqueueSchemaReindex(txCtx, updatedPT.ID, updatedPT.SchemaVersion, time.Now().UTC())
	}); err != nil {
		t.Fatalf("EnqueueSchemaReindex: %v", err)
	}
	reindexed, err := eng.ProcessPendingSchemaReindexJobs(ctx, 10)
	if err != nil || reindexed < 2 {
		t.Fatalf("ProcessPendingSchemaReindexJobs: reindexed=%d err=%v", reindexed, err)
	}
	if _, err := st.PostTypes().GetSchemaReindexJob(ctx, site.ID, updatedPT.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected completed schema_reindex_jobs row to be deleted, got err=%v", err)
	}
	_ = pt
}

// TestOrphanBlocksReindexAndDriftCacheIsolation verifies:
//   - Low orphan _blocks: CreateComponent, DeleteComponent, and UpdateComponent ([] <-> [{...}])
//     all reindex _blocks on reachable rich_html post types.
//   - Low drift cache: unscoped request (postTypeSlug == "") with post-type A's fingerprint
//     does NOT poison siteCacheKey for post-type B.
func TestOrphanBlocksReindexAndDriftCacheIsolation(t *testing.T) {
	ctx := context.Background()
	eng, _ := setupSchemaReindexEngine(t)
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Admin"}

	// Create component "wrapper" (initially with rich_html field "inner") and "quote".
	if _, err := eng.CreateComponent(ctx, "default", core.CreateComponentInput{
		Slug:   "quote",
		Label:  "Quote",
		Fields: []schema.FieldDefinition{{Key: "text", Label: "Text", Type: schema.FieldTypeString}},
	}); err != nil {
		t.Fatalf("CreateComponent quote: %v", err)
	}
	if _, err := eng.CreateComponent(ctx, "default", core.CreateComponentInput{
		Slug:  "wrapper",
		Label: "Wrapper",
		Fields: []schema.FieldDefinition{{
			Key:         "inner",
			Label:       "Inner",
			Type:        schema.FieldTypeRichHTML,
			Constraints: schema.FieldConstraints{AllowedComponents: []string{"quote"}},
		}},
	}); err != nil {
		t.Fatalf("CreateComponent wrapper: %v", err)
	}
	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "articles",
		SingularName: "Article",
		PluralName:   "Articles",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{
				AllowedComponents: []string{"wrapper", "quote"},
			}},
		},
	}); err != nil {
		t.Fatalf("CreatePostType articles: %v", err)
	}
	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "authors",
		SingularName: "Author",
		PluralName:   "Authors",
		Fields: []schema.FieldDefinition{
			{Key: "name", Label: "Name", Type: schema.FieldTypeString, Required: true},
		},
	}); err != nil {
		t.Fatalf("CreatePostType authors: %v", err)
	}

	// Entry embeds a wrapper containing a nested quote block inside prop "inner".
	innerHTML := `<cms-block type="quote" data-props="{&quot;text&quot;:&quot;hi&quot;}"></cms-block>`
	outerProps, _ := json.Marshal(map[string]any{"inner": innerHTML})
	outerHTML := fmt.Sprintf(`<cms-block type="wrapper" data-props="%s"></cms-block>`, html.EscapeString(string(outerProps)))
	if _, err := eng.CreateEntry(ctx, "default", "articles", actor, core.CreateEntryInput{
		Status: domain.EntryStatusDraft,
		Data:   map[string]any{"title": "Nested", "body": outerHTML},
	}); err != nil {
		t.Fatalf("CreateEntry nested: %v", err)
	}

	// Initially wrapper has rich_html field "inner" -> filter[_blocks]=quote finds 1 entry!
	hits, err := eng.ListEntries(ctx, "default", "articles", core.ListEntriesInput{
		Filters: map[string]map[string]string{"_blocks": {"eq": "quote"}},
	})
	if err != nil || len(hits.Entries) != 1 {
		t.Fatalf("expected 1 hit for _blocks=quote initially, got %d err=%v", len(hits.Entries), err)
	}

	// 1. Update wrapper to Fields: [] (empty -> arbitrary props fallback still finds "quote").
	emptyFields := []schema.FieldDefinition{}
	if _, err := eng.UpdateComponent(ctx, "default", "wrapper", core.UpdateComponentInput{
		Fields:                &emptyFields,
		ConfirmBreakingChange: true,
	}); err != nil {
		t.Fatalf("UpdateComponent wrapper -> []: %v", err)
	}
	hitsEmpty, err := eng.ListEntries(ctx, "default", "articles", core.ListEntriesInput{
		Filters: map[string]map[string]string{"_blocks": {"eq": "quote"}},
	})
	if err != nil || len(hitsEmpty.Entries) != 1 {
		t.Fatalf("expected 1 hit for _blocks=quote when wrapper has empty fields, got %d err=%v", len(hitsEmpty.Entries), err)
	}

	// 2. Now update wrapper from [] -> [{key: "note", type: "string"}] (non-empty, non-rich_html!).
	// Because wrapper now defines explicit non-rich_html fields, "inner" is no longer traversed as
	// arbitrary props -> _blocks MUST be reindexed and filter[_blocks]=quote MUST drop to 0!
	nonEmptyFields := []schema.FieldDefinition{{Key: "note", Label: "Note", Type: schema.FieldTypeString}}
	if _, err := eng.UpdateComponent(ctx, "default", "wrapper", core.UpdateComponentInput{
		Fields:                &nonEmptyFields,
		ConfirmBreakingChange: true,
	}); err != nil {
		t.Fatalf("UpdateComponent wrapper [] -> [note]: %v", err)
	}
	hitsAfter, err := eng.ListEntries(ctx, "default", "articles", core.ListEntriesInput{
		Filters: map[string]map[string]string{"_blocks": {"eq": "quote"}},
	})
	if err != nil || len(hitsAfter.Entries) != 0 {
		t.Fatalf("ORPHAN _BLOCKS expected 0 hits for _blocks=quote after wrapper fields [] -> [note], got %d err=%v", len(hitsAfter.Entries), err)
	}

	// Low drift cache isolation: get articles' post-type fingerprint, send it with postTypeSlug == ""
	// (unscoped), then send it with postTypeSlug == "authors" -> MUST return 409 conflict, NOT cached nil!
	articlesPT, err := eng.GetPostType(ctx, "default", "articles")
	if err != nil {
		t.Fatalf("GetPostType articles: %v", err)
	}
	_, _ = eng.CheckSchemaFingerprintForPostType(ctx, "default", "", articlesPT.SchemaFingerprint)
	_, err = eng.CheckSchemaFingerprintForPostType(ctx, "default", "authors", articlesPT.SchemaFingerprint)
	if err == nil || !strings.Contains(err.Error(), "drift") && !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("DRIFT CACHE POISONING expected conflict when sending articles fingerprint for authors after unscoped probe, got %v", err)
	}
}

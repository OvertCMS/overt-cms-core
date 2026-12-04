package core_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

// TestReindexJobPreservedAcrossCosmeticEditAndComponentLifecycle verifies:
//   - a label-only UpdatePostType advances any pending schema_reindex_jobs row's
//     target_schema_version instead of dropping it, so ProcessPendingSchemaReindexJobs finishes
//     indexing every entry cleanly.
//   - Component lifecycle: CreateComponent/DeleteComponent on an unused component bumps 0 post types
//     and enqueues 0 jobs, while DeleteComponent on an embedded _blocks component bumps pt.SchemaVersion
//     so stale drains cannot overwrite the newer generation.
func TestReindexJobPreservedAcrossCosmeticEditAndComponentLifecycle(t *testing.T) {
	ctx := context.Background()
	eng, st := setupSchemaReindexEngine(t)
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Admin"}

	pt, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "articles",
		SingularName: "Article",
		PluralName:   "Articles",
		Kind:         schema.PostTypeKindCollection,
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "code", Label: "Code", Type: schema.FieldTypeString, Filterable: true},
			{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML},
		},
	})
	if err != nil {
		t.Fatalf("CreatePostType: %v", err)
	}

	e1, err := eng.CreateEntry(ctx, "default", "articles", actor, core.CreateEntryInput{
		Status: domain.EntryStatusDraft,
		Data:   map[string]any{"title": "One", "code": "C1"},
	})
	if err != nil {
		t.Fatalf("CreateEntry 1: %v", err)
	}
	e2, err := eng.CreateEntry(ctx, "default", "articles", actor, core.CreateEntryInput{
		Status: domain.EntryStatusDraft,
		Data:   map[string]any{"title": "Two", "code": "C2"},
	})
	if err != nil {
		t.Fatalf("CreateEntry 2: %v", err)
	}
	site, _ := eng.GetDefaultSite(ctx)

	// Simulate an interrupted reindex job at pt.SchemaVersion=1 before a cosmetic label-only edit.
	if err := st.PostTypes().RunSchemaMutationTx(ctx, site.ID, func(txCtx context.Context, tx store.SchemaMutationTx) error {
		return tx.EnqueueSchemaReindex(txCtx, pt.ID, pt.SchemaVersion, time.Now().UTC())
	}); err != nil {
		t.Fatalf("EnqueueSchemaReindex: %v", err)
	}
	// Clear e2's code index row to prove the resumed job actually reindexes it.
	if err := st.Entries().ReplaceEntriesFieldIndexBatch(ctx, site.ID, pt.ID, pt.SchemaVersion, 0, map[string]int{e2.Entry.ID: e2.Entry.Version}, nil); err != nil {
		t.Fatalf("clear e2 index: %v", err)
	}

	// Cosmetic label-only UpdatePostType bumps schema_version to 2 without changing index signature.
	newSingular := "Story"
	updatedPT, _, err := eng.UpdatePostType(ctx, "default", "articles", core.UpdatePostTypeInput{
		SingularName: &newSingular,
	})
	if err != nil {
		t.Fatalf("cosmetic UpdatePostType: %v", err)
	}
	if updatedPT.SchemaVersion != pt.SchemaVersion+1 {
		t.Fatalf("expected schema_version=%d, got %d", pt.SchemaVersion+1, updatedPT.SchemaVersion)
	}

	// Pending job MUST still exist and MUST have target_schema_version advanced to updatedPT.SchemaVersion.
	job, err := st.PostTypes().GetSchemaReindexJob(ctx, site.ID, pt.ID)
	if err != nil {
		t.Fatalf("cosmetic edit dropped pending reindex job: %v", err)
	}
	if job.TargetSchemaVersion != updatedPT.SchemaVersion {
		t.Fatalf("expected job target_schema_version=%d, got %d", updatedPT.SchemaVersion, job.TargetSchemaVersion)
	}

	// Worker tick drains the job and restores e2's index row.
	if _, err := eng.ProcessPendingSchemaReindexJobs(ctx, 10); err != nil {
		t.Fatalf("ProcessPendingSchemaReindexJobs: %v", err)
	}
	hits, err := eng.ListEntries(ctx, "default", "articles", core.ListEntriesInput{
		Filters: map[string]map[string]string{"code": {"eq": "C2"}},
	})
	if err != nil || len(hits.Entries) != 1 || hits.Entries[0].ID != e2.Entry.ID {
		t.Fatalf("resumed job did not restore e2 index (hits=%d err=%v)", len(hits.Entries), err)
	}

	// Creating & deleting an UNUSED component must NOT bump articles.SchemaVersion or enqueue jobs.
	verBeforeUnused := updatedPT.SchemaVersion
	if _, err := eng.CreateComponent(ctx, "default", core.CreateComponentInput{
		Slug:   "unused_widget",
		Label:  "Unused Widget",
		Fields: []schema.FieldDefinition{{Key: "k", Label: "K", Type: schema.FieldTypeString}},
	}); err != nil {
		t.Fatalf("CreateComponent unused_widget: %v", err)
	}
	afterCreatePT, err := st.PostTypes().GetBySlug(ctx, site.ID, "articles")
	if err != nil {
		t.Fatalf("get articles after create unused: %v", err)
	}
	if afterCreatePT.SchemaVersion != verBeforeUnused {
		t.Fatalf("CreateComponent(unused) bumped unrelated post type version %d -> %d", verBeforeUnused, afterCreatePT.SchemaVersion)
	}
	if err := eng.DeleteComponent(ctx, "default", "unused_widget"); err != nil {
		t.Fatalf("DeleteComponent unused_widget: %v", err)
	}
	afterDelUnusedPT, err := st.PostTypes().GetBySlug(ctx, site.ID, "articles")
	if err != nil {
		t.Fatalf("get articles after delete unused: %v", err)
	}
	if afterDelUnusedPT.SchemaVersion != verBeforeUnused {
		t.Fatalf("DeleteComponent(unused) bumped unrelated post type version %d -> %d", verBeforeUnused, afterDelUnusedPT.SchemaVersion)
	}

	// Deleting a component actually embedded in an entry's _blocks MUST bump
	// articles.SchemaVersion so stale drains are cleanly fenced out.
	if _, err := eng.CreateComponent(ctx, "default", core.CreateComponentInput{
		Slug:   "callout",
		Label:  "Callout",
		Fields: []schema.FieldDefinition{{Key: "msg", Label: "Msg", Type: schema.FieldTypeString}},
	}); err != nil {
		t.Fatalf("CreateComponent callout: %v", err)
	}
	allowCalloutFields := []schema.FieldDefinition{
		{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
		{Key: "code", Label: "Code", Type: schema.FieldTypeString, Filterable: true},
		{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{AllowedComponents: []string{"callout"}}},
	}
	if _, _, err := eng.UpdatePostType(ctx, "default", "articles", core.UpdatePostTypeInput{
		Fields: &allowCalloutFields,
	}); err != nil {
		t.Fatalf("allow callout on articles.body: %v", err)
	}
	bodyHTML := fmt.Sprintf(`<cms-block type="callout" data-props="%s"></cms-block>`, html.EscapeString(`{"msg":"hi"}`))
	if _, err := eng.UpdateEntry(ctx, "default", "articles", e1.Entry.ID, actor, core.UpdateEntryInput{
		ExpectedVersion: e1.Entry.Version,
		Data:            map[string]any{"title": "One", "code": "C1", "body": bodyHTML},
	}); err != nil {
		t.Fatalf("UpdateEntry with callout block: %v", err)
	}
	// Drop schema reference to callout so DeleteComponent is permitted while e1 still holds _blocks="callout".
	dropCalloutFields := []schema.FieldDefinition{
		{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
		{Key: "code", Label: "Code", Type: schema.FieldTypeString, Filterable: true},
		{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML},
	}
	ptBeforeDel, _, err := eng.UpdatePostType(ctx, "default", "articles", core.UpdatePostTypeInput{
		Fields:                &dropCalloutFields,
		ConfirmBreakingChange: true,
	})
	if err != nil {
		t.Fatalf("drop callout from articles.body: %v", err)
	}
	if err := eng.DeleteComponent(ctx, "default", "callout"); err != nil {
		t.Fatalf("DeleteComponent callout: %v", err)
	}
	afterDelUsedPT, err := st.PostTypes().GetBySlug(ctx, site.ID, "articles")
	if err != nil {
		t.Fatalf("get articles after delete used: %v", err)
	}
	if afterDelUsedPT.SchemaVersion <= ptBeforeDel.SchemaVersion {
		t.Fatalf("DeleteComponent(used) did not bump articles schema_version (%d -> %d)", ptBeforeDel.SchemaVersion, afterDelUsedPT.SchemaVersion)
	}
}

// TestPoisonReindexJobBackoffDoesNotStarveHealthyJobs verifies that recording a failure on a
// poison reindex job backs off next_attempt_at so healthy jobs behind it run immediately.
func TestPoisonReindexJobBackoffDoesNotStarveHealthyJobs(t *testing.T) {
	ctx := context.Background()
	eng, st := setupSchemaReindexEngine(t)
	site, _ := eng.GetDefaultSite(ctx)

	ptHealthy, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "pages",
		SingularName: "Page",
		PluralName:   "Pages",
		Fields:       []schema.FieldDefinition{{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true}},
	})
	if err != nil {
		t.Fatalf("CreatePostType pages: %v", err)
	}
	ptPoison, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "poison",
		SingularName: "Poison",
		PluralName:   "Poisons",
		Fields:       []schema.FieldDefinition{{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true}},
	})
	if err != nil {
		t.Fatalf("CreatePostType poison: %v", err)
	}

	now := time.Now().UTC()
	if err := st.PostTypes().RunSchemaMutationTx(ctx, site.ID, func(txCtx context.Context, tx store.SchemaMutationTx) error {
		if err := tx.EnqueueSchemaReindex(txCtx, ptPoison.ID, ptPoison.SchemaVersion, now.Add(-time.Minute)); err != nil {
			return err
		}
		return tx.EnqueueSchemaReindex(txCtx, ptHealthy.ID, ptHealthy.SchemaVersion, now)
	}); err != nil {
		t.Fatalf("enqueue jobs: %v", err)
	}

	// Simulate poison job failing and entering 5s backoff.
	if err := st.PostTypes().RecordSchemaReindexJobFailure(ctx, site.ID, ptPoison.ID, ptPoison.SchemaVersion, "btree row size exceeds maximum", now.Add(5*time.Minute), now); err != nil {
		t.Fatalf("RecordSchemaReindexJobFailure: %v", err)
	}

	// Pending list at `now` MUST skip the backed-off poison job and return only ptHealthy!
	due, err := st.PostTypes().ListPendingSchemaReindexJobs(ctx, now, 20)
	if err != nil {
		t.Fatalf("ListPendingSchemaReindexJobs: %v", err)
	}
	if len(due) != 1 || due[0].PostTypeID != ptHealthy.ID {
		t.Fatalf("expected only healthy job %s due now, got %+v", ptHealthy.ID, due)
	}
	gotPoison, err := st.PostTypes().GetSchemaReindexJob(ctx, site.ID, ptPoison.ID)
	if err != nil || gotPoison.Attempts != 1 || gotPoison.LastError == "" {
		t.Fatalf("expected poison job attempts=1 and last_error recorded, got %+v err=%v", gotPoison, err)
	}
}

// TestLocaleValidationAndCyclicIndexSigPerf verifies:
// - Low locale validation: UpdateSite rejects ESC sequences and 5,000-char strings as locales.
// - ComputeAllIndexSignatures on a 26-node cyclic component graph finishes fast.
// - SQLite multi-path json_extract handles multi-field unique reconciliation cleanly.
func TestLocaleValidationAndCyclicIndexSigPerf(t *testing.T) {
	ctx := context.Background()
	eng, _ := setupSchemaReindexEngine(t)

	badLocales := []string{"en", "\x1b[31mred", strings.Repeat("a", 5000)}
	if _, err := eng.UpdateSite(ctx, "default", core.UpdateSiteInput{
		Locales: &badLocales,
	}); err == nil {
		t.Fatal("expected UpdateSite to reject ESC sequence / oversized locale strings")
	}

	// Build a 26-node complete cyclic component graph (A->B, B->C, ..., Z->A, plus cross-edges)
	// and verify ComputeAllIndexSignatures terminates in well under 1 second.
	compMap := make(map[string]schema.Component, 26)
	for i := 0; i < 26; i++ {
		slug := fmt.Sprintf("c%02d", i)
		next1 := fmt.Sprintf("c%02d", (i+1)%26)
		next2 := fmt.Sprintf("c%02d", (i+2)%26)
		compMap[slug] = schema.Component{
			Slug:  slug,
			Label: slug,
			Fields: []schema.FieldDefinition{
				{Key: "a", Label: "A", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: next1}},
				{Key: "b", Label: "B", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: next2}},
			},
		}
	}
	start := time.Now()
	sigs, _ := schema.ComputeAllIndexSignatures(compMap, nil)
	if len(sigs) != 26 {
		t.Fatalf("expected 26 component signatures, got %d", len(sigs))
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("cyclic component index signature took too long: %v", elapsed)
	}

	// Verify multi-field unique reconciliation (string + number + boolean) catches duplicates and allows distinct rows.
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Admin"}
	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "skus",
		SingularName: "SKU",
		PluralName:   "SKUs",
		Fields: []schema.FieldDefinition{
			{Key: "code", Label: "Code", Type: schema.FieldTypeString},
			{Key: "num", Label: "Num", Type: schema.FieldTypeNumber},
			{Key: "flag", Label: "Flag", Type: schema.FieldTypeBoolean},
		},
	}); err != nil {
		t.Fatalf("CreatePostType skus: %v", err)
	}
	if _, err := eng.CreateEntry(ctx, "default", "skus", actor, core.CreateEntryInput{
		Status: domain.EntryStatusDraft,
		Data:   map[string]any{"code": "A1", "num": 42, "flag": true},
	}); err != nil {
		t.Fatalf("CreateEntry sku 1: %v", err)
	}
	if _, err := eng.CreateEntry(ctx, "default", "skus", actor, core.CreateEntryInput{
		Status: domain.EntryStatusDraft,
		Data:   map[string]any{"code": "A2", "num": 42, "flag": false},
	}); err != nil {
		t.Fatalf("CreateEntry sku 2: %v", err)
	}
	// Making `num` unique MUST fail because both entries have num=42.
	makeNumUnique := []schema.FieldDefinition{
		{Key: "code", Label: "Code", Type: schema.FieldTypeString, Unique: true},
		{Key: "num", Label: "Num", Type: schema.FieldTypeNumber, Unique: true},
		{Key: "flag", Label: "Flag", Type: schema.FieldTypeBoolean, Unique: true},
	}
	_, _, err := eng.UpdatePostType(ctx, "default", "skus", core.UpdatePostTypeInput{
		Fields:                &makeNumUnique,
		ConfirmBreakingChange: true,
	})
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != 409 {
		t.Fatalf("expected 409 conflict on duplicate numeric unique field, got %v", err)
	}
	// Making only `code` + `flag` unique MUST succeed (A1/A2 and true/false are distinct).
	makeCodeFlagUnique := []schema.FieldDefinition{
		{Key: "code", Label: "Code", Type: schema.FieldTypeString, Unique: true},
		{Key: "num", Label: "Num", Type: schema.FieldTypeNumber},
		{Key: "flag", Label: "Flag", Type: schema.FieldTypeBoolean, Unique: true},
	}
	if _, _, err := eng.UpdatePostType(ctx, "default", "skus", core.UpdatePostTypeInput{
		Fields:                &makeCodeFlagUnique,
		ConfirmBreakingChange: true,
	}); err != nil {
		t.Fatalf("expected distinct multi-field unique update to succeed, got %v", err)
	}
}

// TestSchemaIntegrityAndImportBlocksReindex verifies CreateInvitation actor
// revalidation and BCP-47 locale handling.
func TestSchemaIntegrityAndImportBlocksReindex(t *testing.T) {
	ctx := context.Background()
	eng, st := setupSchemaReindexEngine(t)
	actor := domain.Actor{Kind: domain.ActorKindSystem, ID: "system", Name: "System"}

	// --- Indirect nested componentRef _blocks probe ---
	if _, err := eng.CreateComponent(ctx, "default", core.CreateComponentInput{
		Slug:  "leaf_u",
		Label: "Leaf U",
		Fields: []schema.FieldDefinition{
			{Key: "inner", Label: "Inner", Type: schema.FieldTypeString},
		},
	}); err != nil {
		t.Fatalf("CreateComponent leaf_u: %v", err)
	}
	if _, err := eng.CreateComponent(ctx, "default", core.CreateComponentInput{
		Slug:  "wrap_w",
		Label: "Wrap W",
		Fields: []schema.FieldDefinition{
			{Key: "u", Label: "U", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "leaf_u"}},
		},
	}); err != nil {
		t.Fatalf("CreateComponent wrap_w: %v", err)
	}
	if _, err := eng.CreateComponent(ctx, "default", core.CreateComponentInput{
		Slug:  "badge_z",
		Label: "Badge Z",
		Fields: []schema.FieldDefinition{
			{Key: "text", Label: "Text", Type: schema.FieldTypeString},
		},
	}); err != nil {
		t.Fatalf("CreateComponent badge_z: %v", err)
	}
	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "m4_posts",
		SingularName: "Nested Block Post",
		PluralName:   "Nested Block Posts",
		Kind:         schema.PostTypeKindCollection,
		Fields: []schema.FieldDefinition{
			{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{AllowedComponents: []string{"wrap_w"}}},
		},
	}); err != nil {
		t.Fatalf("CreatePostType m4_posts: %v", err)
	}
	nestedHTML := `<cms-block type="badge_z" data-props="` + html.EscapeString(`{"text":"hi"}`) + `"></cms-block>`
	wrapProps := fmt.Sprintf(`{"u":{"inner":%q}}`, nestedHTML)
	if _, err := eng.CreateEntry(ctx, "default", "m4_posts", actor, core.CreateEntryInput{
		Status: domain.EntryStatusDraft,
		Data: map[string]any{
			"body": `<cms-block type="wrap_w" data-props="` + html.EscapeString(wrapProps) + `"></cms-block>`,
		},
	}); err != nil {
		t.Fatalf("CreateEntry m4_posts: %v", err)
	}
	// Remove allowedComponents from m4_posts so m4_posts no longer directly references wrap_w/leaf_u.
	plainBody := []schema.FieldDefinition{
		{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML},
	}
	if _, _, err := eng.UpdatePostType(ctx, "default", "m4_posts", core.UpdatePostTypeInput{
		Fields:                &plainBody,
		ConfirmBreakingChange: true,
	}); err != nil {
		t.Fatalf("UpdatePostType m4_posts drop allowedComponents: %v", err)
	}
	ptBefore, _ := eng.GetPostType(ctx, "default", "m4_posts")
	// Change leaf_u.inner from string -> rich_html: wrap_w's block signature changes and m4_posts
	// embeds wrap_w in _blocks -> MUST bump m4_posts.SchemaVersion and index badge_z!
	richInner := []schema.FieldDefinition{
		{Key: "inner", Label: "Inner", Type: schema.FieldTypeRichHTML},
	}
	if _, err := eng.UpdateComponent(ctx, "default", "leaf_u", core.UpdateComponentInput{
		Fields:                &richInner,
		ConfirmBreakingChange: true,
	}); err != nil {
		t.Fatalf("UpdateComponent leaf_u -> rich_html: %v", err)
	}
	ptAfter, _ := eng.GetPostType(ctx, "default", "m4_posts")
	if ptAfter.SchemaVersion <= ptBefore.SchemaVersion {
		t.Fatalf("updating nested componentRef leaf_u did not bump m4_posts.SchemaVersion (%d -> %d)", ptBefore.SchemaVersion, ptAfter.SchemaVersion)
	}
	resZ, err := eng.ListEntries(ctx, "default", "m4_posts", core.ListEntriesInput{
		Filters: map[string]map[string]string{domain.SystemFieldBlocks: {"eq": "badge_z"}},
		Limit:   10,
	})
	if err != nil {
		t.Fatalf("ListEntries _blocks=badge_z: %v", err)
	}
	if len(resZ.Entries) != 1 {
		t.Fatalf("expected 1 entry with _blocks=badge_z after nested component update, got %d", len(resZ.Entries))
	}

	// --- Deep rich_html allowedComponents chain (>4 levels) must never truncate index signature ---
	if _, err := eng.CreateComponent(ctx, "default", core.CreateComponentInput{
		Slug:   "qq_leaf",
		Label:  "QQ",
		Fields: []schema.FieldDefinition{{Key: "note", Label: "Note", Type: schema.FieldTypeString}},
	}); err != nil {
		t.Fatalf("CreateComponent qq_leaf: %v", err)
	}
	// Create chain b5 -> b4 -> b3 -> b2 -> b1 -> b0 (6 levels deep).
	prevSlug := "qq_leaf"
	for lvl := 5; lvl >= 0; lvl-- {
		slug := fmt.Sprintf("chain_b%d", lvl)
		if _, err := eng.CreateComponent(ctx, "default", core.CreateComponentInput{
			Slug:  slug,
			Label: slug,
			Fields: []schema.FieldDefinition{
				{Key: "html", Label: "HTML", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{AllowedComponents: []string{prevSlug}}},
			},
		}); err != nil {
			t.Fatalf("CreateComponent %s: %v", slug, err)
		}
		prevSlug = slug
	}
	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "m5_deep",
		SingularName: "Deep Chain Post",
		PluralName:   "Deep Chain Posts",
		Kind:         schema.PostTypeKindCollection,
		Fields: []schema.FieldDefinition{
			{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{AllowedComponents: []string{"chain_b0"}}},
		},
	}); err != nil {
		t.Fatalf("CreatePostType m5_deep: %v", err)
	}
	deepBefore, _ := eng.GetPostType(ctx, "default", "m5_deep")
	// Change qq_leaf.note from string -> rich_html at depth 6: index sig MUST change & bump m5_deep!
	qqRich := []schema.FieldDefinition{{Key: "note", Label: "Note", Type: schema.FieldTypeRichHTML}}
	if _, err := eng.UpdateComponent(ctx, "default", "qq_leaf", core.UpdateComponentInput{
		Fields:                &qqRich,
		ConfirmBreakingChange: true,
	}); err != nil {
		t.Fatalf("UpdateComponent qq_leaf -> rich_html: %v", err)
	}
	deepAfter, _ := eng.GetPostType(ctx, "default", "m5_deep")
	if deepAfter.SchemaVersion <= deepBefore.SchemaVersion {
		t.Fatalf("depth-6 component index change did not bump m5_deep.SchemaVersion (%d -> %d)", deepBefore.SchemaVersion, deepAfter.SchemaVersion)
	}

	// --- Pending reindex job MUST NOT amplify unused component creates (0 ptVer bumps,
	// poison backoff preserved), while drain-side components_digest restart still re-indexes
	// entries cleanly when components change between checkpointed batches. ---
	site, _ := eng.GetSite(ctx, "default")
	m6PT, _ := eng.GetPostType(ctx, "default", "m4_posts")
	if err := st.PostTypes().RunSchemaMutationTx(ctx, site.ID, func(txCtx context.Context, tx store.SchemaMutationTx) error {
		return tx.EnqueueSchemaReindex(txCtx, m6PT.ID, m6PT.SchemaVersion, time.Now().UTC())
	}); err != nil {
		t.Fatalf("seed pending reindex job: %v", err)
	}
	// Simulate an already-checkpointed job with an older components_digest and backoff attempt count.
	if err := st.PostTypes().AdvanceSchemaReindexJob(ctx, site.ID, m6PT.ID, m6PT.SchemaVersion, 0, "", "zzzz-end", "stale-digest-v0", time.Now().UTC()); err != nil {
		t.Fatalf("AdvanceSchemaReindexJob seed: %v", err)
	}
	for i := 0; i < 5; i++ {
		if _, err := eng.CreateComponent(ctx, "default", core.CreateComponentInput{
			Slug:   fmt.Sprintf("unused_n1_%d", i),
			Label:  fmt.Sprintf("Unused Component %d", i),
			Fields: []schema.FieldDefinition{{Key: "x", Label: "X", Type: schema.FieldTypeString}},
		}); err != nil {
			t.Fatalf("CreateComponent unused_n1_%d: %v", i, err)
		}
	}
	m6PTAfter, _ := eng.GetPostType(ctx, "default", "m4_posts")
	if m6PTAfter.SchemaVersion != m6PT.SchemaVersion {
		t.Fatalf("creating 5 unused components during a pending job bumped m4_posts.SchemaVersion (%d -> %d)", m6PT.SchemaVersion, m6PTAfter.SchemaVersion)
	}
	// ProcessPendingSchemaReindexJobs sees job.ComponentsDigest ("stale-digest-v0") != current digest,
	// resets startAfterID="" automatically (despite last_entry_id="zzzz-end"), and completes cleanly!
	reindexedN1, err := eng.ProcessPendingSchemaReindexJobs(ctx, 10)
	if err != nil {
		t.Fatalf("ProcessPendingSchemaReindexJobs: %v", err)
	}
	if reindexedN1 < 1 {
		t.Fatalf("expected drain-side components_digest mismatch to re-scan entries from start, got %d entries", reindexedN1)
	}

	// --- ImportSiteNDJSON updating BOTH a post type and a component MUST enqueue _blocks reindex ---
	ndjson := strings.Join([]string{
		`{"type":"component","data":{"slug":"leaf_u","label":"Leaf U","fields":[{"key":"inner","label":"Inner","type":"string"}]}}`,
		`{"type":"post_type","data":{"slug":"m4_posts","singularName":"M4 Post","pluralName":"M4 Posts","kind":"collection","fields":[{"key":"body","label":"Body","type":"rich_html"}]}}`,
	}, "\n") + "\n"
	if _, err := eng.ImportSiteNDJSON(core.WithActor(ctx, actor), "default", strings.NewReader(ndjson), false); err != nil {
		t.Fatalf("ImportSiteNDJSON N2 (leaf_u rich_html -> string): %v", err)
	}
	// Drain any remaining worker job and verify stale _blocks=badge_z was cleared!
	_, _ = eng.ProcessPendingSchemaReindexJobs(ctx, 10)
	resAfterN2, err := eng.ListEntries(ctx, "default", "m4_posts", core.ListEntriesInput{
		Filters: map[string]map[string]string{domain.SystemFieldBlocks: {"eq": "badge_z"}},
		Limit:   10,
	})
	if err != nil {
		t.Fatalf("ListEntries after N2 import: %v", err)
	}
	if len(resAfterN2.Entries) != 0 {
		t.Fatalf("importing post_type + component left stale _blocks=badge_z (%d entries)", len(resAfterN2.Entries))
	}

	// --- Concurrent GetSiteSchema vs UpdatePostType must NEVER return torn fingerprint ---
	var wg sync.WaitGroup
	tornErr := make(chan error, 1)
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				c, gErr := eng.GetSiteSchema(ctx, "default")
				if gErr != nil {
					continue
				}
				wantFP := schema.ComputeSiteSchemaFingerprint(c.Components, c.PostTypes)
				if c.SchemaFingerprint != wantFP {
					select {
					case tornErr <- fmt.Errorf("torn GetSiteSchema returned fp=%s, computed=%s", c.SchemaFingerprint, wantFP):
					default:
					}
					return
				}
			}
		}
	}()
	for i := 0; i < 12; i++ {
		lbl := fmt.Sprintf("Nested Block Post %d", i)
		if _, _, err := eng.UpdatePostType(ctx, "default", "m4_posts", core.UpdatePostTypeInput{
			SingularName: &lbl,
		}); err != nil {
			t.Fatalf("concurrent UpdatePostType %d: %v", i, err)
		}
	}
	close(stop)
	wg.Wait()
	select {
	case err := <-tornErr:
		t.Fatal(err)
	default:
	}

	// --- Low: BCP-47 x-private / i-klingon / x-a / en-x-a / de-x-1 accepted, en/EN deduplicated,
	// case-insensitive defaultLocale, and invalid tags (en-12, en-a, en-x, en-1) rejected ---
	locs := []string{"en", "EN", "x-private", "i-klingon", "x-a", "en-x-a", "de-x-1"}
	dl := "EN"
	updatedSite, err := eng.UpdateSite(ctx, "default", core.UpdateSiteInput{
		Locales:       &locs,
		DefaultLocale: &dl,
	})
	if err != nil {
		t.Fatalf("UpdateSite BCP-47 valid tags/dedup failed: %v", err)
	}
	if len(updatedSite.Locales) != 6 || updatedSite.DefaultLocale != "en" {
		t.Fatalf("expected en/EN deduplicated to 6 locales with canonical defaultLocale=en, got locales=%v default=%q", updatedSite.Locales, updatedSite.DefaultLocale)
	}
	for _, badLoc := range []string{"en-a", "en-x", "en-1", "en-12", "en-a-b", "i-x"} {
		badSlice := []string{"en", badLoc}
		if _, err := eng.UpdateSite(ctx, "default", core.UpdateSiteInput{Locales: &badSlice}); err == nil {
			t.Fatalf("expected invalid BCP-47 locale %q to be rejected", badLoc)
		}
	}

	// --- Low: CreateInvitation re-validates live actor role from DB ---
	ownerRes, err := eng.SetupInitialOwner(ctx, core.SetupOwnerInput{
		SetupToken:  eng.Config().SetupToken,
		Email:       "owner-r7@example.com",
		Password:    "StrongPass#1234",
		DisplayName: "Primary Owner",
	})
	if err != nil {
		t.Fatalf("SetupInitialOwner: %v", err)
	}
	ownerActor := domain.Actor{Kind: domain.ActorKindUser, ID: ownerRes.User.ID, Name: ownerRes.User.DisplayName}
	inv2, err := eng.CreateInvitation(ctx, ownerActor, core.CreateInvitationInput{
		Email: "second-owner@example.com",
		Role:  auth.RoleOwner,
	})
	if err != nil {
		t.Fatalf("invite second owner: %v", err)
	}
	owner2Res, err := eng.AcceptInvitation(ctx, core.AcceptInvitationInput{
		Token:       inv2.InviteToken,
		Password:    "StrongPass#5678",
		DisplayName: "Owner 2",
	})
	if err != nil {
		t.Fatalf("accept second owner: %v", err)
	}
	owner2Actor := domain.Actor{Kind: domain.ActorKindUser, ID: owner2Res.User.ID, Name: owner2Res.User.DisplayName}
	viewerRole := auth.RoleViewer
	if _, err := eng.UpdateUserRole(ctx, ownerRes.User.ID, owner2Actor, core.UpdateUserRoleInput{Role: &viewerRole}); err != nil {
		t.Fatalf("demote owner1 to viewer: %v", err)
	}
	// Demoted owner1 MUST NOT be able to invite a new owner.
	if _, err := eng.CreateInvitation(ctx, ownerActor, core.CreateInvitationInput{
		Email: "rogue-owner@example.com",
		Role:  auth.RoleOwner,
	}); err == nil {
		t.Fatal("demoted viewer was still allowed to call CreateInvitation for owner role")
	}
}

func TestReindexFencesStaleDrainAgainstSiteSchemaVersion(t *testing.T) {
	ctx := context.Background()
	eng, st := setupSchemaReindexEngine(t)

	if _, err := eng.CreateComponent(ctx, "default", core.CreateComponentInput{
		Slug:   "callout",
		Label:  "Callout",
		Fields: []schema.FieldDefinition{{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML}},
	}); err != nil {
		t.Fatalf("CreateComponent: %v", err)
	}
	pt, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "pages",
		SingularName: "Page",
		PluralName:   "Pages",
		Fields:       []schema.FieldDefinition{{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML}},
	})
	if err != nil {
		t.Fatalf("CreatePostType: %v", err)
	}
	entRes, err := eng.CreateEntry(ctx, "default", "pages", domain.Actor{Kind: domain.ActorKindSystem, ID: "sys"}, core.CreateEntryInput{
		Slug: "p1",
		Data: map[string]any{"body": `<p>hi</p>`},
	})
	if err != nil {
		t.Fatalf("CreateEntry: %v", err)
	}

	siteBefore, err := eng.GetSite(ctx, "default")
	if err != nil {
		t.Fatalf("GetSite before: %v", err)
	}
	staleSiteVer := siteBefore.SchemaVersion

	// A concurrent component mutation bumps sites.schema_version without bumping pages.schema_version.
	if _, err := eng.CreateComponent(ctx, "default", core.CreateComponentInput{
		Slug:   "other",
		Label:  "Other",
		Fields: []schema.FieldDefinition{{Key: "text", Label: "Text", Type: schema.FieldTypeString}},
	}); err != nil {
		t.Fatalf("CreateComponent other: %v", err)
	}

	// Stale drain trying to write field index rows with the old siteSchemaVersion MUST fail with ErrSchemaVersionConflict.
	staleBlock := "callout"
	err = st.Entries().ReplaceEntriesFieldIndexBatch(
		ctx, siteBefore.ID, pt.ID, pt.SchemaVersion, staleSiteVer,
		map[string]int{entRes.Entry.ID: entRes.Entry.Version},
		[]domain.EntryFieldIndexRow{{
			SiteID: siteBefore.ID, PostTypeID: pt.ID, EntryID: entRes.Entry.ID,
			FieldKey: "_blocks", ValueText: &staleBlock,
		}},
	)
	if !errors.Is(err, store.ErrSchemaVersionConflict) {
		t.Fatalf("expected ErrSchemaVersionConflict for stale siteSchemaVersion batch write, got %v", err)
	}

	// Stale drain trying to advance or complete a pending reindex job MUST also fail with ErrSchemaVersionConflict.
	if err := st.PostTypes().RunSchemaMutationTx(ctx, siteBefore.ID, func(txCtx context.Context, tx store.SchemaMutationTx) error {
		return tx.EnqueueSchemaReindex(txCtx, pt.ID, pt.SchemaVersion, time.Now().UTC())
	}); err != nil {
		t.Fatalf("EnqueueSchemaReindex: %v", err)
	}
	if err := st.PostTypes().AdvanceSchemaReindexJob(ctx, siteBefore.ID, pt.ID, pt.SchemaVersion, staleSiteVer, "", entRes.Entry.ID, "stale-digest", time.Now().UTC()); !errors.Is(err, store.ErrSchemaVersionConflict) {
		t.Fatalf("expected ErrSchemaVersionConflict for stale AdvanceSchemaReindexJob, got %v", err)
	}
	if err := st.PostTypes().CompleteSchemaReindexJob(ctx, siteBefore.ID, pt.ID, pt.SchemaVersion, staleSiteVer, "stale-digest"); !errors.Is(err, store.ErrSchemaVersionConflict) {
		t.Fatalf("expected ErrSchemaVersionConflict for stale CompleteSchemaReindexJob, got %v", err)
	}
	// Job MUST still exist!
	if _, err := st.PostTypes().GetSchemaReindexJob(ctx, siteBefore.ID, pt.ID); err != nil {
		t.Fatalf("expected pending reindex job to survive stale completion attempt, got %v", err)
	}
}

func TestImportRejectsDroppingOrRecasingInUseLocaleAndAuditsActor(t *testing.T) {
	ctx := context.Background()
	eng, _ := setupSchemaReindexEngine(t)

	locs := []string{"en", "de"}
	dl := "en"
	if _, err := eng.UpdateSite(ctx, "default", core.UpdateSiteInput{
		Locales:       &locs,
		DefaultLocale: &dl,
	}); err != nil {
		t.Fatalf("UpdateSite en/de: %v", err)
	}
	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "notes",
		SingularName: "Note",
		PluralName:   "Notes",
		Capabilities: &schema.PostTypeCapabilities{Draft: true, Publish: true, Schedule: true, Delete: true, Localize: true},
		Fields:       []schema.FieldDefinition{{Key: "title", Label: "Title", Type: schema.FieldTypeString}},
	}); err != nil {
		t.Fatalf("CreatePostType: %v", err)
	}
	sysActor := domain.Actor{Kind: domain.ActorKindSystem, ID: "sys", Name: "System"}
	if _, err := eng.CreateEntry(ctx, "default", "notes", sysActor, core.CreateEntryInput{
		Slug:   "hallo",
		Locale: "de",
		Data:   map[string]any{"title": "Hallo"},
	}); err != nil {
		t.Fatalf("CreateEntry de: %v", err)
	}
	if _, err := eng.CreateEntry(ctx, "default", "notes", sysActor, core.CreateEntryInput{
		Slug:   "hello",
		Locale: "en",
		Data:   map[string]any{"title": "Hello"},
	}); err != nil {
		t.Fatalf("CreateEntry en: %v", err)
	}

	// 1. Archive dropping "de" MUST fail pre-flight (both dry-run and live) while "de" entry exists.
	dropDe := `{"type":"header","data":{"format":"overtcms-ndjson","formatVersion":1,"siteSlug":"default"}}` + "\n" +
		`{"type":"site","data":{"slug":"default","name":"Default","timezone":"UTC","defaultLocale":"en","locales":["en"]}}` + "\n"
	if _, err := eng.ImportSiteNDJSON(ctx, "default", strings.NewReader(dropDe), true); err == nil {
		t.Fatal("expected dry-run import dropping in-use locale de to fail")
	}
	if _, err := eng.ImportSiteNDJSON(ctx, "default", strings.NewReader(dropDe), false); err == nil {
		t.Fatal("expected live import dropping in-use locale de to fail")
	}

	// 2. Archive re-casing "en" -> "EN" MUST fail pre-flight while "en" entry exists.
	recaseEn := `{"type":"header","data":{"format":"overtcms-ndjson","formatVersion":1,"siteSlug":"default"}}` + "\n" +
		`{"type":"site","data":{"slug":"default","name":"Default","timezone":"UTC","defaultLocale":"EN","locales":["EN","de"]}}` + "\n"
	if _, err := eng.ImportSiteNDJSON(ctx, "default", strings.NewReader(recaseEn), false); err == nil {
		t.Fatal("expected live import re-casing in-use locale en->EN to fail")
	}

	// 3. Export and Import MUST emit site.exported and site.imported audit events,
	// and import MUST stamp entry.UpdatedBy with the actual importing actor (ignoring forged updatedBy).
	importerActor := domain.Actor{Kind: domain.ActorKindUser, ID: "real-admin-1", Name: "Real Admin"}
	var exportBuf bytes.Buffer
	if _, err := eng.ExportSiteNDJSON(core.WithActor(ctx, importerActor), "default", &exportBuf); err != nil {
		t.Fatalf("ExportSiteNDJSON: %v", err)
	}

	forgedArchive := `{"type":"header","data":{"format":"overtcms-ndjson","formatVersion":1,"siteSlug":"default"}}` + "\n" +
		`{"type":"entry","data":{"id":"` + domain.NewID() + `","postTypeSlug":"notes","slug":"forged-test","locale":"en","status":"draft","version":1,"draftData":{"title":"Forged"},"updatedBy":{"kind":"user","id":"ceo-user","name":"CEO (forged)"}}}` + "\n"
	if _, err := eng.ImportSiteNDJSON(core.WithActor(ctx, importerActor), "default", strings.NewReader(forgedArchive), false); err != nil {
		t.Fatalf("ImportSiteNDJSON valid archive: %v", err)
	}

	importedEntry, err := eng.GetEntry(ctx, "default", "notes", "forged-test", "en")
	if err != nil {
		t.Fatalf("GetEntry forged-test: %v", err)
	}
	if importedEntry.UpdatedBy.ID != importerActor.ID || importedEntry.UpdatedBy.Name != importerActor.Name {
		t.Fatalf("expected UpdatedBy stamped with importer %+v, got %+v", importerActor, importedEntry.UpdatedBy)
	}

	audits, err := eng.ListAuditLogs(ctx, core.ListAuditLogsInput{Limit: 50})
	if err != nil {
		t.Fatalf("ListAuditLogs: %v", err)
	}
	var sawExport, sawImport bool
	for _, a := range audits.Logs {
		if a.Action == "site.exported" && a.ActorID == importerActor.ID {
			sawExport = true
		}
		if a.Action == "site.imported" && a.ActorID == importerActor.ID {
			sawImport = true
		}
	}
	if !sawExport || !sawImport {
		t.Fatalf("expected both site.exported (%v) and site.imported (%v) audit logs for importer", sawExport, sawImport)
	}
}

func TestLongFilterableTextTruncatedSafelyAndReindexDeadLettersPoisonJobs(t *testing.T) {
	ctx := context.Background()
	eng, st := setupSchemaReindexEngine(t)

	pt, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "longdocs",
		SingularName: "LongDoc",
		PluralName:   "LongDocs",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true, Filterable: true},
		},
	})
	if err != nil {
		t.Fatalf("CreatePostType: %v", err)
	}

	// >3000 bytes with multi-byte UTF-8 runes straddling the 2000-byte B-tree cap.
	longTitle := strings.Repeat("🚀α", 800) // 4800 bytes
	created, err := eng.CreateEntry(ctx, "default", "longdocs", domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "U"}, core.CreateEntryInput{
		Slug:   "long-entry",
		Locale: "en",
		Data:   map[string]any{"title": longTitle},
	})
	if err != nil {
		t.Fatalf("CreateEntry with >2704B filterable text: %v", err)
	}
	if created.Entry.DraftData["title"] != longTitle {
		t.Fatalf("expected full title preserved in entry JSON")
	}
	if _, err := eng.ReindexSiteEntries(ctx, "default"); err != nil {
		t.Fatalf("ReindexSiteEntries with long filterable text: %v", err)
	}

	// Poison reindex job: AdvanceSchemaReindexJob with empty cursor preserves attempts,
	// and ListPendingSchemaReindexJobs dead-letters once attempts >= 10.
	site, err := eng.GetSite(ctx, "default")
	if err != nil {
		t.Fatalf("GetSite: %v", err)
	}
	now := time.Now().UTC()
	if err := st.PostTypes().RunSchemaMutationTx(ctx, site.ID, func(txCtx context.Context, tx store.SchemaMutationTx) error {
		return tx.EnqueueSchemaReindex(txCtx, pt.ID, pt.SchemaVersion, now)
	}); err != nil {
		t.Fatalf("EnqueueSchemaReindex: %v", err)
	}
	for i := 0; i < 3; i++ {
		if err := st.PostTypes().RecordSchemaReindexJobFailure(ctx, site.ID, pt.ID, pt.SchemaVersion, "boom", now.Add(-time.Second), now); err != nil {
			t.Fatalf("RecordSchemaReindexJobFailure %d: %v", i, err)
		}
	}
	if err := st.PostTypes().AdvanceSchemaReindexJob(ctx, site.ID, pt.ID, pt.SchemaVersion, site.SchemaVersion, "", "", "digest-1", now); err != nil {
		t.Fatalf("AdvanceSchemaReindexJob empty cursor: %v", err)
	}
	jobAfterEmpty, err := st.PostTypes().GetSchemaReindexJob(ctx, site.ID, pt.ID)
	if err != nil {
		t.Fatalf("GetSchemaReindexJob: %v", err)
	}
	if jobAfterEmpty.Attempts != 3 {
		t.Fatalf("expected empty-cursor AdvanceSchemaReindexJob to preserve attempts=3, got %d", jobAfterEmpty.Attempts)
	}
	for i := 3; i < 10; i++ {
		if err := st.PostTypes().RecordSchemaReindexJobFailure(ctx, site.ID, pt.ID, pt.SchemaVersion, "boom", now.Add(-time.Second), now); err != nil {
			t.Fatalf("RecordSchemaReindexJobFailure %d: %v", i, err)
		}
	}
	pending, err := st.PostTypes().ListPendingSchemaReindexJobs(ctx, now.Add(time.Minute), 10)
	if err != nil {
		t.Fatalf("ListPendingSchemaReindexJobs: %v", err)
	}
	if len(pending) != 0 {
		t.Fatalf("expected poison reindex job (attempts=10) to be dead-lettered, got %+v", pending)
	}
}

func TestConcurrentUpdateSiteVisibilityMergesAndHonorsExactFingerprint(t *testing.T) {
	ctx := context.Background()
	eng, _ := setupSchemaReindexEngine(t)
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	var wg sync.WaitGroup
	wg.Add(2)
	errCh := make(chan error, 2)
	go func() {
		defer wg.Done()
		seo := domain.DefaultVisibilitySettings().SEO
		seo.DefaultDescription = "Concurrent SEO"
		if _, err := eng.UpdateSiteVisibility(ctx, "default", actor, core.UpdateSiteVisibilityInput{SEO: &seo}); err != nil {
			errCh <- err
		}
	}()
	go func() {
		defer wg.Done()
		aeo := domain.DefaultVisibilitySettings().AEO
		aeo.Summary = "Concurrent AEO"
		if _, err := eng.UpdateSiteVisibility(ctx, "default", actor, core.UpdateSiteVisibilityInput{AEO: &aeo}); err != nil {
			errCh <- err
		}
	}()
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent UpdateSiteVisibility failed: %v", err)
	}

	view, err := eng.GetSiteVisibility(ctx, "default")
	if err != nil {
		t.Fatalf("GetSiteVisibility: %v", err)
	}
	if view.Visibility.SEO.DefaultDescription != "Concurrent SEO" || view.Visibility.AEO.Summary != "Concurrent AEO" {
		t.Fatalf("lost update in concurrent visibility patch: seo=%q aeo=%q", view.Visibility.SEO.DefaultDescription, view.Visibility.AEO.Summary)
	}

	// Exact schema fingerprint mismatch MUST be rejected atomically inside the transaction.
	staleCtx := core.WithExactSchemaFingerprint(ctx, "deadbeefdeadbeef")
	seo2 := view.Visibility.SEO
	seo2.DefaultDescription = "Should Reject"
	_, err = eng.UpdateSiteVisibility(staleCtx, "default", actor, core.UpdateSiteVisibilityInput{SEO: &seo2})
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr.Code != "schema_fingerprint_mismatch" {
		t.Fatalf("expected schema_fingerprint_mismatch for stale exact fingerprint, got %v", err)
	}
}

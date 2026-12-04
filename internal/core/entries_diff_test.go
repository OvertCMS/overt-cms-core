package core_test

import (
	"context"
	"slices"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

func TestDiffEntryVersions(t *testing.T) {
	ctx := context.Background()
	eng := newTestEngine(t)
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("BootstrapDefaultSite: %v", err)
	}

	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Editor"}

	for _, slug := range []string{"callout", "cta"} {
		if _, err := eng.CreateComponent(ctx, "default", core.CreateComponentInput{
			Slug:  slug,
			Label: slug,
			Fields: []schema.FieldDefinition{
				{Key: "text", Label: "Text", Type: schema.FieldTypeString},
			},
		}); err != nil {
			t.Fatalf("CreateComponent(%s): %v", slug, err)
		}
	}

	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "articles",
		SingularName: "Article",
		PluralName:   "Articles",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true, RequiredOn: schema.RequiredOnDraft},
			{Key: "subtitle", Label: "Subtitle", Type: schema.FieldTypeString},
			{Key: "summary", Label: "Summary", Type: schema.FieldTypeText},
			{
				Key:   "body",
				Label: "Body",
				Type:  schema.FieldTypeRichHTML,
				Constraints: schema.FieldConstraints{
					AllowedComponents: []string{"callout", "cta"},
				},
			},
		},
	}); err != nil {
		t.Fatalf("CreatePostType: %v", err)
	}

	// v1: draft with title, subtitle, and body containing callout
	cRes, err := eng.CreateEntry(ctx, "default", "articles", actor, core.CreateEntryInput{
		Slug: "hello-world",
		Data: map[string]any{
			"title":    "Hello World",
			"subtitle": "Original subtitle",
			"body":     `<p>One two three.</p><cms-block type="callout" data-props='{"text":"Old"}'></cms-block>`,
		},
	})
	if err != nil {
		t.Fatalf("CreateEntry: %v", err)
	}
	entry := cRes.Entry

	// v2: remove subtitle, add summary, modify body (swap callout -> cta, add words), keep title unchanged
	uRes, err := eng.UpdateEntry(ctx, "default", "articles", entry.ID, actor, core.UpdateEntryInput{
		ExpectedVersion: entry.Version,
		ClearFields:     []string{"subtitle"},
		Data: map[string]any{
			"summary": "Added summary",
			"body":    `<p>One two three four five six.</p><cms-block type="cta" data-props='{"text":"New"}'></cms-block>`,
		},
	})
	if err != nil {
		t.Fatalf("UpdateEntry: %v", err)
	}

	// v3: publish
	pubEntry, err := eng.PublishEntry(ctx, "default", "articles", entry.ID, actor, core.PublishEntryInput{
		ExpectedVersion: uRes.Entry.Version,
	})
	if err != nil {
		t.Fatalf("PublishEntry: %v", err)
	}

	// 1. Diff v1 -> v2 (with values)
	diff12, err := eng.DiffEntryVersions(ctx, "default", "articles", entry.ID, core.DiffEntryVersionsInput{
		FromVersion: 1,
		ToVersion:   2,
	})
	if err != nil {
		t.Fatalf("DiffEntryVersions 1->2: %v", err)
	}
	if !diff12.Changed || diff12.StatusChanged {
		t.Fatalf("unexpected diff flags: changed=%v statusChanged=%v", diff12.Changed, diff12.StatusChanged)
	}
	if diff12.Summary.Added != 1 || diff12.Summary.Removed != 1 || diff12.Summary.Modified != 1 || diff12.Summary.Unchanged != 1 {
		t.Fatalf("unexpected summary: %+v", diff12.Summary)
	}
	if len(diff12.Fields) != 3 {
		t.Fatalf("expected 3 changed fields, got %d: %+v", len(diff12.Fields), diff12.Fields)
	}
	// Verify deterministic schema order: subtitle (removed), summary (added), body (modified)
	if diff12.Fields[0].Field != "subtitle" || diff12.Fields[0].Change != "removed" || diff12.Fields[0].Before != "Original subtitle" {
		t.Fatalf("unexpected field[0]: %+v", diff12.Fields[0])
	}
	if diff12.Fields[1].Field != "summary" || diff12.Fields[1].Change != "added" || diff12.Fields[1].After != "Added summary" {
		t.Fatalf("unexpected field[1]: %+v", diff12.Fields[1])
	}
	bodyDiff := diff12.Fields[2]
	if bodyDiff.Field != "body" || bodyDiff.Change != "modified" || bodyDiff.RichHTMLDiff == nil {
		t.Fatalf("unexpected body diff: %+v", bodyDiff)
	}
	if bodyDiff.RichHTMLDiff.BeforeWordCount != 3 || bodyDiff.RichHTMLDiff.AfterWordCount != 6 || bodyDiff.RichHTMLDiff.WordDelta != 3 {
		t.Fatalf("unexpected richHtmlDiff word counts: %+v", bodyDiff.RichHTMLDiff)
	}
	if !slices.Equal(bodyDiff.RichHTMLDiff.AddedBlocks, []string{"cta"}) || !slices.Equal(bodyDiff.RichHTMLDiff.RemovedBlocks, []string{"callout"}) {
		t.Fatalf("unexpected richHtmlDiff blocks: %+v", bodyDiff.RichHTMLDiff)
	}

	// 2. Compact mode: includeValues=false omits Before/After payloads while keeping RichHTMLDiff & counts.
	noVals := false
	compact, err := eng.DiffEntryVersions(ctx, "default", "articles", entry.ID, core.DiffEntryVersionsInput{
		FromVersion:   1,
		ToVersion:     2,
		IncludeValues: &noVals,
	})
	if err != nil {
		t.Fatalf("DiffEntryVersions compact: %v", err)
	}
	for _, f := range compact.Fields {
		if f.Before != nil || f.After != nil {
			t.Fatalf("expected nil Before/After when includeValues=false, got %+v", f)
		}
	}

	// 3. Status-only change (v2 -> v3 publish)
	diff23, err := eng.DiffEntryVersions(ctx, "default", "articles", pubEntry.ID, core.DiffEntryVersionsInput{
		FromVersion: 2,
		ToVersion:   3,
	})
	if err != nil {
		t.Fatalf("DiffEntryVersions 2->3: %v", err)
	}
	if !diff23.Changed || !diff23.StatusChanged || diff23.FromStatus != domain.EntryStatusDraft || diff23.ToStatus != domain.EntryStatusPublished {
		t.Fatalf("expected status change draft->published, got %+v", diff23)
	}
	if len(diff23.Fields) != 0 || diff23.Fields == nil {
		t.Fatalf("expected non-nil empty fields slice, got %#v", diff23.Fields)
	}

	// 4. Reverse rollback preview (v2 -> v1) and identical version (v1 -> v1)
	rev, err := eng.DiffEntryVersions(ctx, "default", "articles", entry.ID, core.DiffEntryVersionsInput{
		FromVersion: 2,
		ToVersion:   1,
	})
	if err != nil {
		t.Fatalf("DiffEntryVersions 2->1: %v", err)
	}
	if rev.Summary.Added != 1 || rev.Summary.Removed != 1 || rev.Summary.Modified != 1 {
		t.Fatalf("unexpected reverse summary: %+v", rev.Summary)
	}
	same, err := eng.DiffEntryVersions(ctx, "default", "articles", entry.ID, core.DiffEntryVersionsInput{
		FromVersion: 1,
		ToVersion:   1,
	})
	if err != nil {
		t.Fatalf("DiffEntryVersions 1->1: %v", err)
	}
	if same.Changed || len(same.Fields) != 0 {
		t.Fatalf("expected no changes for 1->1, got %+v", same)
	}

	// 5. Validation & 404 cases
	if _, err := eng.DiffEntryVersions(ctx, "default", "articles", entry.ID, core.DiffEntryVersionsInput{FromVersion: 0, ToVersion: 1}); err == nil {
		t.Fatal("expected error for fromVersion=0")
	}
	if _, err := eng.DiffEntryVersions(ctx, "default", "articles", entry.ID, core.DiffEntryVersionsInput{FromVersion: 1, ToVersion: 99}); err == nil {
		t.Fatal("expected 404 for nonexistent version 99")
	}
}

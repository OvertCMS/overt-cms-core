package core_test

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

func TestEntryStateMachineExplicitTransitionsAndInvariants(t *testing.T) {
	ctx := context.Background()
	engine := setupEntryTestEngine(t)
	human := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Editor"}

	// Create author for article references
	authorRes, err := engine.CreateEntry(ctx, "default", "author", human, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"name": "Ada", "slug": "ada"},
	})
	if err != nil {
		t.Fatalf("create author: %v", err)
	}

	// 1. Disallow unpublishAt on draft creation
	future := time.Now().UTC().Add(2 * time.Hour)
	_, err = engine.CreateEntry(ctx, "default", "article", human, core.CreateEntryInput{
		Status:      domain.EntryStatusDraft,
		UnpublishAt: &future,
		Data:        map[string]any{"title": "Draft With Unpub", "slug": "draft-unpub", "summary": "S", "author": authorRes.Entry.ID},
	})
	assertAPIErrorCode(t, err, http.StatusUnprocessableEntity, "invalid_unpublish_time")

	// 2. Create draft cleanly
	artRes, err := engine.CreateEntry(ctx, "default", "article", human, core.CreateEntryInput{
		Status: domain.EntryStatusDraft,
		Data:   map[string]any{"title": "Lifecycle Story", "slug": "lifecycle-story", "summary": "S", "author": authorRes.Entry.ID},
	})
	if err != nil {
		t.Fatalf("create draft: %v", err)
	}
	art := artRes.Entry

	// Disallow setting unpublishAt on draft PATCH
	_, err = engine.UpdateEntry(ctx, "default", "article", art.ID, human, core.UpdateEntryInput{
		ExpectedVersion: art.Version,
		UnpublishAt:     &future,
	})
	assertAPIErrorCode(t, err, http.StatusUnprocessableEntity, "invalid_unpublish_time")

	// Reject no-op UnpublishEntry on draft (draft -> draft)
	_, err = engine.UnpublishEntry(ctx, "default", "article", art.ID, human, core.TakedownEntryInput{
		ExpectedVersion:  art.Version,
		ConfirmUnpublish: true,
	})
	assertAPIErrorCode(t, err, http.StatusConflict, "invalid_status_transition")

	// Reject PurgeEntry on non-trashed (draft) entry
	err = engine.PurgeEntry(ctx, "default", "article", art.ID, human, core.TrashEntryInput{
		ExpectedVersion:  art.Version,
		ConfirmUnpublish: true,
	})
	assertAPIErrorCode(t, err, http.StatusConflict, "invalid_status_transition")

	// 3. Archive from draft -> archived
	arch, err := engine.ArchiveEntry(ctx, "default", "article", art.ID, human, core.TakedownEntryInput{
		ExpectedVersion: art.Version,
	})
	if err != nil || arch.Status != domain.EntryStatusArchived {
		t.Fatalf("expected archived, got %+v err=%v", arch, err)
	}

	// Archived entry rejects direct edit, publish, schedule, unpublish, re-archive, and version restore!
	_, err = engine.UpdateEntry(ctx, "default", "article", arch.ID, human, core.UpdateEntryInput{
		ExpectedVersion: arch.Version,
		Data:            map[string]any{"title": "Blocked Edit"},
	})
	assertAPIErrorCode(t, err, http.StatusConflict, "invalid_status_transition")

	_, err = engine.PublishEntry(ctx, "default", "article", arch.ID, human, core.PublishEntryInput{
		ExpectedVersion: arch.Version,
	})
	assertAPIErrorCode(t, err, http.StatusConflict, "invalid_status_transition")

	_, err = engine.ScheduleEntry(ctx, "default", "article", arch.ID, human, core.ScheduleEntryInput{
		ExpectedVersion: arch.Version,
		ScheduledAt:     future,
	})
	assertAPIErrorCode(t, err, http.StatusConflict, "invalid_status_transition")

	_, err = engine.UnpublishEntry(ctx, "default", "article", arch.ID, human, core.TakedownEntryInput{
		ExpectedVersion:  arch.Version,
		ConfirmUnpublish: true,
	})
	assertAPIErrorCode(t, err, http.StatusConflict, "invalid_status_transition")

	_, err = engine.ArchiveEntry(ctx, "default", "article", arch.ID, human, core.TakedownEntryInput{
		ExpectedVersion: arch.Version,
	})
	assertAPIErrorCode(t, err, http.StatusConflict, "invalid_status_transition")

	_, err = engine.RestoreEntryVersion(ctx, "default", "article", arch.ID, 1, human, core.RestoreEntryVersionInput{
		ExpectedVersion: arch.Version,
	})
	assertAPIErrorCode(t, err, http.StatusConflict, "invalid_status_transition")

	// Restore archived -> draft works!
	restored, err := engine.RestoreEntry(ctx, "default", "article", arch.ID, human, core.RestoreEntryInput{
		ExpectedVersion: arch.Version,
	})
	if err != nil || restored.Status != domain.EntryStatusDraft {
		t.Fatalf("expected restored draft, got %+v err=%v", restored, err)
	}

	// 4. Publish with unpublishAt, then ClearUnpublishAt on republish
	pub1, err := engine.PublishEntry(ctx, "default", "article", restored.ID, human, core.PublishEntryInput{
		ExpectedVersion: restored.Version,
		UnpublishAt:     &future,
	})
	if err != nil || pub1.UnpublishAt == nil {
		t.Fatalf("expected published with unpublishAt, got %+v err=%v", pub1, err)
	}
	pub2, err := engine.PublishEntry(ctx, "default", "article", pub1.ID, human, core.PublishEntryInput{
		ExpectedVersion:  pub1.Version,
		ClearUnpublishAt: true,
	})
	if err != nil || pub2.UnpublishAt != nil {
		t.Fatalf("expected unpublishAt cleared via ClearUnpublishAt, got %+v err=%v", pub2, err)
	}

	// 5. Trash -> reject re-trash, edit, publish, archive; allow purge only from trashed!
	trashed, err := engine.TrashEntry(ctx, "default", "article", pub2.ID, human, core.TrashEntryInput{
		ExpectedVersion:  pub2.Version,
		ConfirmUnpublish: true,
	})
	if err != nil || trashed.Status != domain.EntryStatusTrashed || trashed.TrashedAt == nil || trashed.PublishedData != nil {
		t.Fatalf("expected trashed with cleared publishedData, got %+v err=%v", trashed, err)
	}

	_, err = engine.TrashEntry(ctx, "default", "article", trashed.ID, human, core.TrashEntryInput{
		ExpectedVersion: trashed.Version,
	})
	assertAPIErrorCode(t, err, http.StatusConflict, "invalid_status_transition")

	_, err = engine.UpdateEntry(ctx, "default", "article", trashed.ID, human, core.UpdateEntryInput{
		ExpectedVersion: trashed.Version,
		Data:            map[string]any{"title": "Cannot Edit Trashed"},
	})
	assertAPIErrorCode(t, err, http.StatusConflict, "entry_trashed")

	// Purge from trashed succeeds!
	if err := engine.PurgeEntry(ctx, "default", "article", trashed.ID, human, core.TrashEntryInput{
		ExpectedVersion: trashed.Version,
	}); err != nil {
		t.Fatalf("purge from trashed failed: %v", err)
	}
}

func TestPurgeEntryEnforcesCapabilitiesDelete(t *testing.T) {
	ctx := context.Background()
	engine := setupEntryTestEngine(t)
	human := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Editor"}

	if _, err := engine.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "immutable-log",
		SingularName: "Log",
		PluralName:   "Logs",
		Capabilities: &schema.PostTypeCapabilities{
			Draft:    true,
			Publish:  true,
			Schedule: true,
			Delete:   false,
		},
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
		},
	}); err != nil {
		t.Fatalf("create immutable-log pt: %v", err)
	}

	created, err := engine.CreateEntry(ctx, "default", "immutable-log", human, core.CreateEntryInput{
		Data: map[string]any{"title": "Log 1", "slug": "log-1"},
	})
	if err != nil {
		t.Fatalf("create log: %v", err)
	}

	err = engine.PurgeEntry(ctx, "default", "immutable-log", created.Entry.ID, human, core.TrashEntryInput{
		ExpectedVersion: created.Entry.Version,
	})
	assertAPIErrorCode(t, err, http.StatusUnprocessableEntity, "capability_disabled")
}

func TestLastPublishedSlugRedirectPublishedUpdatedAtAndTopLevelSlug(t *testing.T) {
	ctx := context.Background()
	engine := setupEntryTestEngine(t)
	human := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Editor"}

	// Create a post type WITHOUT an explicit slug field so top-level input.Slug is exercised.
	if _, err := engine.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "note",
		SingularName: "Note",
		PluralName:   "Notes",
		URLTemplate:  "/notes/{slug}",
		DisplayField: "title",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
		},
	}); err != nil {
		t.Fatalf("create note pt: %v", err)
	}

	pub, err := engine.CreateEntry(ctx, "default", "note", human, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Slug:   "first-slug",
		Data:   map[string]any{"title": "First Title"},
	})
	if err != nil {
		t.Fatalf("create published note: %v", err)
	}
	if pub.Entry.PublishedUpdatedAt == nil {
		t.Fatalf("expected PublishedUpdatedAt to be set on publish")
	}
	origPubUpdated := *pub.Entry.PublishedUpdatedAt

	// Wait slightly so updatedAt advances on draft PATCH
	time.Sleep(15 * time.Millisecond)

	// Draft PATCH on published note with top-level input.Slug MUST persist DraftSlug without leaking
	// into live Slug or Delivery UpdatedAt / sitemap lastmod!
	patched, err := engine.UpdateEntry(ctx, "default", "note", pub.Entry.ID, human, core.UpdateEntryInput{
		ExpectedVersion: pub.Entry.Version,
		Slug:            "second-slug",
		Data:            map[string]any{"title": "Draft Updated Title"},
	})
	if err != nil {
		t.Fatalf("patch note: %v", err)
	}
	if !patched.Changed {
		t.Fatalf("expected changed=true")
	}
	if patched.Entry.Slug != "first-slug" || patched.Entry.DraftSlug != "second-slug" {
		t.Fatalf("expected live slug 'first-slug' and draftSlug 'second-slug', got slug=%q draftSlug=%q", patched.Entry.Slug, patched.Entry.DraftSlug)
	}

	delBefore, err := engine.GetDeliveryEntry(ctx, "default", "note", "first-slug", core.DeliveryGetInput{})
	if err != nil {
		t.Fatalf("get delivery before republish: %v", err)
	}
	if !delBefore.Entry.UpdatedAt.Equal(origPubUpdated) {
		t.Fatalf("draft PATCH leaked into DeliveryEntry.UpdatedAt: got %v, want %v", delBefore.Entry.UpdatedAt, origPubUpdated)
	}
	sitemapItems, _, err := engine.GetDeliverySitemap(ctx, "default")
	if err != nil || len(sitemapItems) != 1 {
		t.Fatalf("expected 1 sitemap item, got %+v err=%v", sitemapItems, err)
	}
	if !sitemapItems[0].UpdatedAt.Equal(origPubUpdated) {
		t.Fatalf("draft PATCH leaked into sitemap lastmod: got %v, want %v", sitemapItems[0].UpdatedAt, origPubUpdated)
	}

	// Republish promotes DraftSlug -> Slug and records 301 redirect!
	repub, err := engine.PublishEntry(ctx, "default", "note", pub.Entry.ID, human, core.PublishEntryInput{
		ExpectedVersion: patched.Entry.Version,
	})
	if err != nil {
		t.Fatalf("republish note: %v", err)
	}
	if repub.Slug != "second-slug" || repub.DraftSlug != "" || repub.LastPublishedSlug != "second-slug" {
		t.Fatalf("expected promoted slug 'second-slug', got slug=%q draftSlug=%q lastPublishedSlug=%q", repub.Slug, repub.DraftSlug, repub.LastPublishedSlug)
	}

	// Unpublish -> edit slug -> republish MUST still create a 301 redirect from last_published_slug ("second-slug")!
	unpub, err := engine.UnpublishEntry(ctx, "default", "note", repub.ID, human, core.TakedownEntryInput{
		ExpectedVersion:  repub.Version,
		ConfirmUnpublish: true,
	})
	if err != nil {
		t.Fatalf("unpublish: %v", err)
	}
	editedDraft, err := engine.UpdateEntry(ctx, "default", "note", unpub.ID, human, core.UpdateEntryInput{
		ExpectedVersion: unpub.Version,
		Slug:            "third-slug",
	})
	if err != nil {
		t.Fatalf("edit draft slug: %v", err)
	}
	repub2, err := engine.PublishEntry(ctx, "default", "note", unpub.ID, human, core.PublishEntryInput{
		ExpectedVersion: editedDraft.Entry.Version,
	})
	if err != nil {
		t.Fatalf("republish after unpublish: %v", err)
	}
	if repub2.Slug != "third-slug" {
		t.Fatalf("expected slug 'third-slug', got %q", repub2.Slug)
	}
	redirects, err := engine.ListRedirects(ctx, "default")
	if err != nil {
		t.Fatalf("list redirects: %v", err)
	}
	foundSecondToThird := false
	for _, r := range redirects {
		if r.FromPath == "/notes/second-slug" && r.ToPath == "/notes/third-slug" && r.StatusCode == 301 {
			foundSecondToThird = true
		}
	}
	if !foundSecondToThird {
		t.Fatalf("expected 301 redirect /notes/second-slug -> /notes/third-slug after unpublish+edit+republish, got %+v", redirects)
	}

	// RestoreEntryVersion on entry without slug field must preserve entry.Slug (not wipe it to empty)!
	restoredVer, err := engine.RestoreEntryVersion(ctx, "default", "note", repub2.ID, 1, human, core.RestoreEntryVersionInput{
		ExpectedVersion: repub2.Version,
	})
	if err != nil {
		t.Fatalf("restore version 1: %v", err)
	}
	if restoredVer.Slug != "third-slug" {
		t.Fatalf("RestoreEntryVersion cleared slug: got %q, want 'third-slug'", restoredVer.Slug)
	}
}

func TestPreviewTokenRevocationKillSwitchAndLocale(t *testing.T) {
	ctx := context.Background()
	engine := setupEntryTestEngine(t)
	human := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Editor"}
	agent := domain.Actor{Kind: domain.ActorKindAPIKey, ID: "a1", Name: "Agent"}

	locales := []string{"en", "de"}
	if _, err := engine.UpdateSite(ctx, "default", core.UpdateSiteInput{Locales: &locales}); err != nil {
		t.Fatalf("update site locales: %v", err)
	}

	authorEN, err := engine.CreateEntry(ctx, "default", "author", human, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Locale: "en",
		Data:   map[string]any{"name": "Shared Author EN", "slug": "shared-slug"},
	})
	if err != nil {
		t.Fatalf("create author EN: %v", err)
	}
	authorDE, err := engine.CreateEntry(ctx, "default", "author", human, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Locale: "de",
		Data:   map[string]any{"name": "Shared Author DE", "slug": "shared-slug"},
	})
	if err != nil {
		t.Fatalf("create author DE: %v", err)
	}

	// CreatePreviewToken with Locale resolves the German entry cleanly!
	tokDE, err := engine.CreatePreviewToken(ctx, "default", "author", "shared-slug", human, core.CreatePreviewTokenInput{
		TTLSeconds: 600,
		Locale:     "de",
	})
	if err != nil || tokDE.EntryID != authorDE.Entry.ID {
		t.Fatalf("expected preview token for DE entry %q, got %+v err=%v", authorDE.Entry.ID, tokDE, err)
	}

	// Preview works before unpublish
	if _, err := engine.GetDeliveryEntry(ctx, "default", "author", authorDE.Entry.ID, core.DeliveryGetInput{
		PreviewToken: tokDE.Token,
	}); err != nil {
		t.Fatalf("preview before unpublish failed: %v", err)
	}

	// Unpublish atomically revokes preview tokens!
	if _, err := engine.UnpublishEntry(ctx, "default", "author", authorDE.Entry.ID, human, core.TakedownEntryInput{
		ExpectedVersion:  authorDE.Entry.Version,
		ConfirmUnpublish: true,
	}); err != nil {
		t.Fatalf("unpublish author DE: %v", err)
	}
	_, err = engine.GetDeliveryEntry(ctx, "default", "author", authorDE.Entry.ID, core.DeliveryGetInput{
		PreviewToken: tokDE.Token,
	})
	assertAPIErrorCode(t, err, http.StatusUnauthorized, "invalid_preview_token")

	// Kill switch blocks Agent CreatePreviewToken!
	paused := true
	if _, err := engine.UpdateSite(ctx, "default", core.UpdateSiteInput{AgentWritesPaused: &paused}); err != nil {
		t.Fatalf("pause agent writes: %v", err)
	}
	_, err = engine.CreatePreviewToken(ctx, "default", "author", authorEN.Entry.ID, agent, core.CreatePreviewTokenInput{TTLSeconds: 300})
	assertAPIErrorCode(t, err, http.StatusServiceUnavailable, "agent_writes_paused")
}

func TestConcurrentReferenceCycleAndTrashTOCTOU(t *testing.T) {
	ctx := context.Background()
	engine := setupEntryTestEngine(t)
	human := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Admin"}

	// Test 1: Concurrent A->B and B->A must NEVER both succeed (at least one fails with cycle error).
	for iter := 0; iter < 5; iter++ {
		catA, err := engine.CreateEntry(ctx, "default", "category", human, core.CreateEntryInput{
			Data: map[string]any{"name": "Cat A", "slug": "cycle-a-" + string(rune('a'+iter))},
		})
		if err != nil {
			t.Fatalf("create catA: %v", err)
		}
		catB, err := engine.CreateEntry(ctx, "default", "category", human, core.CreateEntryInput{
			Data: map[string]any{"name": "Cat B", "slug": "cycle-b-" + string(rune('a'+iter))},
		})
		if err != nil {
			t.Fatalf("create catB: %v", err)
		}

		var errA, errB error
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, errA = engine.UpdateEntry(ctx, "default", "category", catA.Entry.ID, human, core.UpdateEntryInput{
				ExpectedVersion: catA.Entry.Version,
				Data:            map[string]any{"parent": catB.Entry.ID},
			})
		}()
		go func() {
			defer wg.Done()
			<-start
			_, errB = engine.UpdateEntry(ctx, "default", "category", catB.Entry.ID, human, core.UpdateEntryInput{
				ExpectedVersion: catB.Entry.Version,
				Data:            map[string]any{"parent": catA.Entry.ID},
			})
		}()
		close(start)
		wg.Wait()

		if errA == nil && errB == nil {
			t.Fatalf("iter %d: concurrent A->B and B->A BOTH succeeded, creating a cycle!", iter)
		}
	}

	// Test 2: Concurrent Trash(author) vs CreateEntry(article referencing author) must NEVER leave a
	// live article pointing to a trashed author!
	for iter := 0; iter < 5; iter++ {
		author, err := engine.CreateEntry(ctx, "default", "author", human, core.CreateEntryInput{
			Data: map[string]any{"name": "Target Author", "slug": "toctou-author-" + string(rune('a'+iter))},
		})
		if err != nil {
			t.Fatalf("create author: %v", err)
		}

		var trashErr, createErr error
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, trashErr = engine.TrashEntry(ctx, "default", "author", author.Entry.ID, human, core.TrashEntryInput{
				ExpectedVersion: author.Entry.Version,
			})
		}()
		go func() {
			defer wg.Done()
			<-start
			_, createErr = engine.CreateEntry(ctx, "default", "article", human, core.CreateEntryInput{
				Data: map[string]any{
					"title":  "Race Article",
					"slug":   "toctou-article-" + string(rune('a'+iter)),
					"author": author.Entry.ID,
				},
			})
		}()
		close(start)
		wg.Wait()

		if trashErr == nil && createErr == nil {
			t.Fatalf("iter %d: concurrent Trash(author) and CreateEntry(article->author) BOTH succeeded (dangling strong ref)!", iter)
		}
	}
}

func TestUTF8SearchKeyTruncationListReferenceAndUnicodeContains(t *testing.T) {
	ctx := context.Background()
	engine := setupEntryTestEngine(t)
	human := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Admin"}

	// Create a post type with list-of-references (testing walkFieldDefPath for primitive list.of.type == "reference")
	if _, err := engine.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "curated",
		SingularName: "Curated",
		PluralName:   "Curated",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true, Filterable: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
			{Key: "notes", Label: "Notes", Type: schema.FieldTypeText},
			{
				Key:   "authors",
				Label: "Featured Authors",
				Type:  schema.FieldTypeList,
				Constraints: schema.FieldConstraints{
					Of: &schema.ListItemSpec{
						Type: schema.FieldTypeReference,
						Constraints: &schema.FieldConstraints{
							Targets:   []string{"author"},
							Integrity: schema.IntegrityStrong,
						},
					},
				},
			},
		},
	}); err != nil {
		t.Fatalf("create curated pt: %v", err)
	}

	// Multibyte UTF-8 text > 2000 bytes must produce valid UTF-8 searchKey
	longCJK := strings.Repeat("日本語テスト", 200) // > 3600 bytes
	res, err := engine.CreateEntry(ctx, "default", "curated", human, core.CreateEntryInput{
		Data: map[string]any{
			"title": "Über Café Guide",
			"slug":  "uber-cafe",
			"notes": longCJK,
		},
	})
	if err != nil {
		t.Fatalf("create curated with multibyte notes: %v", err)
	}
	if !utf8.ValidString(res.Entry.SearchKey) || len(res.Entry.SearchKey) > 2000 {
		t.Fatalf("expected valid UTF-8 searchKey <= 2000 bytes, valid=%v len=%d", utf8.ValidString(res.Entry.SearchKey), len(res.Entry.SearchKey))
	}

	// SQLite Unicode case-insensitive contains filter ("über" matches "Über Café Guide")
	listed, err := engine.ListEntries(ctx, "default", "curated", core.ListEntriesInput{
		Filters: map[string]map[string]string{
			"title": {"contains": "über"},
		},
	})
	if err != nil || len(listed.Entries) != 1 || listed.Entries[0].ID != res.Entry.ID {
		t.Fatalf("expected Unicode contains match for 'über', got %+v err=%v", listed, err)
	}

	// List of primitive references rejects missing target with field metadata from walkFieldDefPath
	_, err = engine.CreateEntry(ctx, "default", "curated", human, core.CreateEntryInput{
		Data: map[string]any{
			"title":   "Bad List Ref",
			"slug":    "bad-list-ref",
			"authors": []any{"missing-author-id"},
		},
	})
	apiErr := assertAPIErrorCode(t, err, http.StatusUnprocessableEntity, "reference_target_not_found")
	if len(apiErr.Issues) == 0 || apiErr.Issues[0].Label != "Featured Authors" {
		t.Fatalf("expected walkFieldDefPath to resolve list-of-reference label 'Featured Authors', got %+v", apiErr.Issues)
	}
}

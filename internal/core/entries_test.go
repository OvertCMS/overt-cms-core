package core_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

func setupEntryTestEngine(t *testing.T) *core.Engine {
	t.Helper()
	ctx := context.Background()
	engine := newTestEngine(t)
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	baseURL := "https://example.com"
	if _, err := engine.UpdateSite(ctx, "default", core.UpdateSiteInput{BaseURL: &baseURL}); err != nil {
		t.Fatalf("update site baseUrl: %v", err)
	}

	// Author post type
	if _, err := engine.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:            "author",
		SingularName:    "Author",
		PluralName:      "Authors",
		URLTemplate:     "/authors/{slug}",
		DisplayField:    "name",
		SlugSourceField: "name",
		Fields: []schema.FieldDefinition{
			{Key: "name", Label: "Name", Type: schema.FieldTypeString, Required: true, Filterable: true, Sortable: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
		},
	}); err != nil {
		t.Fatalf("create author pt: %v", err)
	}

	// Category post type (self-referencing tree!)
	if _, err := engine.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:            "category",
		SingularName:    "Category",
		PluralName:      "Categories",
		URLTemplate:     "/categories/{slug}",
		DisplayField:    "name",
		SlugSourceField: "name",
		Fields: []schema.FieldDefinition{
			{Key: "name", Label: "Name", Type: schema.FieldTypeString, Required: true, Filterable: true, Sortable: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
			{Key: "parent", Label: "Parent Category", Type: schema.FieldTypeReference, Filterable: true, Constraints: schema.FieldConstraints{Targets: []string{"category"}, Integrity: schema.IntegrityWeak}},
		},
	}); err != nil {
		t.Fatalf("create category pt: %v", err)
	}

	// Article post type
	if _, err := engine.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:            "article",
		SingularName:    "Article",
		PluralName:      "Articles",
		URLTemplate:     "/articles/{slug}",
		DisplayField:    "title",
		SlugSourceField: "title",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true, Filterable: true, Sortable: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
			{Key: "summary", Label: "Summary", Type: schema.FieldTypeText, Required: true, RequiredOn: schema.RequiredOnPublish},
			{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML},
			{Key: "author", Label: "Author", Type: schema.FieldTypeReference, Required: true, RequiredOn: schema.RequiredOnPublish, Instruction: "Pick a registered staff author.", Filterable: true, Constraints: schema.FieldConstraints{Targets: []string{"author"}, Integrity: schema.IntegrityStrong}},
			{Key: "rank", Label: "Rank", Type: schema.FieldTypeNumber, Filterable: true, Sortable: true},
		},
	}); err != nil {
		t.Fatalf("create article pt: %v", err)
	}

	return engine
}

func assertAPIErrorCode(t *testing.T, err error, wantStatus int, wantCode string) *domain.APIError {
	t.Helper()
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr == nil {
		t.Fatalf("expected APIError %d/%s, got %v", wantStatus, wantCode, err)
	}
	if apiErr.Status != wantStatus || apiErr.Code != wantCode {
		t.Fatalf("expected %d/%s, got %d/%s (msg=%q, issues=%+v)", wantStatus, wantCode, apiErr.Status, apiErr.Code, apiErr.Message, apiErr.Issues)
	}
	return apiErr
}

func TestParallelIdempotentRetriesAndKeyConflict(t *testing.T) {
	ctx := context.Background()
	engine := setupEntryTestEngine(t)
	agentActor := domain.Actor{Kind: domain.ActorKindAPIKey, ID: "agent-1", Name: "Agent"}

	body := []byte(`{"slug":"parallel-author","data":{"name":"Parallel Author","slug":"parallel-author"}}`)
	const key = "idem-create-parallel-1"

	const goroutines = 10
	type callOutcome struct {
		entryID  string
		replayed bool
		inProg   bool
		err      error
	}
	outcomes := make([]callOutcome, goroutines)

	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			res, err := engine.ExecuteIdempotent(ctx, "default", agentActor, key, http.MethodPost, "/agent/v1/collections/author/entries", body, func(ctx context.Context) (int, any) {
				created, cErr := engine.CreateEntry(ctx, "default", "author", agentActor, core.CreateEntryInput{
					Slug:           "parallel-author",
					Data:           map[string]any{"name": "Parallel Author", "slug": "parallel-author"},
					IdempotencyKey: key,
				})
				if cErr != nil {
					return 500, domain.ErrorEnvelope{Error: domain.ErrInternal("create failed", cErr)}
				}
				return http.StatusCreated, created
			})
			if err != nil {
				var apiErr *domain.APIError
				if errors.As(err, &apiErr) && apiErr.Code == "operation_in_progress" {
					outcomes[idx] = callOutcome{inProg: true}
					return
				}
				outcomes[idx] = callOutcome{err: err}
				return
			}
			var decoded core.CreateEntryResult
			if uErr := json.Unmarshal(res.Body, &decoded); uErr != nil || decoded.Entry == nil {
				outcomes[idx] = callOutcome{err: fmt.Errorf("bad body: %s (%v)", string(res.Body), uErr)}
				return
			}
			outcomes[idx] = callOutcome{entryID: decoded.Entry.ID, replayed: res.Replayed}
		}(i)
	}
	close(start)
	wg.Wait()

	var canonicalID string
	winners := 0
	for i, o := range outcomes {
		if o.err != nil {
			t.Fatalf("goroutine %d failed unexpectedly: %v", i, o.err)
		}
		if o.inProg {
			// Retry after completion must replay identical receipt.
			replay, err := engine.ExecuteIdempotent(ctx, "default", agentActor, key, http.MethodPost, "/agent/v1/collections/author/entries", body, func(ctx context.Context) (int, any) {
				t.Error("fn should not run on completed replay")
				return 500, nil
			})
			if err != nil || !replay.Replayed {
				t.Fatalf("expected completed replay on retry, got replay=%+v err=%v", replay, err)
			}
			var decoded core.CreateEntryResult
			_ = json.Unmarshal(replay.Body, &decoded)
			o.entryID = decoded.Entry.ID
		} else if !o.replayed {
			winners++
		}
		if canonicalID == "" {
			canonicalID = o.entryID
		} else if o.entryID != canonicalID {
			t.Fatalf("mismatched entry IDs across idempotent calls: %q vs %q", canonicalID, o.entryID)
		}
	}
	if winners != 1 {
		t.Fatalf("expected exactly 1 execution winner, got %d", winners)
	}

	// Verify strictly 1 author exists in DB.
	listed, err := engine.ListEntries(ctx, "default", "author", core.ListEntriesInput{Limit: 20})
	if err != nil || len(listed.Entries) != 1 {
		t.Fatalf("expected exactly 1 author entry in DB, got %d (err=%v)", len(listed.Entries), err)
	}

	// Same key with mismatched body -> 409 idempotency_key_conflict.
	_, err = engine.ExecuteIdempotent(ctx, "default", agentActor, key, http.MethodPost, "/agent/v1/collections/author/entries", []byte(`{"slug":"different"}`), func(ctx context.Context) (int, any) {
		return 200, nil
	})
	assertAPIErrorCode(t, err, http.StatusConflict, "idempotency_key_conflict")
}

func TestConcurrentOptimisticLockingAndDualSnapshotIsolation(t *testing.T) {
	ctx := context.Background()
	engine := setupEntryTestEngine(t)
	human := domain.Actor{Kind: domain.ActorKindUser, ID: "human-1", Name: "Alice"}
	agent := domain.Actor{Kind: domain.ActorKindAPIKey, ID: "agent-1", Name: "Bot"}

	authorRes, err := engine.CreateEntry(ctx, "default", "author", human, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"name": "Ada Lovelace", "slug": "ada"},
	})
	if err != nil {
		t.Fatalf("create author: %v", err)
	}

	artRes, err := engine.CreateEntry(ctx, "default", "article", human, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data: map[string]any{
			"title":   "Live v1",
			"slug":    "live-story",
			"summary": "Initial summary",
			"author":  authorRes.Entry.ID,
		},
	})
	if err != nil {
		t.Fatalf("create published article: %v", err)
	}
	art := artRes.Entry

	// Human edits published article (version 1 -> 2): updates draft_data, leaves published_data untouched!
	edit1, err := engine.UpdateEntry(ctx, "default", "article", art.ID, human, core.UpdateEntryInput{
		ExpectedVersion: 1,
		Data:            map[string]any{"title": "Draft v2 Title"},
	})
	if err != nil {
		t.Fatalf("human update: %v", err)
	}
	if !edit1.Changed || edit1.Entry.Version != 2 {
		t.Fatalf("expected changed=true version=2, got %+v", edit1)
	}
	if edit1.Entry.DraftData["title"] != "Draft v2 Title" {
		t.Fatalf("expected updated draft title, got %v", edit1.Entry.DraftData["title"])
	}
	if edit1.Entry.PublishedData["title"] != "Live v1" {
		t.Fatalf("dual snapshot broken: published_data mutated to %v", edit1.Entry.PublishedData["title"])
	}

	// Stale agent edit with expectedVersion: 1 MUST fail with 409 version_conflict carrying actor/timestamp/version!
	_, err = engine.UpdateEntry(ctx, "default", "article", art.ID, agent, core.UpdateEntryInput{
		ExpectedVersion: 1,
		Data:            map[string]any{"title": "Agent Stale Edit"},
	})
	apiErr := assertAPIErrorCode(t, err, http.StatusConflict, "version_conflict")
	if apiErr.Details["currentVersion"] != 2 || apiErr.Details["expectedVersion"] != 1 || apiErr.Details["updatedAt"] == nil {
		t.Fatalf("unexpected version_conflict details: %+v", apiErr.Details)
	}

	// No-op PATCH returns changed: false with NO version bump!
	noop, err := engine.UpdateEntry(ctx, "default", "article", art.ID, agent, core.UpdateEntryInput{
		ExpectedVersion: 2,
		Data:            map[string]any{"title": "Draft v2 Title"},
	})
	if err != nil || noop.Changed || noop.Entry.Version != 2 {
		t.Fatalf("expected no-op with changed=false version=2, got %+v (err=%v)", noop, err)
	}

	// Publish promotes draft_data -> published_data (version 2 -> 3).
	pub, err := engine.PublishEntry(ctx, "default", "article", art.ID, human, core.PublishEntryInput{ExpectedVersion: 2})
	if err != nil {
		t.Fatalf("republish: %v", err)
	}
	if pub.Version != 3 || pub.PublishedData["title"] != "Draft v2 Title" {
		t.Fatalf("expected published_data updated on republish, got %+v", pub)
	}
}

func TestLifecycleSchedulingTakedownAndSlugRedirects(t *testing.T) {
	ctx := context.Background()
	engine := setupEntryTestEngine(t)
	human := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Editor"}

	authorRes, err := engine.CreateEntry(ctx, "default", "author", human, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"name": "Grace Hopper", "slug": "grace"},
	})
	if err != nil {
		t.Fatalf("create author: %v", err)
	}

	// Past scheduledAt rejected.
	past := time.Now().UTC().Add(-time.Minute)
	_, err = engine.CreateEntry(ctx, "default", "article", human, core.CreateEntryInput{
		Status:      domain.EntryStatusScheduled,
		ScheduledAt: &past,
		Data:        map[string]any{"title": "Past", "slug": "past", "summary": "s", "author": authorRes.Entry.ID},
	})
	assertAPIErrorCode(t, err, http.StatusUnprocessableEntity, "schedule_in_past")

	// unpublishAt <= scheduledAt rejected.
	future := time.Now().UTC().Add(2 * time.Hour)
	badUnpub := future.Add(-time.Minute)
	_, err = engine.CreateEntry(ctx, "default", "article", human, core.CreateEntryInput{
		Status:      domain.EntryStatusScheduled,
		ScheduledAt: &future,
		UnpublishAt: &badUnpub,
		Data:        map[string]any{"title": "Bad Unpub", "slug": "bad-unpub", "summary": "s", "author": authorRes.Entry.ID},
	})
	assertAPIErrorCode(t, err, http.StatusUnprocessableEntity, "invalid_unpublish_time")

	// Valid scheduled entry -> PublishEntry now resets published_at = now() and clears scheduled_at!
	goodUnpub := future.Add(24 * time.Hour)
	schedRes, err := engine.CreateEntry(ctx, "default", "article", human, core.CreateEntryInput{
		Status:      domain.EntryStatusScheduled,
		ScheduledAt: &future,
		UnpublishAt: &goodUnpub,
		Data:        map[string]any{"title": "Scheduled Launch", "slug": "scheduled-launch", "summary": "Ready", "author": authorRes.Entry.ID},
	})
	if err != nil {
		t.Fatalf("create scheduled: %v", err)
	}
	beforePub := time.Now().UTC().Add(-time.Second)
	pubNow, err := engine.PublishEntry(ctx, "default", "article", schedRes.Entry.ID, human, core.PublishEntryInput{ExpectedVersion: 1})
	if err != nil {
		t.Fatalf("publish scheduled now: %v", err)
	}
	if pubNow.Status != domain.EntryStatusPublished || pubNow.ScheduledAt != nil || pubNow.PublishedAt == nil {
		t.Fatalf("expected published with nil scheduledAt and non-nil publishedAt, got %+v", pubNow)
	}
	if pubNow.PublishedAt.Before(beforePub) || pubNow.PublishedAt.After(time.Now().UTC().Add(5*time.Second)) {
		t.Fatalf("expected published_at reset to now(), got %v", pubNow.PublishedAt)
	}

	// Slug change on published entry -> republish auto-records 301 redirect!
	patchSlug, err := engine.UpdateEntry(ctx, "default", "article", pubNow.ID, human, core.UpdateEntryInput{
		ExpectedVersion: pubNow.Version,
		Data:            map[string]any{"slug": "renamed-launch"},
	})
	if err != nil {
		t.Fatalf("patch slug: %v", err)
	}
	// Live slug is still old before republish!
	if patchSlug.Entry.Slug != "scheduled-launch" {
		t.Fatalf("expected live slug to stay 'scheduled-launch' before republish, got %q", patchSlug.Entry.Slug)
	}
	repub, err := engine.PublishEntry(ctx, "default", "article", pubNow.ID, human, core.PublishEntryInput{ExpectedVersion: patchSlug.Entry.Version})
	if err != nil {
		t.Fatalf("republish after slug change: %v", err)
	}
	if repub.Slug != "renamed-launch" || repub.PublicURL != "https://example.com/articles/renamed-launch" {
		t.Fatalf("unexpected republished slug/url: %q / %q", repub.Slug, repub.PublicURL)
	}
	redirects, err := engine.ListRedirects(ctx, "default")
	if err != nil || len(redirects) != 1 || redirects[0].FromPath != "/articles/scheduled-launch" || redirects[0].ToPath != "/articles/renamed-launch" || redirects[0].StatusCode != 301 {
		t.Fatalf("expected 301 redirect from /articles/scheduled-launch -> /articles/renamed-launch, got %+v (err=%v)", redirects, err)
	}

	// Live takedown guard: unpublish/archive/trash without confirmUnpublish: true MUST fail 409!
	_, err = engine.UnpublishEntry(ctx, "default", "article", repub.ID, human, core.TakedownEntryInput{ExpectedVersion: repub.Version})
	assertAPIErrorCode(t, err, http.StatusConflict, "live_takedown_confirmation_required")
	_, err = engine.ArchiveEntry(ctx, "default", "article", repub.ID, human, core.TakedownEntryInput{ExpectedVersion: repub.Version})
	assertAPIErrorCode(t, err, http.StatusConflict, "live_takedown_confirmation_required")
	_, err = engine.TrashEntry(ctx, "default", "article", repub.ID, human, core.TrashEntryInput{ExpectedVersion: repub.Version})
	assertAPIErrorCode(t, err, http.StatusConflict, "live_takedown_confirmation_required")

	// With confirmUnpublish: true -> succeeds!
	unpub, err := engine.UnpublishEntry(ctx, "default", "article", repub.ID, human, core.TakedownEntryInput{
		ExpectedVersion:  repub.Version,
		ConfirmUnpublish: true,
	})
	if err != nil || unpub.Status != domain.EntryStatusDraft {
		t.Fatalf("expected unpublish to succeed, got %+v (err=%v)", unpub, err)
	}
}

func TestReferencesStrongDeleteCycleGuardAccentSearchAndRescue(t *testing.T) {
	ctx := context.Background()
	engine := setupEntryTestEngine(t)
	human := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Admin"}
	agent := domain.Actor{Kind: domain.ActorKindAPIKey, ID: "a1", Name: "Agent"}

	// Create author with accented name "Café Guide Author"
	authorRes, err := engine.CreateEntry(ctx, "default", "author", human, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"name": "Café Guide Author", "slug": "cafe-guide-author"},
	})
	if err != nil {
		t.Fatalf("create author: %v", err)
	}

	// Missing reference target echoes label, instruction, and searchEndpoint!
	_, err = engine.CreateEntry(ctx, "default", "article", agent, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"title": "Bad Ref", "slug": "bad-ref", "summary": "S", "author": "non-existent-id"},
	})
	refErr := assertAPIErrorCode(t, err, http.StatusUnprocessableEntity, "reference_target_not_found")
	if len(refErr.Issues) == 0 || refErr.Issues[0].Label != "Author" || refErr.Issues[0].Instruction == "" || refErr.Issues[0].SearchEndpoint == "" {
		t.Fatalf("expected rich issue metadata on reference_target_not_found, got %+v", refErr.Issues)
	}

	// Accent-folded search: "cafe" matches "Café Guide Author"!
	searchRes, err := engine.SearchReferenceOptions(ctx, "default", "article", "author", core.SearchReferenceOptionsInput{Query: "cafe"})
	if err != nil || len(searchRes.Items) != 1 || searchRes.Items[0].ID != authorRes.Entry.ID {
		t.Fatalf("expected accent-folded match for 'cafe', got %+v (err=%v)", searchRes, err)
	}

	// Empty-search rescue: non-matching query when totalEligible <= 50 returns suggestedOptions!
	rescueRes, err := engine.SearchReferenceOptions(ctx, "default", "article", "author", core.SearchReferenceOptionsInput{Query: "zzzz-no-match"})
	if err != nil || len(rescueRes.Items) != 0 || len(rescueRes.SuggestedOptions) != 1 || rescueRes.SuggestedOptions[0].ID != authorRes.Entry.ID {
		t.Fatalf("expected suggestedOptions rescue, got %+v (err=%v)", rescueRes, err)
	}

	// Strong reference blocks delete (O(1) entry_references lookup)
	artRes, err := engine.CreateEntry(ctx, "default", "article", human, core.CreateEntryInput{
		Status: domain.EntryStatusDraft,
		Data:   map[string]any{"title": "Referenced Story", "slug": "ref-story", "summary": "S", "author": authorRes.Entry.ID},
	})
	if err != nil {
		t.Fatalf("create article: %v", err)
	}

	// Agent cannot force-delete strong reference even with Force: true!
	_, err = engine.TrashEntry(ctx, "default", "author", authorRes.Entry.ID, agent, core.TrashEntryInput{
		ExpectedVersion:  authorRes.Entry.Version,
		ConfirmUnpublish: true,
		Force:            true,
	})
	inUseErr := assertAPIErrorCode(t, err, http.StatusConflict, "reference_in_use")
	if inUseErr.Details["referencedBy"] == nil {
		t.Fatalf("expected referencedBy details in reference_in_use error, got %+v", inUseErr.Details)
	}

	// Real EntryCounter wiring check: breaking change on article reports affectedEntriesCount == 1!
	_, _, err = engine.UpdatePostType(ctx, "default", "article", core.UpdatePostTypeInput{
		Fields: &[]schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
		},
	})
	breakErr := assertAPIErrorCode(t, err, http.StatusConflict, "breaking_schema_change_confirmation_required")
	if breakErr.Details["affectedEntriesCount"] != int64(1) {
		t.Fatalf("expected real affectedEntriesCount=1, got %v (%T)", breakErr.Details["affectedEntriesCount"], breakErr.Details["affectedEntriesCount"])
	}
	_ = artRes

	// Self-referencing cycle guard: A -> B, then B -> A rejected with 422 reference_cycle_detected!
	catA, err := engine.CreateEntry(ctx, "default", "category", human, core.CreateEntryInput{
		Data: map[string]any{"name": "Cat A", "slug": "cat-a"},
	})
	if err != nil {
		t.Fatalf("create catA: %v", err)
	}
	catB, err := engine.CreateEntry(ctx, "default", "category", human, core.CreateEntryInput{
		Data: map[string]any{"name": "Cat B", "slug": "cat-b", "parent": catA.Entry.ID},
	})
	if err != nil {
		t.Fatalf("create catB: %v", err)
	}
	// Self-cycle A -> A
	_, err = engine.UpdateEntry(ctx, "default", "category", catA.Entry.ID, human, core.UpdateEntryInput{
		ExpectedVersion: 1,
		Data:            map[string]any{"parent": catA.Entry.ID},
	})
	assertAPIErrorCode(t, err, http.StatusUnprocessableEntity, "reference_cycle_detected")

	// 2-hop cycle A -> B -> A
	_, err = engine.UpdateEntry(ctx, "default", "category", catA.Entry.ID, human, core.UpdateEntryInput{
		ExpectedVersion: 1,
		Data:            map[string]any{"parent": catB.Entry.ID},
	})
	assertAPIErrorCode(t, err, http.StatusUnprocessableEntity, "reference_cycle_detected")
}

func TestDryRunKillSwitchAndBoundedBatchAPI(t *testing.T) {
	ctx := context.Background()
	engine := setupEntryTestEngine(t)
	human := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Admin"}
	agent := domain.Actor{Kind: domain.ActorKindAPIKey, ID: "a1", Name: "Agent"}

	// DryRun creates zero DB rows!
	dry, err := engine.CreateEntry(ctx, "default", "author", agent, core.CreateEntryInput{
		DryRun: true,
		Data:   map[string]any{"name": "Dry Author", "slug": "dry-author"},
	})
	if err != nil || !dry.DryRun || !dry.Valid || dry.PublicURL != "https://example.com/authors/dry-author" {
		t.Fatalf("unexpected dryRun result: %+v (err=%v)", dry, err)
	}
	listed, err := engine.ListEntries(ctx, "default", "author", core.ListEntriesInput{})
	if err != nil || len(listed.Entries) != 0 {
		t.Fatalf("expected 0 DB rows after dryRun, got %d", len(listed.Entries))
	}

	// Bounded batch API: empty and >50 rejected with 422 batch_size_exceeded.
	_, err = engine.BatchEntries(ctx, "default", "author", agent, core.BatchEntriesInput{Items: nil})
	assertAPIErrorCode(t, err, http.StatusUnprocessableEntity, "batch_size_exceeded")

	tooMany := make([]core.BatchEntryItem, 51)
	for i := range tooMany {
		tooMany[i] = core.BatchEntryItem{Op: "create", Data: map[string]any{"name": fmt.Sprintf("A%d", i), "slug": fmt.Sprintf("a-%d", i)}}
	}
	_, err = engine.BatchEntries(ctx, "default", "author", agent, core.BatchEntriesInput{Items: tooMany})
	assertAPIErrorCode(t, err, http.StatusUnprocessableEntity, "batch_size_exceeded")

	// Mixed success/failure batch receipts.
	batchRes, err := engine.BatchEntries(ctx, "default", "author", agent, core.BatchEntriesInput{
		Items: []core.BatchEntryItem{
			{Op: "create", Status: domain.EntryStatusPublished, Data: map[string]any{"name": "Batch One", "slug": "batch-one"}},
			{Op: "create", Status: domain.EntryStatusPublished, Data: map[string]any{"slug": "missing-name"}}, // validation error (required on publish)
			{Op: "create", Status: domain.EntryStatusDraft, Data: map[string]any{"name": "Batch Two", "slug": "batch-two"}},
		},
	})
	if err != nil || len(batchRes.Results) != 3 {
		t.Fatalf("unexpected batchRes: %+v (err=%v)", batchRes, err)
	}
	if batchRes.Results[0].Error != nil || batchRes.Results[0].Status != domain.EntryStatusPublished {
		t.Fatalf("expected item 0 success, got %+v", batchRes.Results[0])
	}
	if batchRes.Results[1].Error == nil || batchRes.Results[1].Error.Code != "validation_error" {
		t.Fatalf("expected item 1 validation error, got %+v", batchRes.Results[1])
	}
	if batchRes.Results[2].Error != nil || batchRes.Results[2].Status != domain.EntryStatusDraft {
		t.Fatalf("expected item 2 success, got %+v", batchRes.Results[2])
	}

	// Agent kill switch: blocks Agent writes (503 agent_writes_paused) while Admin writes & Delivery reads work!
	paused := true
	if _, err := engine.UpdateSite(ctx, "default", core.UpdateSiteInput{AgentWritesPaused: &paused}); err != nil {
		t.Fatalf("pause agent writes: %v", err)
	}
	_, err = engine.CreateEntry(ctx, "default", "author", agent, core.CreateEntryInput{
		Data: map[string]any{"name": "Blocked Agent", "slug": "blocked-agent"},
	})
	assertAPIErrorCode(t, err, http.StatusServiceUnavailable, "agent_writes_paused")

	_, err = engine.BatchEntries(ctx, "default", "author", agent, core.BatchEntriesInput{
		Items: []core.BatchEntryItem{{Op: "create", Data: map[string]any{"name": "Blocked", "slug": "blocked"}}},
	})
	assertAPIErrorCode(t, err, http.StatusServiceUnavailable, "agent_writes_paused")

	// Admin write succeeds while agent writes are paused!
	adminCreate, err := engine.CreateEntry(ctx, "default", "author", human, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"name": "Admin Allowed", "slug": "admin-allowed"},
	})
	if err != nil || adminCreate.Entry == nil {
		t.Fatalf("expected admin write to succeed while agent paused, got err=%v", err)
	}

	// Delivery read succeeds while agent writes are paused!
	delList, err := engine.ListDeliveryEntries(ctx, "default", "author", core.DeliveryListInput{Limit: 10})
	if err != nil || len(delList.Response.Items) != 2 {
		t.Fatalf("expected delivery read to return 2 published authors, got %+v (err=%v)", delList, err)
	}
}

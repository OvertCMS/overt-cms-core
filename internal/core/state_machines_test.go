package core_test

import (
	"context"
	"errors"
	"image/color"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func setupStateMachineEngine(t *testing.T) (*core.Engine, *sqlite.Store) {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	dsn := filepath.Join(tmp, "state_machines.db")
	st, err := sqlite.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	cfg := config.Default()
	cfg.DBDSN = dsn
	cfg.MediaLocalDir = filepath.Join(tmp, "media")
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"
	eng := core.NewEngine(st, cfg, nil)
	t.Cleanup(func() { _ = eng.Close() })
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap default site: %v", err)
	}
	baseURL := "https://example.com"
	if _, err := eng.UpdateSite(ctx, "default", core.UpdateSiteInput{BaseURL: &baseURL}); err != nil {
		t.Fatalf("update site baseUrl: %v", err)
	}
	return eng, st
}

func TestIdempotencyLeaseClockConsistencyUnderInjectedPastClock(t *testing.T) {
	ctx := context.Background()
	eng, st := setupStateMachineEngine(t)

	// Inject a synthetic clock in the past (well behind wall clock).
	clock := time.Date(2025, 1, 15, 12, 0, 0, 0, time.UTC)
	eng.SetClock(func() time.Time { return clock })

	site, err := eng.GetSite(ctx, "default")
	if err != nil {
		t.Fatalf("get site: %v", err)
	}

	// 1. Direct OperationStore Claim + RenewLeaseByIDAt + CompleteWithDurationByID under past clock.
	opID := domain.NewID()
	key := "user:actor-1\x1fpast-clock-op"
	claimedOp, claimed, err := st.Operations().Claim(ctx, &domain.Operation{
		ID:             opID,
		SiteID:         site.ID,
		IdempotencyKey: key,
		ActorID:        "actor-1",
		ActorScope:     "user:actor-1",
		Method:         http.MethodPost,
		Path:           "/admin-api/v1/sites/default/collections/article/entries",
		RequestHash:    "hash-1",
		Status:         domain.OperationStatusInProgress,
		CreatedAt:      clock,
		ExpiresAt:      clock.Add(30 * time.Second),
	})
	if err != nil || !claimed || claimedOp == nil {
		t.Fatalf("expected claim to succeed, claimed=%v err=%v", claimed, err)
	}

	// Advance synthetic clock by 10s (still within 30s lease): renewal MUST succeed.
	clock = clock.Add(10 * time.Second)
	renewed, err := st.Operations().RenewLeaseByIDAt(ctx, site.ID, key, opID, clock, 30*time.Second)
	if err != nil || !renewed {
		t.Fatalf("expected RenewLeaseByIDAt to succeed under synthetic past clock, renewed=%v err=%v", renewed, err)
	}

	// Complete with 24h duration anchored to synthetic clock.
	if err := st.Operations().CompleteWithDurationByID(ctx, site.ID, key, opID, domain.OperationStatusCompleted, http.StatusCreated, []byte(`{"ok":true}`), clock, 24*time.Hour); err != nil {
		t.Fatalf("CompleteWithDurationByID: %v", err)
	}
	active, err := st.Operations().GetActiveByKey(ctx, site.ID, key, clock.Add(1*time.Hour))
	if err != nil || active == nil || active.Status != domain.OperationStatusCompleted {
		t.Fatalf("expected active completed operation, got %+v err=%v", active, err)
	}
	if _, err := st.Operations().GetActiveByKey(ctx, site.ID, key, clock.Add(25*time.Hour)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected operation to expire after 24h under synthetic clock, got %v", err)
	}

	// 2. End-to-end ExecuteIdempotent + GetOperation under synthetic past clock.
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "actor-1", Name: "Actor"}
	res, err := eng.ExecuteIdempotent(ctx, "default", actor, "idem-past-1", http.MethodPost, "/test", []byte(`{"a":1}`), func(execCtx context.Context) (int, any) {
		if execCtx.Err() != nil {
			t.Errorf("execCtx unexpectedly canceled: %v", execCtx.Err())
		}
		return http.StatusCreated, map[string]any{"created": true}
	})
	if err != nil || res.Status != http.StatusCreated || res.Replayed {
		t.Fatalf("ExecuteIdempotent failed: res=%+v err=%v", res, err)
	}
	gotOp, err := eng.GetOperationForActor(ctx, "default", "idem-past-1", actor, false)
	if err != nil || gotOp.Status != domain.OperationStatusCompleted {
		t.Fatalf("expected GetOperationForActor to find completed op under past clock, got %+v err=%v", gotOp, err)
	}

	// Advancing synthetic clock past 24h expires the receipt cleanly.
	clock = clock.Add(25 * time.Hour)
	_, err = eng.GetOperationForActor(ctx, "default", "idem-past-1", actor, false)
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusNotFound {
		t.Fatalf("expected 404 after synthetic 25h expiry, got %v", err)
	}
}

func TestUpdatePostTypeReconcileKeepsPublishedFieldIndex(t *testing.T) {
	ctx := context.Background()
	eng, _ := setupStateMachineEngine(t)
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "admin-1", Name: "Admin"}

	_, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "article",
		SingularName: "Article",
		PluralName:   "Articles",
		URLTemplate:  "/articles/{slug}",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "category", Label: "Category", Type: schema.FieldTypeString, Filterable: true, Sortable: true},
		},
	})
	if err != nil {
		t.Fatalf("create post type: %v", err)
	}

	created, err := eng.CreateEntry(ctx, "default", "article", actor, core.CreateEntryInput{
		Slug:   "dual-snap-index",
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"title": "Live Title", "category": "live-cat"},
	})
	if err != nil {
		t.Fatalf("create published entry: %v", err)
	}

	// Mutate draft_data without publishing: published_data still has category="live-cat".
	if _, err := eng.UpdateEntry(ctx, "default", "article", created.Entry.ID, actor, core.UpdateEntryInput{
		ExpectedVersion: created.Entry.Version,
		Data:            map[string]any{"category": "unpublished-draft-cat"},
	}); err != nil {
		t.Fatalf("update draft of published entry: %v", err)
	}

	// Update post type adding a new filterable field to trigger reconcilePostTypeEntriesTx.
	updatedFields := []schema.FieldDefinition{
		{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
		{Key: "category", Label: "Category", Type: schema.FieldTypeString, Filterable: true, Sortable: true},
		{Key: "priority", Label: "Priority", Type: schema.FieldTypeNumber, Filterable: true, Sortable: true},
	}
	if _, _, err := eng.UpdatePostType(ctx, "default", "article", core.UpdatePostTypeInput{
		Fields: &updatedFields,
	}); err != nil {
		t.Fatalf("update post type: %v", err)
	}

	// Delivery Plane filter on "unpublished-draft-cat" MUST NOT leak the draft value.
	leaked, err := eng.ListDeliveryEntries(ctx, "default", "article", core.DeliveryListInput{
		Filters: map[string]map[string]string{"category": {"eq": "unpublished-draft-cat"}},
	})
	if err != nil {
		t.Fatalf("delivery list draft filter: %v", err)
	}
	if len(leaked.Response.Items) != 0 {
		t.Fatalf("expected 0 delivery entries for unpublished draft category, got %d", len(leaked.Response.Items))
	}

	// Delivery Plane filter on "live-cat" MUST still return the published entry.
	live, err := eng.ListDeliveryEntries(ctx, "default", "article", core.DeliveryListInput{
		Filters: map[string]map[string]string{"category": {"eq": "live-cat"}},
	})
	if err != nil {
		t.Fatalf("delivery list live filter: %v", err)
	}
	if len(live.Response.Items) != 1 || live.Response.Items[0].ID != created.Entry.ID {
		t.Fatalf("expected published entry for live-cat, got %+v", live.Response.Items)
	}
}

func TestSchedulerAutoPublishAndAutoUnpublish0016Invariants(t *testing.T) {
	ctx := context.Background()
	eng, _ := setupStateMachineEngine(t)
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "admin-1", Name: "Admin"}

	now := time.Date(2026, 9, 1, 10, 0, 0, 0, time.UTC)
	eng.SetClock(func() time.Time { return now })

	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "article",
		SingularName: "Article",
		PluralName:   "Articles",
		URLTemplate:  "/articles/{slug}",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
		},
	}); err != nil {
		t.Fatalf("create post type: %v", err)
	}

	unpubAt := now.Add(5 * time.Minute)
	created, err := eng.CreateEntry(ctx, "default", "article", actor, core.CreateEntryInput{
		Slug:        "orig-slug",
		Status:      domain.EntryStatusPublished,
		UnpublishAt: &unpubAt,
		Data:        map[string]any{"title": "Scheduled Cycle", "slug": "orig-slug"},
	})
	if err != nil {
		t.Fatalf("create published entry: %v", err)
	}

	// Issue a preview token before auto-unpublish.
	previewRes, err := eng.CreatePreviewToken(ctx, "default", "article", created.Entry.ID, actor, core.CreatePreviewTokenInput{
		TTLSeconds: 3600,
	})
	if err != nil {
		t.Fatalf("create preview token: %v", err)
	}

	// Advance past unpublishAt and run scheduler -> auto-unpublish.
	now = unpubAt.Add(1 * time.Minute)
	pubCnt, unpubCnt, err := eng.RunScheduledPublications(ctx, now)
	if err != nil || pubCnt != 0 || unpubCnt != 1 {
		t.Fatalf("expected (0, 1) from auto-unpublish, got (%d, %d) err=%v", pubCnt, unpubCnt, err)
	}

	afterUnpub, err := eng.GetEntry(ctx, "default", "article", created.Entry.ID, "")
	if err != nil {
		t.Fatalf("get entry after auto-unpublish: %v", err)
	}
	if afterUnpub.Status != domain.EntryStatusDraft || afterUnpub.LastPublishedSlug != "orig-slug" {
		t.Fatalf("expected draft with LastPublishedSlug=orig-slug, got status=%q lastPublishedSlug=%q", afterUnpub.Status, afterUnpub.LastPublishedSlug)
	}
	if wantETag := core.ComputeEntryETagForEntry(afterUnpub); afterUnpub.ETag != wantETag {
		t.Fatalf("expected canonical ETag %q, got %q", wantETag, afterUnpub.ETag)
	}

	// Preview token MUST be revoked atomically by auto-unpublish.
	if _, err := eng.ResolvePreviewToken(ctx, afterUnpub.SiteID, afterUnpub.ID, previewRes.Token); err == nil {
		t.Fatal("expected preview token to be revoked after scheduled auto-unpublish")
	}

	// Edit slug to "new-slug", schedule for future publish, advance clock, and auto-publish.
	updRes, err := eng.UpdateEntry(ctx, "default", "article", afterUnpub.ID, actor, core.UpdateEntryInput{
		ExpectedVersion: afterUnpub.Version,
		Data:            map[string]any{"slug": "new-slug"},
	})
	if err != nil {
		t.Fatalf("update slug while draft: %v", err)
	}
	schedAt := now.Add(5 * time.Minute)
	if _, err := eng.ScheduleEntry(ctx, "default", "article", updRes.Entry.ID, actor, core.ScheduleEntryInput{
		ExpectedVersion: updRes.Entry.Version,
		ScheduledAt:     schedAt,
	}); err != nil {
		t.Fatalf("schedule entry: %v", err)
	}

	now = schedAt.Add(1 * time.Minute)
	pubCnt, unpubCnt, err = eng.RunScheduledPublications(ctx, now)
	if err != nil || pubCnt != 1 || unpubCnt != 0 {
		t.Fatalf("expected (1, 0) from auto-publish, got (%d, %d) err=%v", pubCnt, unpubCnt, err)
	}

	afterPub, err := eng.GetEntry(ctx, "default", "article", created.Entry.ID, "")
	if err != nil {
		t.Fatalf("get entry after auto-publish: %v", err)
	}
	if afterPub.Status != domain.EntryStatusPublished || afterPub.Slug != "new-slug" || afterPub.LastPublishedSlug != "new-slug" || afterPub.DraftSlug != "" {
		t.Fatalf("unexpected entry after auto-publish: status=%q slug=%q lastPublishedSlug=%q draftSlug=%q", afterPub.Status, afterPub.Slug, afterPub.LastPublishedSlug, afterPub.DraftSlug)
	}
	if afterPub.PublishedUpdatedAt == nil || !afterPub.PublishedUpdatedAt.Equal(now) {
		t.Fatalf("expected PublishedUpdatedAt=%v, got %v", now, afterPub.PublishedUpdatedAt)
	}
	if wantETag := core.ComputeEntryETagForEntry(afterPub); afterPub.ETag != wantETag {
		t.Fatalf("expected canonical ETag %q, got %q", wantETag, afterPub.ETag)
	}

	redirects, err := eng.ListRedirects(ctx, "default")
	if err != nil {
		t.Fatalf("list redirects: %v", err)
	}
	foundRedirect := false
	for _, r := range redirects {
		if r.FromPath == "/articles/orig-slug" && r.ToPath == "/articles/new-slug" && r.StatusCode == 301 {
			foundRedirect = true
			break
		}
	}
	if !foundRedirect {
		t.Fatalf("expected 301 redirect /articles/orig-slug -> /articles/new-slug after scheduled auto-publish, got %+v", redirects)
	}
}

func TestMediaAtomicCleanupGuardsAndDirectUploadUTF8(t *testing.T) {
	ctx := context.Background()
	eng, st := setupStateMachineEngine(t)
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "admin-1", Name: "Admin"}

	now := time.Date(2026, 9, 10, 10, 0, 0, 0, time.UTC)
	eng.SetClock(func() time.Time { return now })

	site, err := eng.GetSite(ctx, "default")
	if err != nil {
		t.Fatalf("get site: %v", err)
	}

	// 1. Ephemeral asset promoted to permanent MUST NOT be deleted by DeleteExpiredEphemeralReturningKeys.
	pngBytes := makeTestPNG(t, 16, 16, color.RGBA{R: 10, G: 20, B: 30, A: 255})
	exp := now.Add(30 * time.Minute)
	ephemRes, err := eng.UploadMedia(ctx, "default", actor, core.UploadMediaInput{
		Data:        pngBytes,
		Filename:    "ephem.png",
		IsEphemeral: true,
		ExpiresAt:   &exp,
	})
	if err != nil {
		t.Fatalf("upload ephemeral media: %v", err)
	}

	// Advance clock past expiry, then concurrently promote to permanent via dedup upload.
	now = exp.Add(5 * time.Minute)
	permRes, err := eng.UploadMedia(ctx, "default", actor, core.UploadMediaInput{
		Data:        pngBytes,
		Filename:    "perm.png",
		IsEphemeral: false,
	})
	if err != nil || !permRes.Deduplicated || permRes.Asset.IsEphemeral {
		t.Fatalf("expected deduplicated promotion to permanent, got %+v err=%v", permRes, err)
	}

	// Direct atomic store guard (simulating CleanupExpiredEphemeralMedia holding a stale list row) MUST refuse delete.
	if _, err := st.Media().DeleteExpiredEphemeralReturningKeys(ctx, site.ID, ephemRes.Asset.ID, now); !errors.Is(err, store.ErrInvalidMediaState) {
		t.Fatalf("expected ErrInvalidMediaState deleting promoted permanent asset, got %v", err)
	}
	if _, err := eng.GetMedia(ctx, "default", ephemRes.Asset.ID); err != nil {
		t.Fatalf("promoted permanent media asset must still exist, got %v", err)
	}

	// 2. Stale pending_upload that just transitioned to uploaded MUST NOT be deleted by DeleteStaleUploadReturningKeys.
	intent, err := eng.CreateUploadIntent(ctx, "default", actor, core.UploadIntentInput{
		Filename:       "clip.mp3",
		ContentType:    "audio/mpeg",
		ByteSize:       512,
		UploadBasePath: "/admin-api/v1/sites/default/media",
	})
	if err != nil {
		t.Fatalf("create upload intent: %v", err)
	}
	// Advance clock by 2h (past stalePendingUploadTTL=1h) and mark uploaded with fresh updated_at=now.
	now = now.Add(2 * time.Hour)
	ok, err := st.Media().MarkUploadedIfPending(ctx, site.ID, intent.Asset.ID, now)
	if err != nil || !ok {
		t.Fatalf("MarkUploadedIfPending: ok=%v err=%v", ok, err)
	}
	if _, err := st.Media().DeleteStaleUploadReturningKeys(ctx, site.ID, intent.Asset.ID, now.Add(-1*time.Hour), now.Add(-15*time.Minute)); !errors.Is(err, store.ErrInvalidMediaState) {
		t.Fatalf("expected ErrInvalidMediaState for freshly uploaded asset, got %v", err)
	}
	if reaped, err := eng.CleanupStalePendingUploads(ctx, now); err != nil || reaped != 0 {
		t.Fatalf("expected 0 reaped stale uploads after fresh transition, got %d err=%v", reaped, err)
	}
	if _, err := eng.GetMedia(ctx, "default", intent.Asset.ID); err != nil {
		t.Fatalf("freshly uploaded media asset must still exist, got %v", err)
	}

	// 3. Direct upload rejects trailing incomplete UTF-8 sequences for text/plain and text/csv (#55 P2.1).
	for _, tc := range []struct {
		name string
		mime string
		data []byte
	}{
		{name: "notes.txt", mime: "text/plain", data: []byte("hello\xc3")},
		{name: "table.csv", mime: "text/csv", data: []byte("col1,col2\nval1,\xc3")},
	} {
		_, err := eng.UploadMedia(ctx, "default", actor, core.UploadMediaInput{
			Data:                tc.data,
			Filename:            tc.name,
			DeclaredContentType: tc.mime,
		})
		var apiErr *domain.APIError
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnprocessableEntity {
			t.Fatalf("expected 422 rejecting trailing incomplete UTF-8 for %s, got %v", tc.mime, err)
		}
	}
}

func TestSetAgentWritesPausedAtomicConcurrentToggleSingleAudit(t *testing.T) {
	ctx := context.Background()
	eng, _ := setupStateMachineEngine(t)
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	const workers = 16
	var wg sync.WaitGroup
	start := make(chan struct{})
	errCh := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if _, err := eng.SetAgentWritesPaused(ctx, "default", actor, true); err != nil {
				errCh <- err
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent SetAgentWritesPaused error: %v", err)
	}

	logs, err := eng.ListAuditLogs(ctx, core.ListAuditLogsInput{
		Action: "site.agent_writes_paused",
		Limit:  50,
	})
	if err != nil {
		t.Fatalf("list audit logs: %v", err)
	}
	if len(logs.Logs) != 1 {
		t.Fatalf("expected exactly 1 site.agent_writes_paused audit entry across %d concurrent toggles, got %d", workers, len(logs.Logs))
	}
}

func TestDraftSlugPreservedAfterUnpublishAndDraftUpdate(t *testing.T) {
	ctx := context.Background()
	eng, _ := setupStateMachineEngine(t)
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "admin-1", Name: "Admin"}

	// Post type WITHOUT a dedicated slug field (slug managed via top-level input.Slug / DraftSlug).
	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "note",
		SingularName: "Note",
		PluralName:   "Notes",
		URLTemplate:  "/notes/{slug}",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
		},
	}); err != nil {
		t.Fatalf("create note post type: %v", err)
	}

	created, err := eng.CreateEntry(ctx, "default", "note", actor, core.CreateEntryInput{
		Slug:   "live-v1",
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"title": "Live v1"},
	})
	if err != nil {
		t.Fatalf("create published note: %v", err)
	}

	// Stage a pending top-level slug while published -> stored in DraftSlug.
	staged, err := eng.UpdateEntry(ctx, "default", "note", created.Entry.ID, actor, core.UpdateEntryInput{
		ExpectedVersion: created.Entry.Version,
		Slug:            "pending-v2",
	})
	if err != nil {
		t.Fatalf("stage draft slug while published: %v", err)
	}
	if staged.Entry.Slug != "live-v1" || staged.Entry.DraftSlug != "pending-v2" {
		t.Fatalf("expected Slug=live-v1 DraftSlug=pending-v2, got Slug=%q DraftSlug=%q", staged.Entry.Slug, staged.Entry.DraftSlug)
	}

	// Unpublish -> transitions to draft while preserving DraftSlug.
	unpub, err := eng.UnpublishEntry(ctx, "default", "note", staged.Entry.ID, actor, core.TakedownEntryInput{
		ExpectedVersion:  staged.Entry.Version,
		ConfirmUnpublish: true,
	})
	if err != nil {
		t.Fatalf("unpublish note: %v", err)
	}
	if unpub.Status != domain.EntryStatusDraft || unpub.DraftSlug != "pending-v2" {
		t.Fatalf("expected draft with DraftSlug=pending-v2, got status=%q draftSlug=%q", unpub.Status, unpub.DraftSlug)
	}

	// Edit title as draft WITHOUT re-sending Slug -> pending DraftSlug MUST promote to Slug rather than being dropped.
	edited, err := eng.UpdateEntry(ctx, "default", "note", unpub.ID, actor, core.UpdateEntryInput{
		ExpectedVersion: unpub.Version,
		Data:            map[string]any{"title": "Updated Draft Title"},
	})
	if err != nil {
		t.Fatalf("update draft note: %v", err)
	}
	if edited.Entry.Slug != "pending-v2" || edited.Entry.DraftSlug != "" {
		t.Fatalf("expected DraftSlug promoted to Slug=pending-v2 and DraftSlug cleared, got Slug=%q DraftSlug=%q", edited.Entry.Slug, edited.Entry.DraftSlug)
	}
}

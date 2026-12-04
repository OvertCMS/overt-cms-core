package core_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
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

func setupOutboxCoreEngine(t *testing.T) (*core.Engine, *sqlite.Store, *time.Time) {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	st, err := sqlite.Open(ctx, filepath.Join(tmp, "core_outbox.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	cfg := config.Default()
	cfg.DBDSN = filepath.Join(tmp, "core_outbox.db")
	cfg.MediaLocalDir = filepath.Join(tmp, "media")
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"
	cfg.WebhookAllowPrivateIPs = true
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	eng := core.NewEngine(st, cfg, logger)
	now := time.Date(2026, 8, 1, 10, 0, 0, 0, time.UTC)
	eng.SetClock(func() time.Time { return now })
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap default site: %v", err)
	}
	return eng, st, &now
}

func TestReplayWebhookDeliveryRejectsDisabledAndConcurrentDelivered(t *testing.T) {
	ctx := context.Background()
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}
	eng, st, now := setupOutboxCoreEngine(t)

	whRes, err := eng.CreateWebhook(ctx, "default", actor, core.CreateWebhookInput{
		Name:   "Replay Hook",
		URL:    "https://hooks.example.com/v1",
		Events: []string{"*"},
	})
	if err != nil {
		t.Fatalf("create webhook: %v", err)
	}

	// Insert a dead_letter delivery pointing to the old URL.
	del := &domain.WebhookDelivery{
		ID: domain.NewID(), WebhookID: whRes.Webhook.ID, OutboxEventID: domain.NewID(),
		EventType: domain.EventEntryPublished, RequestURL: "https://hooks.example.com/old",
		Payload: json.RawMessage(`{"x":1}`), Status: domain.WebhookDeliveryStatusDeadLetter,
		Attempts: 5, MaxAttempts: 5, NextAttemptAt: *now, LastError: "HTTP 500",
		CreatedAt: *now, UpdatedAt: *now,
	}
	if err := st.Webhooks().CreateDelivery(ctx, del); err != nil {
		t.Fatalf("create dead_letter delivery: %v", err)
	}

	// Disable webhook -> ReplayWebhookDelivery MUST reject with 409 webhook_disabled.
	disabled := false
	if _, err := eng.UpdateWebhook(ctx, "default", whRes.Webhook.ID, actor, core.UpdateWebhookInput{
		Enabled: &disabled,
	}); err != nil {
		t.Fatalf("disable webhook: %v", err)
	}
	_, err = eng.ReplayWebhookDelivery(ctx, "default", whRes.Webhook.ID, del.ID, actor)
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr.Status != 409 || apiErr.Code != "webhook_disabled" {
		t.Fatalf("expected 409 webhook_disabled, got %v", err)
	}

	// Re-enable and update URL -> ReplayWebhookDelivery succeeds and syncs RequestURL!
	enabled := true
	newURL := "https://hooks.example.com/v2"
	if _, err := eng.UpdateWebhook(ctx, "default", whRes.Webhook.ID, actor, core.UpdateWebhookInput{
		Enabled: &enabled,
		URL:     &newURL,
	}); err != nil {
		t.Fatalf("re-enable webhook: %v", err)
	}
	replayed, err := eng.ReplayWebhookDelivery(ctx, "default", whRes.Webhook.ID, del.ID, actor)
	if err != nil {
		t.Fatalf("replay enabled webhook delivery: %v", err)
	}
	if replayed.Status != domain.WebhookDeliveryStatusPending || replayed.RequestURL != newURL || replayed.Attempts != 0 {
		t.Fatalf("unexpected replayed delivery: %+v", replayed)
	}

	// Concurrent in_flight -> delivered race vs ReplayWebhookDelivery: delivered must NEVER be clobbered!
	claimed, err := st.Webhooks().ClaimDueDeliveries(ctx, now.Add(time.Second), 30*time.Second, 10)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim replayed delivery: %+v err=%v", claimed, err)
	}

	var wg sync.WaitGroup
	wg.Add(2)
	var completeOK bool
	var completeErr, replayErr error
	go func() {
		defer wg.Done()
		fin := claimed[0]
		fin.Status = domain.WebhookDeliveryStatusDelivered
		fin.HTTPStatus = 200
		fin.Attempts = 1
		ts := now.Add(2 * time.Second)
		fin.DeliveredAt = &ts
		fin.UpdatedAt = ts
		completeOK, completeErr = st.Webhooks().CompleteDeliveryWithLease(ctx, &fin, fin.LeaseToken)
	}()
	go func() {
		defer wg.Done()
		_, replayErr = eng.ReplayWebhookDelivery(ctx, "default", whRes.Webhook.ID, del.ID, actor)
	}()
	wg.Wait()

	if completeErr != nil || !completeOK {
		t.Fatalf("expected in_flight -> delivered completion to succeed, ok=%v err=%v", completeOK, completeErr)
	}
	if replayErr == nil {
		t.Fatal("expected ReplayWebhookDelivery during/after delivery to fail with conflict")
	}
	finalDel, err := st.Webhooks().GetDeliveryByID(ctx, whRes.Webhook.ID, del.ID)
	if err != nil || finalDel.Status != domain.WebhookDeliveryStatusDelivered {
		t.Fatalf("expected final delivery to remain delivered, got %+v err=%v", finalDel, err)
	}
}

func TestRunScheduledUnpublicationsNonDefaultOrgAndBrokenDraft(t *testing.T) {
	ctx := context.Background()
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}
	eng, st, now := setupOutboxCoreEngine(t)

	// 1. Create a NON-DEFAULT organization and site!
	org2 := &domain.Organization{
		ID: domain.NewID(), Slug: "acme-non-default", Name: "Acme Corp",
		MFAPolicy: domain.MFAPolicyOptional, CreatedAt: *now, UpdatedAt: *now,
	}
	if err := st.Organizations().Create(ctx, org2); err != nil {
		t.Fatalf("create non-default org: %v", err)
	}
	site2 := &domain.Site{
		ID: domain.NewID(), OrganizationID: org2.ID, Slug: "acme-blog", Name: "Acme Blog",
		BaseURL: "https://acme.example.com", Timezone: "UTC", DefaultLocale: "en", Locales: []string{"en"},
		SchemaVersion: 1, SchemaFingerprint: "sha256:acme", CreatedAt: *now, UpdatedAt: *now,
	}
	if err := st.Sites().Create(ctx, site2); err != nil {
		t.Fatalf("create non-default site: %v", err)
	}
	pt2 := &schema.PostType{
		ID: domain.NewID(), SiteID: site2.ID, Slug: "articles", SingularName: "Article", PluralName: "Articles",
		Kind: schema.PostTypeKindCollection, Capabilities: schema.DefaultCapabilities(), URLTemplate: "/articles/{slug}",
		Fields: []schema.FieldDefinition{
			{FieldID: domain.NewID(), Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{FieldID: domain.NewID(), Key: "sku", Label: "SKU", Type: schema.FieldTypeString, Unique: true},
			{FieldID: domain.NewID(), Key: "related", Label: "Related", Type: schema.FieldTypeReference, Constraints: schema.FieldConstraints{Targets: []string{"articles"}}},
		},
		SchemaVersion: 1, SchemaFingerprint: "sha256:acme-pt", CreatedAt: *now, UpdatedAt: *now,
	}
	if err := st.PostTypes().Create(ctx, pt2); err != nil {
		t.Fatalf("create non-default post type: %v", err)
	}

	past := now.Add(-5 * time.Minute)

	// Entry A in non-default org: normal published entry with expired unpublish_at.
	entryA := &domain.Entry{
		ID: domain.NewID(), SiteID: site2.ID, PostTypeID: pt2.ID, PostTypeSlug: pt2.Slug,
		Locale: "en", Status: domain.EntryStatusPublished, Slug: "acme-live-a", PublicURL: "https://acme.example.com/articles/acme-live-a",
		Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
		DraftData: map[string]any{"title": "Acme A", "sku": "SKU-A"}, PublishedData: map[string]any{"title": "Acme A", "sku": "SKU-A"},
		DisplayLabel: "Acme A", LabelKey: "acme a", SearchKey: "acme a",
		PublishedAt: &past, UnpublishAt: &past, CreatedAt: past, UpdatedAt: past, CreatedBy: actor, UpdatedBy: actor,
	}
	if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{
		Entry: entryA,
		UniqueValues: []domain.EntryUniqueValueRow{
			{SiteID: site2.ID, PostTypeID: pt2.ID, Locale: "en", FieldKey: "sku", ValueKey: "sku-a", EntryID: entryA.ID},
		},
	}); err != nil {
		t.Fatalf("create entryA: %v", err)
	}

	// Entry B in non-default org: BROKEN draft with BOTH a unique field conflicting with Entry A
	// AND a dangling reference to a non-existent entry ID (FK violation if not handled)!
	entryB := &domain.Entry{
		ID: domain.NewID(), SiteID: site2.ID, PostTypeID: pt2.ID, PostTypeSlug: pt2.Slug,
		Locale: "en", Status: domain.EntryStatusPublished, Slug: "acme-broken-b", PublicURL: "https://acme.example.com/articles/acme-broken-b",
		Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
		DraftData:     map[string]any{"title": "Broken Draft", "sku": "SKU-A", "related": "deleted-entry-id"},
		PublishedData: map[string]any{"title": "Live B", "sku": "SKU-B"},
		DisplayLabel:  "Live B", LabelKey: "live b", SearchKey: "live b",
		PublishedAt: &past, UnpublishAt: &past, CreatedAt: past, UpdatedAt: past, CreatedBy: actor, UpdatedBy: actor,
	}
	if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{
		Entry: entryB,
		UniqueValues: []domain.EntryUniqueValueRow{
			{SiteID: site2.ID, PostTypeID: pt2.ID, Locale: "en", FieldKey: "sku", ValueKey: "sku-b", EntryID: entryB.ID},
		},
	}); err != nil {
		t.Fatalf("create entryB: %v", err)
	}

	// RunScheduledUnpublications MUST unpublish BOTH entries cleanly across non-default org!
	unpubCount, err := eng.RunScheduledUnpublications(ctx, *now)
	if err != nil {
		t.Fatalf("RunScheduledUnpublications: %v", err)
	}
	if unpubCount != 2 {
		t.Fatalf("expected 2 unpublished entries (non-default org + broken draft), got %d", unpubCount)
	}

	gotA, err := st.Entries().GetByID(ctx, site2.ID, entryA.ID)
	if err != nil || gotA.Status != domain.EntryStatusDraft || gotA.UnpublishAt != nil || gotA.PublishedData != nil {
		t.Fatalf("expected entryA unpublished cleanly, got %+v err=%v", gotA, err)
	}
	gotB, err := st.Entries().GetByID(ctx, site2.ID, entryB.ID)
	if err != nil || gotB.Status != domain.EntryStatusDraft || gotB.UnpublishAt != nil || gotB.PublishedData != nil {
		t.Fatalf("expected entryB (broken draft) unpublished cleanly, got %+v err=%v", gotB, err)
	}
}

func TestScheduledPublicationCapabilitiesAndExpiredWindowEvents(t *testing.T) {
	ctx := context.Background()
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}
	eng, st, now := setupOutboxCoreEngine(t)

	// 1. Post type with Publish=false: scheduled entry must be demoted cleanly AND clear stale unpublish_at.
	noPubCaps := schema.DefaultCapabilities()
	noPubCaps.Publish = false
	ptNoPub, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug: "notes", SingularName: "Note", PluralName: "Notes",
		Capabilities: &noPubCaps,
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
		},
	})
	if err != nil {
		t.Fatalf("create notes post type: %v", err)
	}
	site, err := eng.GetSite(ctx, "default")
	if err != nil {
		t.Fatalf("get default site: %v", err)
	}
	past := now.Add(-time.Minute)
	future := now.Add(time.Hour)
	schedNoPub := &domain.Entry{
		ID: domain.NewID(), SiteID: site.ID, PostTypeID: ptNoPub.ID, PostTypeSlug: ptNoPub.Slug,
		Locale: "en", Status: domain.EntryStatusScheduled, Slug: "note-1",
		Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
		DraftData:   map[string]any{"title": "Cannot Publish"},
		ScheduledAt: &past, UnpublishAt: &future, CreatedAt: past, UpdatedAt: past, CreatedBy: actor, UpdatedBy: actor,
	}
	if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{Entry: schedNoPub}); err != nil {
		t.Fatalf("create schedNoPub: %v", err)
	}

	// 2. Normal post type with expired window (scheduled_at <= now AND unpublish_at <= now) for never-published entry.
	ptPosts, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug: "posts", SingularName: "Post", PluralName: "Posts",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
		},
	})
	if err != nil {
		t.Fatalf("create posts post type: %v", err)
	}
	schedExpired := &domain.Entry{
		ID: domain.NewID(), SiteID: site.ID, PostTypeID: ptPosts.ID, PostTypeSlug: ptPosts.Slug,
		Locale: "en", Status: domain.EntryStatusScheduled, Slug: "expired-window",
		Version: 1, ETag: `"v1"`, SchemaVersionAtWrite: 1,
		DraftData:   map[string]any{"title": "Window Passed"},
		ScheduledAt: &past, UnpublishAt: &past, CreatedAt: past, UpdatedAt: past, CreatedBy: actor, UpdatedBy: actor,
	}
	if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{Entry: schedExpired}); err != nil {
		t.Fatalf("create schedExpired: %v", err)
	}

	// Drain pre-existing schema outbox events first.
	prevEvents, _ := st.Outbox().ListDue(ctx, now.Add(time.Second), 100)
	for _, ev := range prevEvents {
		_ = st.Outbox().MarkProcessed(ctx, ev.ID, *now)
	}

	pubCount, _, err := eng.RunScheduledPublications(ctx, *now)
	if err != nil {
		t.Fatalf("RunScheduledPublications: %v", err)
	}
	if pubCount != 0 {
		t.Fatalf("expected 0 published, got %d", pubCount)
	}

	gotNoPub, err := st.Entries().GetByID(ctx, site.ID, schedNoPub.ID)
	if err != nil || gotNoPub.Status != domain.EntryStatusDraft || gotNoPub.ScheduledAt != nil || gotNoPub.UnpublishAt != nil {
		t.Fatalf("expected schedNoPub demoted to draft with cleared scheduled_at & unpublish_at, got %+v err=%v", gotNoPub, err)
	}
	gotExpired, err := st.Entries().GetByID(ctx, site.ID, schedExpired.ID)
	if err != nil || gotExpired.Status != domain.EntryStatusDraft || gotExpired.ScheduledAt != nil || gotExpired.UnpublishAt != nil {
		t.Fatalf("expected schedExpired demoted to draft with cleared timestamps, got %+v err=%v", gotExpired, err)
	}

	// Verify expired-window never-published entry emitted EventEntryUpdated, NOT EventEntryUnpublished!
	newEvents, err := st.Outbox().ListDue(ctx, now.Add(time.Second), 100)
	if err != nil {
		t.Fatalf("list new outbox events: %v", err)
	}
	foundExpiredEvent := false
	for _, ev := range newEvents {
		if ev.ResourceID == schedExpired.ID {
			foundExpiredEvent = true
			if ev.EventType == domain.EventEntryUnpublished {
				t.Fatalf("expired never-published scheduled entry must NOT emit entry.unpublished, got %+v", ev)
			}
			if ev.EventType != domain.EventEntryUpdated {
				t.Fatalf("expected entry.updated for expired scheduled entry, got %q", ev.EventType)
			}
		}
	}
	if !foundExpiredEvent {
		t.Fatal("expected outbox event emitted for expired scheduled entry")
	}
}

func TestDraftSavesEmitOnlyEntrySurrogateKeyWhilePublishEmitsSiteKeys(t *testing.T) {
	ctx := context.Background()
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}
	eng, st, now := setupOutboxCoreEngine(t)

	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "posts",
		SingularName: "Post",
		PluralName:   "Posts",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
		},
	}); err != nil {
		t.Fatalf("create posts post type: %v", err)
	}

	drainOutbox := func() []domain.OutboxEvent {
		evs, err := st.Outbox().ListDue(ctx, now.Add(time.Second), 100)
		if err != nil {
			t.Fatalf("list due outbox: %v", err)
		}
		for _, ev := range evs {
			_ = st.Outbox().MarkProcessed(ctx, ev.ID, *now)
		}
		return evs
	}
	drainOutbox()

	// 1. Draft creation emits ONLY ["entry:<id>"] (never site:default or type:posts).
	created, err := eng.CreateEntry(ctx, "default", "posts", actor, core.CreateEntryInput{
		Status: domain.EntryStatusDraft,
		Data:   map[string]any{"title": "Draft 1", "slug": "draft-1"},
	})
	if err != nil {
		t.Fatalf("CreateEntry draft: %v", err)
	}
	draftCreateEvs := drainOutbox()
	if len(draftCreateEvs) != 1 || len(draftCreateEvs[0].SurrogateKeys) != 1 || draftCreateEvs[0].SurrogateKeys[0] != "entry:"+created.Entry.ID {
		t.Fatalf("expected draft create to emit ONLY [entry:%s], got %+v", created.Entry.ID, draftCreateEvs)
	}

	// 2. Draft update emits ONLY ["entry:<id>"].
	updated, err := eng.UpdateEntry(ctx, "default", "posts", created.Entry.ID, actor, core.UpdateEntryInput{
		ExpectedVersion: created.Entry.Version,
		Data:            map[string]any{"title": "Draft 1 Edited"},
	})
	if err != nil {
		t.Fatalf("UpdateEntry draft: %v", err)
	}
	draftUpdateEvs := drainOutbox()
	if len(draftUpdateEvs) != 1 || len(draftUpdateEvs[0].SurrogateKeys) != 1 || draftUpdateEvs[0].SurrogateKeys[0] != "entry:"+updated.Entry.ID {
		t.Fatalf("expected draft update to emit ONLY [entry:%s], got %+v", updated.Entry.ID, draftUpdateEvs)
	}

	// 3. Publish emits site:default, type:posts, entry:<id>, sitemap, rss, llms.
	pub, err := eng.PublishEntry(ctx, "default", "posts", updated.Entry.ID, actor, core.PublishEntryInput{
		ExpectedVersion: updated.Entry.Version,
	})
	if err != nil {
		t.Fatalf("PublishEntry: %v", err)
	}
	pubEvs := drainOutbox()
	if len(pubEvs) != 1 {
		t.Fatalf("expected 1 publish outbox event, got %+v", pubEvs)
	}
	keySet := make(map[string]bool, len(pubEvs[0].SurrogateKeys))
	for _, k := range pubEvs[0].SurrogateKeys {
		keySet[k] = true
	}
	for _, want := range []string{"site:default", "type:posts", "entry:" + pub.ID, "sitemap", "rss", "llms"} {
		if !keySet[want] {
			t.Fatalf("expected publish surrogate key %q in %v", want, pubEvs[0].SurrogateKeys)
		}
	}

	// 4. Draft PATCH on an already-published entry (which does NOT alter PublishedData) still emits ONLY ["entry:<id>"].
	if _, err := eng.UpdateEntry(ctx, "default", "posts", pub.ID, actor, core.UpdateEntryInput{
		ExpectedVersion: pub.Version,
		Data:            map[string]any{"title": "Draft Revision While Live"},
	}); err != nil {
		t.Fatalf("UpdateEntry live draft: %v", err)
	}
	liveDraftEvs := drainOutbox()
	if len(liveDraftEvs) != 1 || len(liveDraftEvs[0].SurrogateKeys) != 1 || liveDraftEvs[0].SurrogateKeys[0] != "entry:"+pub.ID {
		t.Fatalf("expected draft PATCH on live entry to emit ONLY [entry:%s], got %+v", pub.ID, liveDraftEvs)
	}
}

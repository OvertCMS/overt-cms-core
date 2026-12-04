package tests_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/schemasync"
	"github.com/OvertCMS/overt-cms-core/internal/store/postgres"
)

// TestPostgresCoreLifecycleAfterSchemaEditAndDeadlockFreedom verifies on a real
// PostgreSQL server that:
//  1. Editing a post type (bumping post_types.schema_version) never breaks
//     trash, restore, unpublish, archive, scheduled unpublications, or export->import
//     for pre-existing entries carrying an older SchemaVersionAtWrite.
//  2. Concurrent schema edits and entry writes never trigger SQLSTATE 40P01 deadlocks.
func TestPostgresCoreLifecycleAfterSchemaEditAndDeadlockFreedom(t *testing.T) {
	pgDSN := strings.TrimSpace(os.Getenv("OVERTCMS_TEST_POSTGRES_DSN"))
	if pgDSN == "" {
		t.Skip("OVERTCMS_TEST_POSTGRES_DSN not set; skipping live Postgres core lifecycle test")
	}

	ctx := context.Background()
	st, err := postgres.Open(ctx, pgDSN)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate postgres: %v", err)
	}

	// Clean tables so the test runs deterministically even on a reused CI database.
	if _, err := st.Pool().Exec(ctx, `
		TRUNCATE TABLE
			audit_logs, outbox_events, entry_versions, entry_field_index,
			entry_references, entry_media_refs, entry_unique_values, redirects,
			preview_tokens, entries, post_type_schema_versions, post_types,
			components, site_schema_versions, api_keys, operations, sites, organizations
		CASCADE
	`); err != nil {
		t.Fatalf("truncate postgres tables: %v", err)
	}

	tmp := t.TempDir()
	cfg := config.Default()
	cfg.DBDriver = "postgres"
	cfg.DBDSN = pgDSN
	cfg.MediaLocalDir = filepath.Join(tmp, "media")
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	curNow := now
	engine := core.NewEngine(st, cfg, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	engine.SetClock(func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	})
	t.Cleanup(func() { _ = engine.Close() })

	_, site, err := engine.BootstrapDefaultSite(ctx)
	if err != nil {
		t.Fatalf("BootstrapDefaultSite: %v", err)
	}
	actor := domain.Actor{Kind: domain.ActorKindSystem, ID: "pg-test", Name: "PG Lifecycle Test"}

	if _, err := engine.CreatePostType(ctx, site.Slug, core.CreatePostTypeInput{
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
		t.Fatalf("CreatePostType: %v", err)
	}

	// Create 3 entries at post_type schema_version = 1:
	//  - e1: published (will be unpublished, archived, trashed, restored)
	//  - e2: published with unpublishAt in 2m (will be taken down by RunScheduledUnpublications)
	//  - e3: published (will be exported and re-imported)
	unpubAt := now.Add(2 * time.Minute)
	e1, err := engine.CreateEntry(ctx, site.Slug, "articles", actor, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"title": "Entry One", "slug": "entry-one"},
	})
	if err != nil {
		t.Fatalf("create e1: %v", err)
	}
	e2, err := engine.CreateEntry(ctx, site.Slug, "articles", actor, core.CreateEntryInput{
		Status:      domain.EntryStatusPublished,
		UnpublishAt: &unpubAt,
		Data:        map[string]any{"title": "Entry Two", "slug": "entry-two"},
	})
	if err != nil {
		t.Fatalf("create e2: %v", err)
	}
	if _, err := engine.CreateEntry(ctx, site.Slug, "articles", actor, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"title": "Entry Three", "slug": "entry-three"},
	}); err != nil {
		t.Fatalf("create e3: %v", err)
	}

	// Edit post type plural label -> bumps post_types.schema_version to 2.
	newPlural := "Stories"
	if _, _, err := engine.UpdatePostType(ctx, site.Slug, "articles", core.UpdatePostTypeInput{
		PluralName: &newPlural,
	}); err != nil {
		t.Fatalf("UpdatePostType label rename: %v", err)
	}

	// 1. Unpublish -> Archive -> Trash -> Restore MUST all succeed on e1 despite SchemaVersionAtWrite=1.
	u1, err := engine.UnpublishEntry(ctx, site.Slug, "articles", e1.Entry.ID, actor, core.TakedownEntryInput{
		ExpectedVersion:  e1.Entry.Version,
		ConfirmUnpublish: true,
	})
	if err != nil {
		t.Fatalf("UnpublishEntry after post-type edit failed: %v", err)
	}
	a1, err := engine.ArchiveEntry(ctx, site.Slug, "articles", u1.ID, actor, core.TakedownEntryInput{
		ExpectedVersion: u1.Version,
	})
	if err != nil {
		t.Fatalf("ArchiveEntry after post-type edit failed: %v", err)
	}
	t1, err := engine.TrashEntry(ctx, site.Slug, "articles", a1.ID, actor, core.TrashEntryInput{
		ExpectedVersion: a1.Version,
	})
	if err != nil {
		t.Fatalf("TrashEntry after post-type edit failed: %v", err)
	}
	if _, err := engine.RestoreEntry(ctx, site.Slug, "articles", t1.ID, actor, core.RestoreEntryInput{
		ExpectedVersion: t1.Version,
	}); err != nil {
		t.Fatalf("RestoreEntry after post-type edit failed: %v", err)
	}

	// 2. RunScheduledUnpublications MUST take down e2 after unpublishAt passes.
	clockMu.Lock()
	curNow = now.Add(5 * time.Minute)
	checkNow := curNow
	clockMu.Unlock()
	unpublishedCount, err := engine.RunScheduledUnpublications(ctx, checkNow)
	if err != nil || unpublishedCount != 1 {
		t.Fatalf("expected RunScheduledUnpublications to unpublish e2, got count=%d err=%v", unpublishedCount, err)
	}
	gotE2, err := engine.GetEntry(ctx, site.Slug, "articles", e2.Entry.ID, "")
	if err != nil || gotE2.Status != domain.EntryStatusDraft {
		t.Fatalf("expected e2 demoted to draft, got status=%v err=%v", gotE2.Status, err)
	}

	// 3. Export -> Import round-trip MUST succeed even when archive entries carry SchemaVersionAtWrite=1.
	var exportBuf bytes.Buffer
	if _, err := engine.ExportSiteNDJSON(ctx, site.Slug, &exportBuf); err != nil {
		t.Fatalf("ExportSiteNDJSON: %v", err)
	}
	if _, err := engine.ImportSiteNDJSON(ctx, site.Slug, bytes.NewReader(exportBuf.Bytes()), false); err != nil {
		t.Fatalf("ImportSiteNDJSON after schema edit failed: %v", err)
	}

	// 4. Concurrent schema edits vs entry creates MUST NOT deadlock (SQLSTATE 40P01) or return 500/503.
	var (
		wg          sync.WaitGroup
		deadlockErr error
		errMu       sync.Mutex
	)
	recordErr := func(e error) {
		if e == nil {
			return
		}
		var apiErr *domain.APIError
		if errors.As(e, &apiErr) && apiErr.Status == 409 {
			// A 409 schema_version_conflict is expected and healthy under concurrent schema edits.
			return
		}
		errMu.Lock()
		if deadlockErr == nil {
			deadlockErr = e
		}
		errMu.Unlock()
	}
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for i := 0; i < 8; i++ {
				_, cErr := engine.CreateEntry(ctx, site.Slug, "articles", actor, core.CreateEntryInput{
					Status: domain.EntryStatusDraft,
					Data: map[string]any{
						"title": fmt.Sprintf("Concurrent %d-%d", worker, i),
						"slug":  fmt.Sprintf("concurrent-%d-%d", worker, i),
					},
				})
				recordErr(cErr)
			}
		}(g)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 6; i++ {
			lbl := fmt.Sprintf("Stories %d", i)
			_, _, uErr := engine.UpdatePostType(ctx, site.Slug, "articles", core.UpdatePostTypeInput{
				PluralName: &lbl,
			})
			recordErr(uErr)
		}
	}()
	wg.Wait()
	if deadlockErr != nil {
		t.Fatalf("POSTGRES DEADLOCK OR UNEXPECTED ERROR under concurrent schema edits + entry creates: %v", deadlockErr)
	}

	// 5. Verify _blocks filtering, DiffEntryVersions, and declarative schemasync on PostgreSQL.
	syncTarget := &schemasync.EngineTarget{Engine: engine, SiteSlug: site.Slug}
	desired := schemasync.SchemaFile{
		Format:        schemasync.FormatName,
		FormatVersion: schemasync.FormatVersion,
		Components: []schemasync.ComponentSpec{
			{
				Slug:  "callout",
				Label: "Callout",
				Fields: []schema.FieldDefinition{
					{Key: "heading", Label: "Heading", Type: schema.FieldTypeString, Required: true},
				},
			},
			{
				Slug:  "callout_v2",
				Label: "Callout V2",
				Fields: []schema.FieldDefinition{
					{Key: "heading", Label: "Heading", Type: schema.FieldTypeString, Required: true},
				},
			},
		},
		PostTypes: []schemasync.PostTypeSpec{
			{
				Slug:         "guides",
				SingularName: "Guide",
				PluralName:   "Guides",
				Kind:         schema.PostTypeKindCollection,
				Fields: []schema.FieldDefinition{
					{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
					{
						Key:   "body",
						Label: "Body",
						Type:  schema.FieldTypeRichHTML,
						Constraints: schema.FieldConstraints{
							AllowedComponents: []string{"callout", "callout_v2"},
						},
					},
				},
			},
		},
	}
	if _, err := schemasync.Apply(ctx, syncTarget, desired, schemasync.ApplyOptions{}); err != nil {
		t.Fatalf("Postgres schemasync.Apply: %v", err)
	}
	g1, err := engine.CreateEntry(ctx, site.Slug, "guides", actor, core.CreateEntryInput{
		Slug:   "pg-guide-1",
		Status: domain.EntryStatusPublished,
		Data: map[string]any{
			"title": "PG Guide One",
			"body":  `<p>Alpha beta.</p><cms-block type="callout" data-props='{"heading":"One"}'></cms-block>`,
		},
	})
	if err != nil {
		t.Fatalf("Postgres create g1: %v", err)
	}
	if _, err := engine.CreateEntry(ctx, site.Slug, "guides", actor, core.CreateEntryInput{
		Slug:   "pg-guide-2",
		Status: domain.EntryStatusPublished,
		Data: map[string]any{
			"title": "PG Guide Two",
			"body":  `<p>Gamma.</p><cms-block type="callout_v2" data-props='{"heading":"Two"}'></cms-block>`,
		},
	}); err != nil {
		t.Fatalf("Postgres create g2: %v", err)
	}
	pgBlocksRes, err := engine.ListDeliveryEntries(ctx, site.Slug, "guides", core.DeliveryListInput{
		Filters: map[string]map[string]string{"_blocks": {"contains": "callout"}},
	})
	if err != nil {
		t.Fatalf("Postgres ListDeliveryEntries _blocks: %v", err)
	}
	if len(pgBlocksRes.Response.Items) != 1 || pgBlocksRes.Response.Items[0].ID != g1.Entry.ID {
		t.Fatalf("Postgres _blocks exact match failed: got %d items", len(pgBlocksRes.Response.Items))
	}
	uGuide, err := engine.UpdateEntry(ctx, site.Slug, "guides", g1.Entry.ID, actor, core.UpdateEntryInput{
		ExpectedVersion: g1.Entry.Version,
		Data: map[string]any{
			"body": `<p>Alpha beta gamma delta.</p><cms-block type="callout_v2" data-props='{"heading":"Upgraded"}'></cms-block>`,
		},
	})
	if err != nil {
		t.Fatalf("Postgres update g1: %v", err)
	}
	pgDiff, err := engine.DiffEntryVersions(ctx, site.Slug, "guides", uGuide.Entry.ID, core.DiffEntryVersionsInput{
		FromVersion: 1,
		ToVersion:   2,
	})
	if err != nil {
		t.Fatalf("Postgres DiffEntryVersions: %v", err)
	}
	if !pgDiff.Changed || len(pgDiff.Fields) != 1 || pgDiff.Fields[0].RichHTMLDiff == nil || pgDiff.Fields[0].RichHTMLDiff.WordDelta != 2 {
		t.Fatalf("unexpected Postgres version diff: %+v", pgDiff)
	}
}

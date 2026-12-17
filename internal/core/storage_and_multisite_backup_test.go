package core_test

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func TestMediaTotalStorageQuotaEnforcement(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	cfg := config.Default()
	cfg.MediaDriver = "local"
	cfg.MediaLocalDir = t.TempDir()
	cfg.MediaMaxTotalBytes = 100 // tight 100-byte total cap across all sites
	eng, err := core.NewEngineWithError(st, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}
	defer eng.Close()
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Admin"}
	// 1. Upload 60-byte plain text file -> succeeds (60/100 used).
	res1, err := eng.UploadMedia(ctx, "default", actor, core.UploadMediaInput{
		Filename:            "one.txt",
		DeclaredContentType: "text/plain",
		Data:                bytes.Repeat([]byte("a"), 60),
	})
	if err != nil {
		t.Fatalf("first upload failed: %v", err)
	}

	// 2. Identical upload deduplicates cleanly even though 60+60 > 100.
	resDup, err := eng.UploadMedia(ctx, "default", actor, core.UploadMediaInput{
		Filename:            "one-dup.txt",
		DeclaredContentType: "text/plain",
		Data:                bytes.Repeat([]byte("a"), 60),
	})
	if err != nil || !resDup.Deduplicated {
		t.Fatalf("expected deduplicated upload to succeed, got res=%+v err=%v", resDup, err)
	}

	// 3. New 50-byte file -> exceeds 100-byte total quota (60+50=110) -> rejected with storage_limit_reached!
	if _, err := eng.UploadMedia(ctx, "default", actor, core.UploadMediaInput{
		Filename:            "two.txt",
		DeclaredContentType: "text/plain",
		Data:                bytes.Repeat([]byte("b"), 50),
	}); err == nil {
		t.Fatal("expected second upload to be rejected by OVERTCMS_MEDIA_MAX_TOTAL_BYTES")
	}

	// 4. Presigned upload intent for 50 bytes -> also rejected!
	if _, err := eng.CreateUploadIntent(ctx, "default", actor, core.UploadIntentInput{
		Filename:    "three.txt",
		ContentType: "text/plain",
		ByteSize:    50,
	}); err == nil {
		t.Fatal("expected presigned intent to be rejected by OVERTCMS_MEDIA_MAX_TOTAL_BYTES")
	}

	// 5. Deleting first asset reclaims quota -> 50-byte upload now succeeds!
	if err := eng.DeleteMedia(ctx, "default", actor, res1.Asset.ID, true); err != nil {
		t.Fatalf("delete media: %v", err)
	}
	if _, err := eng.UploadMedia(ctx, "default", actor, core.UploadMediaInput{
		Filename:            "two.txt",
		DeclaredContentType: "text/plain",
		Data:                bytes.Repeat([]byte("b"), 50),
	}); err != nil {
		t.Fatalf("upload after freeing storage should succeed: %v", err)
	}
}

func TestMultiSiteExportAndImportAllSitesNDJSON(t *testing.T) {
	ctx := context.Background()
	openEng := func() (*core.Engine, func()) {
		st, err := sqlite.Open(ctx, ":memory:")
		if err != nil {
			t.Fatalf("open sqlite: %v", err)
		}
		if err := st.Migrate(ctx); err != nil {
			t.Fatalf("migrate: %v", err)
		}
		cfg := config.Default()
		cfg.MediaDriver = "local"
		cfg.MediaLocalDir = t.TempDir()
		eng, err := core.NewEngineWithError(st, cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatalf("new engine: %v", err)
		}
		if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
			t.Fatalf("bootstrap: %v", err)
		}
		return eng, func() {
			_ = eng.Close()
			_ = st.Close()
		}
	}

	src, closeSrc := openEng()
	defer closeSrc()

	actor := domain.Actor{Kind: domain.ActorKindSystem, ID: "test", Name: "Test"}
	actorCtx := core.WithActor(ctx, actor)

	// Create a second site "docs" alongside "default".
	if _, err := src.CreateSite(actorCtx, core.CreateSiteInput{Name: "Docs Site", Slug: "docs"}); err != nil {
		t.Fatalf("create second site: %v", err)
	}

	// Add a post type + entry to BOTH sites.
	for _, slug := range []string{"default", "docs"} {
		if _, err := src.CreatePostType(actorCtx, slug, core.CreatePostTypeInput{
			Slug:         "pages",
			SingularName: "Page",
			PluralName:   "Pages",
			Fields: []schema.FieldDefinition{
				{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			},
		}); err != nil {
			t.Fatalf("create post type on %s: %v", slug, err)
		}
		if _, err := src.CreateEntry(actorCtx, slug, "pages", actor, core.CreateEntryInput{
			Slug: "welcome-" + slug,
			Data: map[string]any{"title": "Welcome to " + slug},
		}); err != nil {
			t.Fatalf("create entry on %s: %v", slug, err)
		}
	}

	// Export ALL sites into a single NDJSON buffer.
	var buf bytes.Buffer
	expSums, err := src.ExportAllSitesNDJSON(actorCtx, &buf)
	if err != nil {
		t.Fatalf("ExportAllSitesNDJSON: %v", err)
	}
	if len(expSums) != 2 {
		t.Fatalf("expected 2 exported site summaries, got %d", len(expSums))
	}

	// Import into a brand-new Core engine (which only has "default" bootstrapped).
	dst, closeDst := openEng()
	defer closeDst()

	impSums, err := dst.ImportAllSitesNDJSON(actorCtx, "", bytes.NewReader(buf.Bytes()), false)
	if err != nil {
		t.Fatalf("ImportAllSitesNDJSON: %v", err)
	}
	if len(impSums) != 2 {
		t.Fatalf("expected 2 imported site summaries, got %d", len(impSums))
	}

	// Verify BOTH sites and their entries exist on the restored engine.
	sites, err := dst.ListSites(actorCtx)
	if err != nil || len(sites) != 2 {
		t.Fatalf("expected 2 sites after multi-site restore, got %d (err=%v)", len(sites), err)
	}
	for _, slug := range []string{"default", "docs"} {
		entry, err := dst.GetEntry(actorCtx, slug, "pages", "welcome-"+slug, "en")
		if err != nil {
			t.Fatalf("missing restored entry on site %s: %v", slug, err)
		}
		if entry.DraftData["title"] != "Welcome to "+slug {
			t.Fatalf("unexpected restored title on %s: %v", slug, entry.DraftData["title"])
		}
	}
}

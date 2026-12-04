package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func TestCLIExportAndImportDryRunRoundTrip(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDB := filepath.Join(tmp, "src.db")
	dstDB := filepath.Join(tmp, "dst.db")
	backupPath := filepath.Join(tmp, "backup.ndjson")

	// Seed source DB
	st, err := sqlite.Open(ctx, srcDB)
	if err != nil {
		t.Fatalf("open src db: %v", err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate src db: %v", err)
	}
	cfg := config.Default()
	cfg.DBDSN = srcDB
	cfg.MediaLocalDir = filepath.Join(tmp, "src_media")
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"
	eng := core.NewEngine(st, cfg, nil)
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap src: %v", err)
	}
	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "notes",
		SingularName: "Note",
		PluralName:   "Notes",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
		},
	}); err != nil {
		t.Fatalf("create notes type: %v", err)
	}
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Owner"}
	if _, err := eng.CreateEntry(ctx, "default", "notes", actor, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"title": "Portable Note", "slug": "portable-note"},
	}); err != nil {
		t.Fatalf("create note: %v", err)
	}
	_ = eng.Close()
	_ = st.Close()

	// 1. CLI export
	if code := run([]string{"export", "--site=default", "--out=" + backupPath, "--db-driver=sqlite", "--db-dsn=" + srcDB}); code != 0 {
		t.Fatalf("cli export exited with code %d", code)
	}
	raw, err := os.ReadFile(backupPath)
	if err != nil || !strings.Contains(string(raw), "portable-note") {
		t.Fatalf("expected exported NDJSON containing portable-note, err=%v", err)
	}

	// Initialize destination DB before running --dry-run (dry-run performs zero DB writes/migrations).
	dstStInit, err := sqlite.Open(ctx, dstDB)
	if err != nil {
		t.Fatalf("open dst db init: %v", err)
	}
	if err := dstStInit.Migrate(ctx); err != nil {
		t.Fatalf("migrate dst db: %v", err)
	}
	dstCfg := config.Default()
	dstCfg.DBDSN = dstDB
	dstCfg.SecretKey = "fedcba9876543210fedcba9876543210"
	dstEngInit := core.NewEngine(dstStInit, dstCfg, nil)
	if _, _, err := dstEngInit.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap dst db: %v", err)
	}
	_ = dstEngInit.Close()
	_ = dstStInit.Close()

	// 2. CLI import --dry-run (must leave dstDB empty of post types and untouched)
	if code := run([]string{"import", "--site=default", "--in=" + backupPath, "--dry-run", "--db-driver=sqlite", "--db-dsn=" + dstDB}); code != 0 {
		t.Fatalf("cli import --dry-run exited with code %d", code)
	}
	dstSt, err := sqlite.Open(ctx, dstDB)
	if err != nil {
		t.Fatalf("open dst db: %v", err)
	}
	dstEng := core.NewEngine(dstSt, dstCfg, nil)
	pts, err := dstEng.ListPostTypes(ctx, "default")
	if err != nil || len(pts) != 0 {
		t.Fatalf("expected 0 post types after --dry-run, got %d err=%v", len(pts), err)
	}
	_ = dstEng.Close()
	_ = dstSt.Close()

	// 3. CLI real import
	if code := run([]string{"import", "--site=default", "--in=" + backupPath, "--db-driver=sqlite", "--db-dsn=" + dstDB}); code != 0 {
		t.Fatalf("cli import exited with code %d", code)
	}
	dstSt2, err := sqlite.Open(ctx, dstDB)
	if err != nil {
		t.Fatalf("reopen dst db: %v", err)
	}
	defer func() { _ = dstSt2.Close() }()
	dstEng2 := core.NewEngine(dstSt2, dstCfg, nil)
	defer func() { _ = dstEng2.Close() }()
	entry, err := dstEng2.GetEntry(ctx, "default", "notes", "portable-note", "")
	if err != nil || entry.Status != domain.EntryStatusPublished {
		t.Fatalf("expected imported note entry, got %+v err=%v", entry, err)
	}
}

func TestCLIExportAtomicAndDryRunZeroWrites(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDB := filepath.Join(tmp, "src.db")
	st, err := sqlite.Open(ctx, srcDB)
	if err != nil {
		t.Fatalf("open src db: %v", err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate src db: %v", err)
	}
	_ = st.Close()

	// Export for a missing site must NOT create or truncate the target file.
	outPath := filepath.Join(tmp, "existing-backup.ndjson")
	const sentinel = "{\"sentinel\":true}\n"
	if err := os.WriteFile(outPath, []byte(sentinel), 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}
	if code := run([]string{"export", "--site=nonexistent", "--out=" + outPath, "--db-driver=sqlite", "--db-dsn=" + srcDB}); code == 0 {
		t.Fatalf("expected export of missing site to fail")
	}
	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read sentinel: %v", err)
	}
	if string(got) != sentinel {
		t.Fatalf("expected existing export file to remain intact on error, got %q", string(got))
	}

	// Verify no temp files were leaked in tmp dir.
	entries, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	for _, de := range entries {
		if strings.HasPrefix(de.Name(), ".overtcms-export-") {
			t.Fatalf("leaked temp export file: %s", de.Name())
		}
	}

	// Import --dry-run against an unmigrated DB must NOT migrate/write schema tables.
	unmigratedDB := filepath.Join(tmp, "unmigrated.db")
	inFile := filepath.Join(tmp, "empty.ndjson")
	if err := os.WriteFile(inFile, []byte(""), 0o600); err != nil {
		t.Fatalf("write input: %v", err)
	}
	if code := run([]string{"import", "--site=default", "--in=" + inFile, "--dry-run", "--db-driver=sqlite", "--db-dsn=" + unmigratedDB}); code == 0 {
		t.Fatalf("expected --dry-run against unmigrated DB to fail without running migrations")
	}
	checkSt, err := sqlite.Open(ctx, unmigratedDB)
	if err != nil {
		t.Fatalf("open unmigrated db: %v", err)
	}
	defer func() { _ = checkSt.Close() }()
	if _, err := checkSt.Organizations().GetBySlug(ctx, "default"); err == nil {
		t.Fatalf("expected unmigrated DB to have no organizations table/rows after --dry-run")
	}
}

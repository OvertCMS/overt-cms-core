package core_test

import (
	"context"
	"errors"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func TestTrashRestoreAndPurgeSiteIsolation(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate sqlite: %v", err)
	}

	cfg := config.Default()
	cfg.SecretKey = "0123456789abcdef0123456789abcdef0123456789abcdef"
	cfg.MaxSites = 5
	eng := core.NewEngine(st, cfg, nil)
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	// Seed default site with its own content models so we can assert zero collateral impact.
	if err := eng.ApplyStarterBlueprint(ctx, "default", "docs-hub"); err != nil {
		t.Fatalf("seed default site: %v", err)
	}
	defaultPtsBefore, err := eng.ListPostTypes(ctx, "default")
	if err != nil || len(defaultPtsBefore) == 0 {
		t.Fatalf("expected default post types, got %d err=%v", len(defaultPtsBefore), err)
	}

	// Default site can never be trashed.
	if _, err := eng.TrashSite(ctx, "default"); err == nil {
		t.Fatal("expected TrashSite(default) to fail")
	} else {
		var apiErr *domain.APIError
		if !errors.As(err, &apiErr) || apiErr.Code != "cannot_trash_default_site" {
			t.Fatalf("expected cannot_trash_default_site, got %v", err)
		}
	}

	// Create a second isolated site with blueprint + API key.
	siteB, err := eng.CreateSite(ctx, core.CreateSiteInput{
		Name:             "Marketing",
		Slug:             "marketing",
		StarterBlueprint: "editorial-blog",
	})
	if err != nil {
		t.Fatalf("create siteB: %v", err)
	}
	ptsB, err := eng.ListPostTypes(ctx, siteB.Slug)
	if err != nil || len(ptsB) == 0 {
		t.Fatalf("expected marketing post types, got %d err=%v", len(ptsB), err)
	}
	createdKey, err := eng.CreateAPIKey(ctx, siteB.Slug, domain.Actor{Kind: domain.ActorKindSystem, ID: "test", Name: "Test"}, core.CreateAPIKeyInput{
		Name:   "Marketing Agent",
		Preset: auth.PresetAgentDrafter,
		Scopes: []string{auth.ScopeEntriesRead},
	})
	if err != nil {
		t.Fatalf("create api key for siteB: %v", err)
	}
	if _, err := eng.AuthenticateAPIKey(ctx, createdKey.PlaintextKey, "127.0.0.1"); err != nil {
		t.Fatalf("expected active siteB api key to authenticate: %v", err)
	}

	// Trash siteB: immediately takes site and its API key offline while preserving default.
	trashed, err := eng.TrashSite(ctx, siteB.Slug)
	if err != nil {
		t.Fatalf("TrashSite(marketing): %v", err)
	}
	if trashed.DeletedAt == nil {
		t.Fatal("expected DeletedAt to be set after TrashSite")
	}

	if _, err := eng.GetSite(ctx, siteB.Slug); err == nil {
		t.Fatal("expected GetSite(marketing) to return not found while trashed")
	}
	activeSites, err := eng.ListSites(ctx)
	if err != nil || len(activeSites) != 1 || activeSites[0].Slug != "default" {
		t.Fatalf("expected only default active site, got %+v err=%v", activeSites, err)
	}
	deletedSites, err := eng.ListDeletedSites(ctx)
	if err != nil || len(deletedSites) != 1 || deletedSites[0].Slug != "marketing" {
		t.Fatalf("expected 1 trashed site marketing, got %+v err=%v", deletedSites, err)
	}
	if _, err := eng.AuthenticateAPIKey(ctx, createdKey.PlaintextKey, "127.0.0.1"); err == nil {
		t.Fatal("expected API key for trashed site to be rejected")
	} else {
		var apiErr *domain.APIError
		if !errors.As(err, &apiErr) || apiErr.Code != "site_unavailable" {
			t.Fatalf("expected site_unavailable, got %v", err)
		}
	}
	if _, err := eng.CreateSite(ctx, core.CreateSiteInput{Name: "Marketing 2", Slug: "marketing"}); err == nil {
		t.Fatal("expected CreateSite with trashed slug to fail")
	} else {
		var apiErr *domain.APIError
		if !errors.As(err, &apiErr) || apiErr.Code != "site_slug_in_trash" {
			t.Fatalf("expected site_slug_in_trash, got %v", err)
		}
	}

	// Restore siteB: data and API key return intact.
	restored, err := eng.RestoreSite(ctx, siteB.Slug)
	if err != nil {
		t.Fatalf("RestoreSite(marketing): %v", err)
	}
	if restored.DeletedAt != nil {
		t.Fatal("expected DeletedAt nil after RestoreSite")
	}
	ptsBRestored, err := eng.ListPostTypes(ctx, siteB.Slug)
	if err != nil || len(ptsBRestored) != len(ptsB) {
		t.Fatalf("expected %d restored post types, got %d err=%v", len(ptsB), len(ptsBRestored), err)
	}
	if _, err := eng.AuthenticateAPIKey(ctx, createdKey.PlaintextKey, "127.0.0.1"); err != nil {
		t.Fatalf("expected restored siteB api key to work again: %v", err)
	}

	// Purge requires site to be trashed first.
	if err := eng.PurgeSite(ctx, siteB.Slug); err == nil {
		t.Fatal("expected PurgeSite on active site to fail")
	}

	// Trash again, then permanently purge.
	if _, err := eng.TrashSite(ctx, siteB.Slug); err != nil {
		t.Fatalf("second TrashSite(marketing): %v", err)
	}
	if err := eng.PurgeSite(ctx, siteB.Slug); err != nil {
		t.Fatalf("PurgeSite(marketing): %v", err)
	}

	deletedAfterPurge, err := eng.ListDeletedSites(ctx)
	if err != nil || len(deletedAfterPurge) != 0 {
		t.Fatalf("expected 0 trashed sites after purge, got %+v err=%v", deletedAfterPurge, err)
	}
	// Default site and all of its models remain completely untouched.
	defaultPtsAfter, err := eng.ListPostTypes(ctx, "default")
	if err != nil || len(defaultPtsAfter) != len(defaultPtsBefore) {
		t.Fatalf("expected default site untouched (%d post types), got %d err=%v", len(defaultPtsBefore), len(defaultPtsAfter), err)
	}
	// Slug can now be reused cleanly.
	if _, err := eng.CreateSite(ctx, core.CreateSiteInput{Name: "Marketing Fresh", Slug: "marketing"}); err != nil {
		t.Fatalf("expected purged slug to be reusable: %v", err)
	}
}

package core_test

import (
	"context"
	"errors"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func TestCreateSiteMultiSiteAndMaxSitesLimit(t *testing.T) {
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
	cfg.MaxSites = 3
	eng := core.NewEngine(st, cfg, nil)
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	// 1. Auto-slug + starter blueprint creates an isolated second site with seeded models.
	s2, err := eng.CreateSite(ctx, core.CreateSiteInput{
		Name:             "Marketing Blog",
		StarterBlueprint: "editorial-blog",
	})
	if err != nil {
		t.Fatalf("create second site: %v", err)
	}
	if s2.Slug != "marketing-blog" || s2.Name != "Marketing Blog" {
		t.Fatalf("unexpected site2: %+v", s2)
	}
	pts2, err := eng.ListPostTypes(ctx, s2.Slug)
	if err != nil || len(pts2) == 0 {
		t.Fatalf("expected seeded post types on site2, got %d err=%v", len(pts2), err)
	}
	// Default site remains completely untouched (0 post types).
	ptsDefault, err := eng.ListPostTypes(ctx, "default")
	if err != nil || len(ptsDefault) != 0 {
		t.Fatalf("expected default site to remain isolated with 0 post types, got %d err=%v", len(ptsDefault), err)
	}

	// 2. Duplicate slug rejected with 409 conflict.
	if _, err := eng.CreateSite(ctx, core.CreateSiteInput{Name: "Dup", Slug: "marketing-blog"}); err == nil {
		t.Fatal("expected duplicate slug error")
	} else {
		var apiErr *domain.APIError
		if !errors.As(err, &apiErr) || apiErr.Code != "site_slug_exists" {
			t.Fatalf("expected site_slug_exists, got %v", err)
		}
	}

	// 3. Third site succeeds (reaches MaxSites=3).
	if _, err := eng.CreateSite(ctx, core.CreateSiteInput{Name: "Docs", Slug: "docs"}); err != nil {
		t.Fatalf("create third site: %v", err)
	}

	// 4. Fourth site blocked by MaxSites=3.
	if _, err := eng.CreateSite(ctx, core.CreateSiteInput{Name: "Overflow", Slug: "overflow"}); err == nil {
		t.Fatal("expected site_limit_reached error")
	} else {
		var apiErr *domain.APIError
		if !errors.As(err, &apiErr) || apiErr.Code != "site_limit_reached" {
			t.Fatalf("expected site_limit_reached, got %v", err)
		}
	}

	sites, err := eng.ListSites(ctx)
	if err != nil || len(sites) != 3 {
		t.Fatalf("expected 3 total sites, got %d err=%v", len(sites), err)
	}
}

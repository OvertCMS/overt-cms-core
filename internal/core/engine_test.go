package core_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func newTestEngine(t *testing.T) *core.Engine {
	t.Helper()
	return newTestEngineWithConfig(t, nil)
}

func newTestEngineWithConfig(t *testing.T, mutate func(*config.Config)) *core.Engine {
	t.Helper()
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "engine.db")
	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	cfg := config.Default()
	cfg.SetupToken = "test-only-owner-setup-token-0123456789"
	cfg.DBDSN = dbPath
	if mutate != nil {
		mutate(&cfg)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return core.NewEngine(st, cfg, logger)
}

func TestBootstrapDefaultSiteIdempotentAndConcurrent(t *testing.T) {
	ctx := context.Background()
	engine := newTestEngine(t)

	// Concurrent bootstrap across 12 goroutines must all succeed and agree on the exact same org/site IDs.
	const workers = 12
	type result struct {
		orgID  string
		siteID string
		err    error
	}
	results := make([]result, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			org, site, err := engine.BootstrapDefaultSite(ctx)
			if err != nil {
				results[idx] = result{err: err}
				return
			}
			results[idx] = result{orgID: org.ID, siteID: site.ID}
		}(i)
	}
	wg.Wait()

	var wantOrgID, wantSiteID string
	for i, r := range results {
		if r.err != nil {
			t.Fatalf("worker %d failed: %v", i, r.err)
		}
		if i == 0 {
			wantOrgID = r.orgID
			wantSiteID = r.siteID
			continue
		}
		if r.orgID != wantOrgID || r.siteID != wantSiteID {
			t.Fatalf("worker %d got (%q,%q), want (%q,%q)", i, r.orgID, r.siteID, wantOrgID, wantSiteID)
		}
	}

	// Sequential call returns identical site without creating duplicates.
	org2, site2, err := engine.BootstrapDefaultSite(ctx)
	if err != nil {
		t.Fatalf("repeat bootstrap: %v", err)
	}
	if org2.ID != wantOrgID || site2.ID != wantSiteID {
		t.Fatalf("repeat bootstrap changed IDs: got (%q,%q), want (%q,%q)", org2.ID, site2.ID, wantOrgID, wantSiteID)
	}

	sites, err := engine.ListSites(ctx)
	if err != nil {
		t.Fatalf("list sites: %v", err)
	}
	if len(sites) != 1 {
		t.Fatalf("expected exactly 1 default site, got %d", len(sites))
	}
}

func TestUpdateSiteValidation(t *testing.T) {
	ctx := context.Background()
	engine := newTestEngine(t)
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	tooLong := strings.Repeat("a", core.MaxSiteInstructionRunes+1)
	badTZ := "Invalid/Timezone"
	badURL := "javascript:alert(1)"
	missingLocale := "jp"

	_, err := engine.UpdateSite(ctx, "default", core.UpdateSiteInput{
		Instruction:   &tooLong,
		Timezone:      &badTZ,
		BaseURL:       &badURL,
		DefaultLocale: &missingLocale,
	})
	if err == nil {
		t.Fatal("expected validation error, got nil")
	}
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("expected *domain.APIError, got %T", err)
	}
	if apiErr.Applied {
		t.Fatal("expected applied=false")
	}
	if len(apiErr.Issues) != 4 {
		t.Fatalf("expected 4 validation issues, got %d: %+v", len(apiErr.Issues), apiErr.Issues)
	}

	// Valid partial update.
	name := "Overt Editorial"
	tz := "Europe/Berlin"
	baseURL := "https://editorial.example.com"
	locales := []string{"en", "de"}
	defLoc := "de"
	inst := strings.Repeat("x", core.MaxSiteInstructionRunes)
	paused := true

	updated, err := engine.UpdateSite(ctx, "default", core.UpdateSiteInput{
		Name:              &name,
		Timezone:          &tz,
		BaseURL:           &baseURL,
		Locales:           &locales,
		DefaultLocale:     &defLoc,
		Instruction:       &inst,
		AgentWritesPaused: &paused,
	})
	if err != nil {
		t.Fatalf("expected valid update to succeed, got %v", err)
	}
	if updated.Name != name || updated.Timezone != tz || updated.DefaultLocale != "de" || !updated.AgentWritesPaused {
		t.Fatalf("unexpected updated site: %+v", updated)
	}

	// Omitted/nil fields remain unchanged; clearFields clears optional fields.
	cleared, err := engine.UpdateSite(ctx, "default", core.UpdateSiteInput{
		ClearFields: []string{"instruction", "baseUrl"},
	})
	if err != nil {
		t.Fatalf("clearFields failed: %v", err)
	}
	if cleared.Instruction != "" || cleared.BaseURL != "" {
		t.Fatalf("expected instruction and baseUrl cleared, got %q and %q", cleared.Instruction, cleared.BaseURL)
	}
	if cleared.Name != name || !cleared.AgentWritesPaused {
		t.Fatal("expected omitted fields to remain unchanged")
	}

	// Reject field that is both set and in clearFields.
	conflictURL := "https://conflict.example.com"
	_, err = engine.UpdateSite(ctx, "default", core.UpdateSiteInput{
		BaseURL:     &conflictURL,
		ClearFields: []string{"baseUrl"},
	})
	if err == nil {
		t.Fatal("expected error when field is both set and cleared")
	}
	var conflictErr *domain.APIError
	if !errors.As(err, &conflictErr) || len(conflictErr.Issues) != 1 || conflictErr.Issues[0].Code != "field_both_set_and_cleared" {
		t.Fatalf("expected field_both_set_and_cleared, got %+v", err)
	}
}

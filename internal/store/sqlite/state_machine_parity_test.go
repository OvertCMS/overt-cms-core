package sqlite_test

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func openTestSQLiteStore(t *testing.T) *sqlite.Store {
	t.Helper()
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return st
}

func seedOrgAndSite(t *testing.T, st *sqlite.Store) *domain.Site {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	org := &domain.Organization{ID: "org-1", Name: "Org", Slug: "org", CreatedAt: now, UpdatedAt: now}
	if err := st.Organizations().Create(ctx, org); err != nil {
		t.Fatalf("create org: %v", err)
	}
	site := &domain.Site{
		ID:             "site-1",
		OrganizationID: org.ID,
		Slug:           "default",
		Name:           "Default",
		BaseURL:        "https://example.com",
		Timezone:       "UTC",
		DefaultLocale:  "en",
		Locales:        []string{"en"},
		SchemaVersion:  1,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := st.Sites().Create(ctx, site); err != nil {
		t.Fatalf("create site: %v", err)
	}
	loaded, err := st.Sites().GetByID(ctx, site.ID)
	if err != nil {
		t.Fatalf("load site: %v", err)
	}
	return loaded
}

func TestSiteMetadataSafeCASAndKillSwitchIsolation(t *testing.T) {
	ctx := context.Background()
	st := openTestSQLiteStore(t)
	site := seedOrgAndSite(t, st)
	if site.MetadataVersion != 1 {
		t.Fatalf("expected initial metadata_version=1, got %d", site.MetadataVersion)
	}

	// Toggle agent_writes_paused atomically
	changed, err := st.Sites().SetAgentWritesPausedAtomic(ctx, site.ID, true, time.Now().UTC())
	if err != nil || !changed {
		t.Fatalf("expected changed=true on pause, got changed=%v err=%v", changed, err)
	}
	// Repeating same state reports changed=false
	changed2, err := st.Sites().SetAgentWritesPausedAtomic(ctx, site.ID, true, time.Now().UTC())
	if err != nil || changed2 {
		t.Fatalf("expected changed=false on idempotent pause, got changed=%v err=%v", changed2, err)
	}

	// UpdateMetadataSafe MUST NOT clobber agent_writes_paused even though stale struct has false!
	site.Name = "Renamed Site"
	site.AgentWritesPaused = false
	site.UpdatedAt = time.Now().UTC()
	if err := st.Sites().UpdateMetadataSafe(ctx, site, 1); err != nil {
		t.Fatalf("UpdateMetadataSafe: %v", err)
	}
	if site.MetadataVersion != 2 {
		t.Fatalf("expected site.MetadataVersion incremented to 2, got %d", site.MetadataVersion)
	}

	reloaded, err := st.Sites().GetByID(ctx, site.ID)
	if err != nil {
		t.Fatalf("reload site: %v", err)
	}
	if !reloaded.AgentWritesPaused {
		t.Fatalf("UpdateMetadataSafe clobbered agent_writes_paused!")
	}
	if reloaded.MetadataVersion != 2 || reloaded.Name != "Renamed Site" {
		t.Fatalf("unexpected reloaded site: %+v", reloaded)
	}

	// Stale expectedMetadataVersion=1 MUST return ErrVersionConflict
	if err := st.Sites().UpdateMetadataSafe(ctx, site, 1); !errors.Is(err, store.ErrVersionConflict) {
		t.Fatalf("expected ErrVersionConflict for stale metadata_version, got %v", err)
	}
}

func TestOperationStoreAtomicStateGuardsAndExpiryFiltering(t *testing.T) {
	ctx := context.Background()
	st := openTestSQLiteStore(t)
	site := seedOrgAndSite(t, st)

	// Zero CreatedAt must be filled cleanly by Claim, not persisted as 0001-01-01!
	op := &domain.Operation{
		ID:             "op-1",
		SiteID:         site.ID,
		IdempotencyKey: "user:u1\x1fmy-key",
		RequestHash:    "hash-1",
		Method:         "POST",
		Path:           "/agent/v1/test",
		Status:         domain.OperationStatusInProgress,
		ExpiresAt:      time.Now().UTC().Add(2 * time.Minute),
	}
	claimedOp, claimed, err := st.Operations().Claim(ctx, op)
	if err != nil || !claimed || claimedOp == nil {
		t.Fatalf("claim op-1: claimed=%v op=%+v err=%v", claimed, claimedOp, err)
	}
	if claimedOp.CreatedAt.IsZero() {
		t.Fatalf("expected non-zero CreatedAt after Claim")
	}

	// GetByAnyActorKey finds it via raw_idempotency_key index!
	byAny, err := st.Operations().GetByAnyActorKey(ctx, site.ID, "my-key")
	if err != nil || byAny.ID != "op-1" {
		t.Fatalf("GetByAnyActorKey failed: %+v err=%v", byAny, err)
	}

	// RenewLeaseByID extends in_progress lease
	renewed, err := st.Operations().RenewLeaseByID(ctx, site.ID, op.IdempotencyKey, op.ID, 5*time.Minute)
	if err != nil || !renewed {
		t.Fatalf("expected RenewLeaseByID=true, got %v err=%v", renewed, err)
	}

	// CompleteWithTTLByID succeeds once (in_progress -> completed)
	if err := st.Operations().CompleteWithTTLByID(ctx, site.ID, op.IdempotencyKey, op.ID, domain.OperationStatusCompleted, 200, []byte(`{"ok":true}`), time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatalf("expected CompleteWithTTLByID to succeed, got %v", err)
	}

	// Second CompleteWithTTLByID on already-completed op MUST return store.ErrNotFound!
	if err := st.Operations().CompleteWithTTLByID(ctx, site.ID, op.IdempotencyKey, op.ID, domain.OperationStatusCompleted, 500, []byte(`{"bad":true}`), time.Now().UTC().Add(time.Hour)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on second CompleteWithTTLByID, got %v", err)
	}
	// DeleteByID on already-completed op MUST NOT delete it!
	if err := st.Operations().DeleteByID(ctx, site.ID, op.IdempotencyKey, op.ID); err != nil {
		t.Fatalf("DeleteByID on completed op returned unexpected error: %v", err)
	}
	if stillThere, err := st.Operations().GetByKey(ctx, site.ID, op.IdempotencyKey); err != nil || stillThere.ID != op.ID {
		t.Fatalf("DeleteByID unexpectedly deleted completed operation: %+v err=%v", stillThere, err)
	}
	renewedCompleted, err := st.Operations().RenewLeaseByID(ctx, site.ID, op.IdempotencyKey, op.ID, 5*time.Minute)
	if err != nil || renewedCompleted {
		t.Fatalf("expected RenewLeaseByID on completed op=false, got %v err=%v", renewedCompleted, err)
	}

	// Expired operation must NOT be returned by GetActiveByKey or GetActiveByAnyActorKey!
	expiredOp := &domain.Operation{
		ID:             "op-exp",
		SiteID:         site.ID,
		IdempotencyKey: "user:u1\x1fexp-key",
		RequestHash:    "hash-2",
		Method:         "POST",
		Path:           "/agent/v1/test",
		Status:         domain.OperationStatusCompleted,
		ExpiresAt:      time.Now().UTC().Add(-time.Minute),
	}
	if _, _, err := st.Operations().Claim(ctx, expiredOp); err != nil {
		t.Fatalf("claim expired op: %v", err)
	}
	if _, err := st.Operations().GetActiveByKey(ctx, site.ID, expiredOp.IdempotencyKey, time.Time{}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for expired op in GetActiveByKey, got %v", err)
	}
	if _, err := st.Operations().GetActiveByAnyActorKey(ctx, site.ID, "exp-key", time.Time{}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for expired op in GetActiveByAnyActorKey, got %v", err)
	}
	if active, err := st.Operations().GetActiveByKey(ctx, site.ID, op.IdempotencyKey, time.Now().UTC()); err != nil || active.ID != op.ID {
		t.Fatalf("expected active op in GetActiveByKey, got %+v err=%v", active, err)
	}
	if activeAny, err := st.Operations().GetActiveByAnyActorKey(ctx, site.ID, "my-key", time.Now().UTC()); err != nil || activeAny.ID != op.ID {
		t.Fatalf("expected active op in GetActiveByAnyActorKey, got %+v err=%v", activeAny, err)
	}
}

func TestEntryStoreExpectedStatusesVersionConflictJSONNumberAndPreviewRevoke(t *testing.T) {
	ctx := context.Background()
	st := openTestSQLiteStore(t)
	site := seedOrgAndSite(t, st)
	now := time.Now().UTC().Truncate(time.Microsecond)

	pt := &schema.PostType{
		ID:           "pt-1",
		SiteID:       site.ID,
		Slug:         "item",
		SingularName: "Item",
		PluralName:   "Items",
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := st.PostTypes().Create(ctx, pt); err != nil {
		t.Fatalf("create pt: %v", err)
	}

	bigInt := json.Number("9007199254740993") // > 2^53 (cannot be represented exactly in float64)
	entry := &domain.Entry{
		ID:           "ent-1",
		SiteID:       site.ID,
		PostTypeID:   pt.ID,
		PostTypeSlug: pt.Slug,
		Locale:       "en",
		Slug:         "item-1",
		Status:       domain.EntryStatusDraft,
		Version:      1,
		DraftData:    map[string]any{"big": bigInt},
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := st.Entries().CreateAtomic(ctx, store.EntryWriteParams{Entry: entry}); err != nil {
		t.Fatalf("create entry: %v", err)
	}

	// Reload and verify json.Number precision is preserved!
	loaded, err := st.Entries().GetByID(ctx, site.ID, entry.ID)
	if err != nil {
		t.Fatalf("get entry: %v", err)
	}
	num, ok := loaded.DraftData["big"].(json.Number)
	if !ok || num.String() != "9007199254740993" {
		t.Fatalf("expected json.Number 9007199254740993, got %T %v", loaded.DraftData["big"], loaded.DraftData["big"])
	}

	// UpdateAtomic with mismatched ExpectedStatuses returns ErrInvalidStateTransition!
	entry.Version = 2
	err = st.Entries().UpdateAtomic(ctx, store.EntryWriteParams{
		Entry:            entry,
		ExpectedVersion:  1,
		ExpectedStatuses: []string{domain.EntryStatusPublished},
	})
	if !errors.Is(err, store.ErrInvalidStateTransition) {
		t.Fatalf("expected ErrInvalidStateTransition, got %v", err)
	}

	// DeletePermanentAtomic version mismatch wraps ErrVersionConflict!
	err = st.Entries().DeletePermanentAtomic(ctx, site.ID, entry.ID, 99, false, nil)
	if !errors.Is(err, store.ErrVersionConflict) || !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expected ErrVersionConflict + ErrConflict on DeletePermanentAtomic version mismatch, got %v", err)
	}

	// PreviewTokenStore.RevokeByEntry hides token from GetByHash
	tok := &domain.PreviewToken{
		ID:        "ptok-1",
		SiteID:    site.ID,
		EntryID:   entry.ID,
		TokenHash: "hash-abc",
		ExpiresAt: now.Add(time.Hour),
		CreatedAt: now,
	}
	if err := st.PreviewTokens().Create(ctx, tok); err != nil {
		t.Fatalf("create preview token: %v", err)
	}
	if _, err := st.PreviewTokens().GetByHash(ctx, "hash-abc"); err != nil {
		t.Fatalf("get active preview token: %v", err)
	}
	if revoked, err := st.PreviewTokens().RevokeByEntry(ctx, site.ID, entry.ID, now); err != nil || revoked != 1 {
		t.Fatalf("revoke preview token: revoked=%d err=%v", revoked, err)
	}
	if _, err := st.PreviewTokens().GetByHash(ctx, "hash-abc"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for revoked preview token, got %v", err)
	}
}

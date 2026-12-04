package sqlite_test

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func openMigratedSQLite(t *testing.T) (*sqlite.Store, *domain.Site, time.Time) {
	t.Helper()
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "outbox.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	org := &domain.Organization{
		ID: domain.NewID(), Slug: "org-outbox", Name: "Outbox Org",
		MFAPolicy: domain.MFAPolicyOptional, CreatedAt: now, UpdatedAt: now,
	}
	if err := st.Organizations().Create(ctx, org); err != nil {
		t.Fatalf("create org: %v", err)
	}
	site := &domain.Site{
		ID: domain.NewID(), OrganizationID: org.ID, Slug: "main", Name: "Main",
		Timezone: "UTC", DefaultLocale: "en", Locales: []string{"en"},
		SchemaVersion: 1, CreatedAt: now, UpdatedAt: now,
	}
	if err := st.Sites().Create(ctx, site); err != nil {
		t.Fatalf("create site: %v", err)
	}
	return st, site, now
}

func TestOutboxStateMachineClaimFencingReleaseAndPrune(t *testing.T) {
	// Verify domain transition table rejects terminal regressions.
	if domain.CanTransitionOutboxStatus(domain.OutboxStatusProcessed, domain.OutboxStatusFailed) {
		t.Fatal("processed -> failed must be rejected")
	}
	if domain.CanTransitionOutboxStatus(domain.OutboxStatusDeadLetter, domain.OutboxStatusPending) {
		t.Fatal("dead_letter -> pending must be rejected")
	}
	if !domain.CanTransitionOutboxStatus(domain.OutboxStatusPending, domain.OutboxStatusProcessing) ||
		!domain.CanTransitionOutboxStatus(domain.OutboxStatusProcessing, domain.OutboxStatusProcessed) ||
		!domain.CanTransitionOutboxStatus(domain.OutboxStatusProcessing, domain.OutboxStatusPending) {
		t.Fatal("expected valid outbox transitions to be allowed")
	}

	ctx := context.Background()
	st, site, now := openMigratedSQLite(t)

	ev := &domain.OutboxEvent{
		ID:            domain.NewID(),
		SiteID:        site.ID,
		EventType:     domain.EventEntryPublished,
		ResourceType:  "entry",
		ResourceID:    "e-1",
		Payload:       json.RawMessage(`{"ok":true}`),
		SurrogateKeys: []string{"entry:e-1"},
		Status:        domain.OutboxStatusPending,
		NextAttemptAt: now,
		CreatedAt:     now,
	}
	if err := st.Outbox().Create(ctx, ev); err != nil {
		t.Fatalf("create outbox event: %v", err)
	}

	// Claim atomically moves pending -> processing with lease_token.
	claimed, err := st.Outbox().ClaimDue(ctx, "worker-1", now, 30*time.Second, 10)
	if err != nil || len(claimed) != 1 {
		t.Fatalf("expected 1 claimed event, got %d err=%v", len(claimed), err)
	}
	if claimed[0].Status != domain.OutboxStatusProcessing || claimed[0].LeaseToken == "" || claimed[0].LeaseHolder != "worker-1" {
		t.Fatalf("unexpected claimed event: %+v", claimed[0])
	}

	// Second worker cannot claim unexpired processing row.
	claimed2, err := st.Outbox().ClaimDue(ctx, "worker-2", now.Add(10*time.Second), 30*time.Second, 10)
	if err != nil || len(claimed2) != 0 {
		t.Fatalf("expected 0 events while leased, got %d err=%v", len(claimed2), err)
	}

	// ReleaseLease restores pending without incrementing attempts.
	released, err := st.Outbox().ReleaseLease(ctx, ev.ID, claimed[0].LeaseToken, domain.OutboxStatusPending, now)
	if err != nil || !released {
		t.Fatalf("expected ReleaseLease to succeed, released=%v err=%v", released, err)
	}

	// Re-claim after release -> verify attempts still 0, then test expired reclaim fencing.
	claimed3, err := st.Outbox().ClaimDue(ctx, "worker-1", now.Add(1*time.Second), 30*time.Second, 10)
	if err != nil || len(claimed3) != 1 || claimed3[0].Attempts != 0 {
		t.Fatalf("expected re-claimed event with attempts=0, got %+v err=%v", claimed3, err)
	}
	staleToken := claimed3[0].LeaseToken

	// After lease expiry, worker-2 reclaims with a new fencing token.
	reclaimed, err := st.Outbox().ClaimDue(ctx, "worker-2", now.Add(40*time.Second), 30*time.Second, 10)
	if err != nil || len(reclaimed) != 1 || reclaimed[0].LeaseToken == staleToken {
		t.Fatalf("expected worker-2 reclaim with fresh token, got %+v err=%v", reclaimed, err)
	}

	// Stale worker-1 token MUST fail both MarkProcessedWithLease and MarkFailedWithLease.
	if ok, err := st.Outbox().MarkProcessedWithLease(ctx, ev.ID, staleToken, now.Add(41*time.Second)); err != nil || ok {
		t.Fatalf("expected stale token MarkProcessedWithLease rejected, ok=%v err=%v", ok, err)
	}
	if ok, err := st.Outbox().MarkFailedWithLease(ctx, ev.ID, staleToken, 1, now.Add(time.Minute), "stale", false, now.Add(41*time.Second)); err != nil || ok {
		t.Fatalf("expected stale token MarkFailedWithLease rejected, ok=%v err=%v", ok, err)
	}

	// Fresh worker-2 token marks processed cleanly and increments attempts.
	processedAt := now.Add(42 * time.Second)
	if ok, err := st.Outbox().MarkProcessedWithLease(ctx, ev.ID, reclaimed[0].LeaseToken, processedAt); err != nil || !ok {
		t.Fatalf("expected fresh token MarkProcessedWithLease to succeed, ok=%v err=%v", ok, err)
	}

	// Regression processed -> failed MUST be rejected with ErrConflict!
	if err := st.Outbox().MarkFailed(ctx, ev.ID, 2, now.Add(time.Hour), "regression", false); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expected ErrConflict on processed -> failed regression, got %v", err)
	}

	// PruneCompleted deletes aged processed rows.
	if pruned, err := st.Outbox().PruneCompleted(ctx, processedAt.Add(-time.Second), 100); err != nil || pruned != 0 {
		t.Fatalf("expected 0 pruned before cutoff, got %d err=%v", pruned, err)
	}
	if pruned, err := st.Outbox().PruneCompleted(ctx, processedAt.Add(time.Second), 100); err != nil || pruned != 1 {
		t.Fatalf("expected 1 pruned after cutoff, got %d err=%v", pruned, err)
	}
}

func TestWebhookDeliveryStateMachineReplayVersionCASAndPrune(t *testing.T) {
	if domain.CanTransitionWebhookDeliveryStatus(domain.WebhookDeliveryStatusDelivered, domain.WebhookDeliveryStatusPending) {
		t.Fatal("delivered -> pending must be rejected")
	}
	if !domain.CanTransitionWebhookDeliveryStatus(domain.WebhookDeliveryStatusDeadLetter, domain.WebhookDeliveryStatusPending) {
		t.Fatal("dead_letter -> pending replay must be allowed")
	}

	ctx := context.Background()
	st, site, now := openMigratedSQLite(t)

	wh := &domain.Webhook{
		ID: domain.NewID(), SiteID: site.ID, Name: "Hook", URL: "https://old.example.com/hook",
		SecretEncrypted: "enc", Events: []string{"*"}, Enabled: true, Version: 1,
		CreatedAt: now, UpdatedAt: now,
	}
	if err := st.Webhooks().Create(ctx, wh); err != nil {
		t.Fatalf("create webhook: %v", err)
	}

	// Optimistic version CAS prevents lost updates.
	whCopy1, _ := st.Webhooks().GetByID(ctx, site.ID, wh.ID)
	whCopy2, _ := st.Webhooks().GetByID(ctx, site.ID, wh.ID)
	whCopy1.URL = "https://new.example.com/hook"
	whCopy1.UpdatedAt = now.Add(time.Second)
	if err := st.Webhooks().UpdateWithVersion(ctx, whCopy1, whCopy1.Version); err != nil {
		t.Fatalf("first UpdateWithVersion: %v", err)
	}
	if whCopy1.Version != 2 {
		t.Fatalf("expected version 2, got %d", whCopy1.Version)
	}
	whCopy2.Name = "Stale Overwrite"
	whCopy2.UpdatedAt = now.Add(2 * time.Second)
	if err := st.Webhooks().UpdateWithVersion(ctx, whCopy2, whCopy2.Version); !errors.Is(err, store.ErrVersionConflict) {
		t.Fatalf("expected ErrVersionConflict on stale webhook update, got %v", err)
	}

	// CreateDeliveryIfNew accurately distinguishes first insert vs duplicate.
	d1 := &domain.WebhookDelivery{
		ID: domain.NewID(), WebhookID: wh.ID, OutboxEventID: "ob-1",
		EventType: domain.EventEntryPublished, RequestURL: "https://old.example.com/hook",
		Payload: json.RawMessage(`{}`), Status: domain.WebhookDeliveryStatusPending,
		MaxAttempts: 5, NextAttemptAt: now, CreatedAt: now, UpdatedAt: now,
	}
	created, err := st.Webhooks().CreateDeliveryIfNew(ctx, d1)
	if err != nil || !created {
		t.Fatalf("expected created=true on first insert, got created=%v err=%v", created, err)
	}
	dDup := *d1
	dDup.ID = domain.NewID()
	createdDup, err := st.Webhooks().CreateDeliveryIfNew(ctx, &dDup)
	if err != nil || createdDup {
		t.Fatalf("expected created=false on duplicate insert, got created=%v err=%v", createdDup, err)
	}

	// Claim -> ReleaseDeliveryLease does not burn attempts.
	claimed, err := st.Webhooks().ClaimDueDeliveries(ctx, now, 30*time.Second, 10)
	if err != nil || len(claimed) != 1 || claimed[0].Status != domain.WebhookDeliveryStatusInFlight {
		t.Fatalf("expected 1 in_flight delivery, got %+v err=%v", claimed, err)
	}
	if ok, err := st.Webhooks().ReleaseDeliveryLease(ctx, d1.ID, claimed[0].LeaseToken, domain.WebhookDeliveryStatusPending, now, now.Add(time.Second)); err != nil || !ok {
		t.Fatalf("expected ReleaseDeliveryLease to succeed, ok=%v err=%v", ok, err)
	}

	// Re-claim -> CompleteDeliveryWithLease as dead_letter -> ReplayDeliveryAtomic checks enabled & syncs URL!
	claimed2, err := st.Webhooks().ClaimDueDeliveries(ctx, now.Add(2*time.Second), 30*time.Second, 10)
	if err != nil || len(claimed2) != 1 || claimed2[0].Attempts != 0 {
		t.Fatalf("expected re-claimed delivery with attempts=0, got %+v err=%v", claimed2, err)
	}
	dlq := claimed2[0]
	dlq.Status = domain.WebhookDeliveryStatusDeadLetter
	dlq.Attempts = 5
	dlq.LastError = "HTTP 500"
	dlq.UpdatedAt = now.Add(3 * time.Second)
	if ok, err := st.Webhooks().CompleteDeliveryWithLease(ctx, &dlq, dlq.LeaseToken); err != nil || !ok {
		t.Fatalf("complete as dead_letter: ok=%v err=%v", ok, err)
	}

	// Disable webhook -> ReplayDeliveryAtomic rejects with ErrWebhookDisabled!
	whCopy1.Enabled = false
	whCopy1.UpdatedAt = now.Add(4 * time.Second)
	if err := st.Webhooks().UpdateWithVersion(ctx, whCopy1, whCopy1.Version); err != nil {
		t.Fatalf("disable webhook: %v", err)
	}
	if _, err := st.Webhooks().ReplayDeliveryAtomic(ctx, site.ID, wh.ID, d1.ID, now.Add(5*time.Second)); !errors.Is(err, store.ErrWebhookDisabled) {
		t.Fatalf("expected ErrWebhookDisabled on replay of disabled webhook, got %v", err)
	}

	// Re-enable webhook -> ReplayDeliveryAtomic succeeds and updates RequestURL to latest webhook URL!
	whCopy1.Enabled = true
	whCopy1.UpdatedAt = now.Add(6 * time.Second)
	if err := st.Webhooks().UpdateWithVersion(ctx, whCopy1, whCopy1.Version); err != nil {
		t.Fatalf("enable webhook: %v", err)
	}
	replayed, err := st.Webhooks().ReplayDeliveryAtomic(ctx, site.ID, wh.ID, d1.ID, now.Add(7*time.Second))
	if err != nil {
		t.Fatalf("replay enabled delivery: %v", err)
	}
	if replayed.Status != domain.WebhookDeliveryStatusPending || replayed.Attempts != 0 || replayed.RequestURL != "https://new.example.com/hook" {
		t.Fatalf("unexpected replayed delivery: %+v", replayed)
	}

	// Claim and complete as delivered -> regression delivered -> pending MUST be rejected!
	claimed3, err := st.Webhooks().ClaimDueDeliveries(ctx, now.Add(8*time.Second), 30*time.Second, 10)
	if err != nil || len(claimed3) != 1 {
		t.Fatalf("claim replayed delivery: %+v err=%v", claimed3, err)
	}
	deliv := claimed3[0]
	deliv.Status = domain.WebhookDeliveryStatusDelivered
	deliv.HTTPStatus = 200
	deliv.Attempts = 1
	deliveredAt := now.Add(9 * time.Second)
	deliv.DeliveredAt = &deliveredAt
	deliv.UpdatedAt = deliveredAt
	if ok, err := st.Webhooks().CompleteDeliveryWithLease(ctx, &deliv, deliv.LeaseToken); err != nil || !ok {
		t.Fatalf("complete delivered: ok=%v err=%v", ok, err)
	}

	if _, err := st.Webhooks().ReplayDeliveryAtomic(ctx, site.ID, wh.ID, d1.ID, now.Add(10*time.Second)); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expected ErrConflict replaying delivered delivery, got %v", err)
	}
	reg := deliv
	reg.Status = domain.WebhookDeliveryStatusPending
	if err := st.Webhooks().UpdateDelivery(ctx, &reg); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("expected ErrConflict on delivered -> pending UpdateDelivery regression, got %v", err)
	}

	// PruneDeliveries deletes aged delivered deliveries.
	if pruned, err := st.Webhooks().PruneDeliveries(ctx, deliveredAt.Add(time.Second), 100); err != nil || pruned != 1 {
		t.Fatalf("expected 1 pruned delivery, got %d err=%v", pruned, err)
	}
}

func TestLeaseStoreStrictRenewRejectsExpiryTheftAndDeletion(t *testing.T) {
	ctx := context.Background()
	st, _, now := openMigratedSQLite(t)

	leaseName := "worker:test_strict_renew"
	ok, err := st.Leases().Acquire(ctx, leaseName, "holder-a", now, 30*time.Second)
	if err != nil || !ok {
		t.Fatalf("acquire holder-a: ok=%v err=%v", ok, err)
	}

	// Valid renewal before expiry succeeds.
	ok, err = st.Leases().Renew(ctx, leaseName, "holder-a", now.Add(10*time.Second), 30*time.Second)
	if err != nil || !ok {
		t.Fatalf("expected holder-a renew before expiry to succeed, ok=%v err=%v", ok, err)
	}

	// Wrong holder cannot renew.
	ok, err = st.Leases().Renew(ctx, leaseName, "holder-b", now.Add(15*time.Second), 30*time.Second)
	if err != nil || ok {
		t.Fatalf("expected holder-b renew to fail, ok=%v err=%v", ok, err)
	}

	// Renewal AFTER expiry (now+40s == expires_at) MUST fail instead of silently re-acquiring!
	ok, err = st.Leases().Renew(ctx, leaseName, "holder-a", now.Add(40*time.Second), 30*time.Second)
	if err != nil || ok {
		t.Fatalf("expected holder-a renew at/after expiry to fail, ok=%v err=%v", ok, err)
	}
	ok, err = st.Leases().Renew(ctx, leaseName, "holder-a", now.Add(45*time.Second), 30*time.Second)
	if err != nil || ok {
		t.Fatalf("expected holder-a renew after expiry to fail, ok=%v err=%v", ok, err)
	}

	// Holder-b takes over after expiry; holder-a cannot renew stolen lease.
	ok, err = st.Leases().Acquire(ctx, leaseName, "holder-b", now.Add(45*time.Second), 30*time.Second)
	if err != nil || !ok {
		t.Fatalf("expected holder-b takeover after expiry, ok=%v err=%v", ok, err)
	}
	ok, err = st.Leases().Renew(ctx, leaseName, "holder-a", now.Add(46*time.Second), 30*time.Second)
	if err != nil || ok {
		t.Fatalf("expected holder-a renew after theft to fail, ok=%v err=%v", ok, err)
	}

	// After release, Renew MUST NOT re-insert the deleted lease.
	if err := st.Leases().Release(ctx, leaseName, "holder-b"); err != nil {
		t.Fatalf("release holder-b: %v", err)
	}
	ok, err = st.Leases().Renew(ctx, leaseName, "holder-b", now.Add(47*time.Second), 30*time.Second)
	if err != nil || ok {
		t.Fatalf("expected holder-b renew after release to fail, ok=%v err=%v", ok, err)
	}
}

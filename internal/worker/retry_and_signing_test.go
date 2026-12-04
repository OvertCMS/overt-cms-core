package worker_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
	"github.com/OvertCMS/overt-cms-core/internal/worker"
)

type faultStore struct {
	store.Store
	wh *faultWebhookStore
}

func (f *faultStore) Webhooks() store.WebhookStore { return f.wh }

type faultWebhookStore struct {
	store.WebhookStore
	failGetByIDAnySite atomic.Bool
	failCreateDelivery atomic.Bool
	updateMu           sync.Mutex
	updateCalled       int
	updateCtxHadErr    bool
	lastUpdated        *domain.WebhookDelivery
}

func (f *faultWebhookStore) GetByIDAnySite(ctx context.Context, id string) (*domain.Webhook, error) {
	if f.failGetByIDAnySite.Load() {
		return nil, errors.New("simulated transient database connection reset")
	}
	return f.WebhookStore.GetByIDAnySite(ctx, id)
}

func (f *faultWebhookStore) CreateDelivery(ctx context.Context, d *domain.WebhookDelivery) error {
	if f.failCreateDelivery.Load() {
		return errors.New("simulated transient insert error")
	}
	return f.WebhookStore.CreateDelivery(ctx, d)
}

func (f *faultWebhookStore) CreateDeliveryIfNew(ctx context.Context, d *domain.WebhookDelivery) (bool, error) {
	if f.failCreateDelivery.Load() {
		return false, errors.New("simulated transient insert error")
	}
	return f.WebhookStore.CreateDeliveryIfNew(ctx, d)
}

func (f *faultWebhookStore) UpdateDelivery(ctx context.Context, d *domain.WebhookDelivery) error {
	f.updateMu.Lock()
	f.updateCalled++
	f.updateCtxHadErr = ctx.Err() != nil
	cp := *d
	f.lastUpdated = &cp
	f.updateMu.Unlock()
	return f.WebhookStore.UpdateDelivery(ctx, d)
}

func (f *faultWebhookStore) UpdateDeliveryIfMatch(ctx context.Context, d *domain.WebhookDelivery, expectedStatus string, expectedAttempts int) (bool, error) {
	f.updateMu.Lock()
	f.updateCalled++
	f.updateCtxHadErr = ctx.Err() != nil
	cp := *d
	f.lastUpdated = &cp
	f.updateMu.Unlock()
	return f.WebhookStore.UpdateDeliveryIfMatch(ctx, d, expectedStatus, expectedAttempts)
}

func (f *faultWebhookStore) CompleteDeliveryWithLease(ctx context.Context, d *domain.WebhookDelivery, leaseToken string) (bool, error) {
	f.updateMu.Lock()
	f.updateCalled++
	f.updateCtxHadErr = ctx.Err() != nil
	cp := *d
	f.lastUpdated = &cp
	f.updateMu.Unlock()
	return f.WebhookStore.CompleteDeliveryWithLease(ctx, d, leaseToken)
}

func (f *faultWebhookStore) ReleaseDeliveryLease(ctx context.Context, id, leaseToken, fallbackStatus string, nextAttemptAt, now time.Time) (bool, error) {
	f.updateMu.Lock()
	f.updateCalled++
	f.updateCtxHadErr = ctx.Err() != nil
	f.lastUpdated = &domain.WebhookDelivery{ID: id, Status: fallbackStatus}
	f.updateMu.Unlock()
	return f.WebhookStore.ReleaseDeliveryLease(ctx, id, leaseToken, fallbackStatus, nextAttemptAt, now)
}

func setupFaultWorkerEnv(t *testing.T) (*core.Engine, *worker.Worker, *faultWebhookStore, *time.Time) {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "worker-r2.db")
	rawStore, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = rawStore.Close() })
	if err := rawStore.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	fwh := &faultWebhookStore{WebhookStore: rawStore.Webhooks()}
	fst := &faultStore{Store: rawStore, wh: fwh}

	cfg := config.Default()
	cfg.DBDSN = dbPath
	cfg.MediaLocalDir = filepath.Join(tmp, "media")
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"
	cfg.WebhookAllowPrivateIPs = true

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	eng := core.NewEngine(fst, cfg, logger)
	now := time.Date(2026, 7, 1, 10, 0, 0, 0, time.UTC)
	eng.SetClock(func() time.Time { return now })
	t.Cleanup(func() { _ = eng.Close() })

	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap default site: %v", err)
	}
	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "posts",
		SingularName: "Post",
		PluralName:   "Posts",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
		},
	}); err != nil {
		t.Fatalf("create posts: %v", err)
	}

	w := worker.New(eng, cfg, logger)
	return eng, w, fwh, &now
}

func TestWorkerTransientDBErrorDoesNotDeadLetterAndOutboxRetriesOnEnqueueFailure(t *testing.T) {
	ctx := context.Background()
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	var srvCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srvCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	eng, w, fwh, now := setupFaultWorkerEnv(t)
	// Drain bootstrap outbox events.
	w.RunOnce(ctx)

	whRes, err := eng.CreateWebhook(ctx, "default", actor, core.CreateWebhookInput{
		Name:   "Resilient Hook",
		URL:    srv.URL,
		Events: []string{domain.EventEntryPublished},
	})
	if err != nil {
		t.Fatalf("create webhook: %v", err)
	}

	// 1. Outbox CreateDelivery failure MUST call MarkFailed (NOT MarkProcessed) so event retries!
	fwh.failCreateDelivery.Store(true)
	if _, err := eng.CreateEntry(ctx, "default", "posts", actor, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"title": "Retry Outbox", "slug": "retry-outbox"},
	}); err != nil {
		t.Fatalf("create published entry: %v", err)
	}

	stats1 := w.RunOnce(ctx)
	if stats1.OutboxProcessed != 0 || stats1.WebhooksEnqueued != 0 {
		t.Fatalf("expected outbox NOT marked processed when CreateDelivery fails, got %+v", stats1)
	}

	// Clear CreateDelivery fault and advance clock past retry backoff (15s) -> outbox retries and enqueues delivery!
	fwh.failCreateDelivery.Store(false)
	// Simultaneously inject transient GetByIDAnySite failure so webhook delivery does NOT dead-letter!
	fwh.failGetByIDAnySite.Store(true)
	*now = now.Add(30 * time.Second)
	stats2 := w.RunOnce(ctx)
	if stats2.OutboxProcessed != 1 || stats2.WebhooksEnqueued != 1 {
		t.Fatalf("expected outbox retry to succeed and enqueue 1 delivery, got %+v", stats2)
	}
	if stats2.WebhooksDeadLettered != 0 {
		t.Fatalf("transient GetByIDAnySite error MUST NOT dead-letter delivery, got %+v", stats2)
	}
	dels, err := eng.ListWebhookDeliveries(ctx, "default", whRes.Webhook.ID, "", 10, "")
	if err != nil || len(dels.Deliveries) != 1 || dels.Deliveries[0].Status != domain.WebhookDeliveryStatusPending {
		t.Fatalf("expected delivery to remain pending after transient lookup error, got %+v err=%v", dels, err)
	}

	// Clear transient GetByIDAnySite fault -> next tick delivers cleanly!
	fwh.failGetByIDAnySite.Store(false)
	stats3 := w.RunOnce(ctx)
	if stats3.WebhooksDelivered != 1 || srvCalls.Load() != 1 {
		t.Fatalf("expected delivery to succeed once transient DB fault clears, got stats=%+v calls=%d", stats3, srvCalls.Load())
	}
}

func TestWorkerExpiredJobCtxStillPersistsDeliveryOutcome(t *testing.T) {
	ctx := context.Background()
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	// Webhook target cancels runCtx right as it sends 200 OK, simulating jobCtx expiring mid-flight!
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		cancelRun()
	}))
	defer srv.Close()

	eng, w, fwh, _ := setupFaultWorkerEnv(t)
	w.RunOnce(ctx)

	whRes, err := eng.CreateWebhook(ctx, "default", actor, core.CreateWebhookInput{
		Name:   "Detached Save Hook",
		URL:    srv.URL,
		Events: []string{domain.EventEntryPublished},
	})
	if err != nil {
		t.Fatalf("create webhook: %v", err)
	}
	if _, err := eng.CreateEntry(ctx, "default", "posts", actor, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"title": "Detached Persist", "slug": "detached-persist"},
	}); err != nil {
		t.Fatalf("create entry: %v", err)
	}

	// Run with runCtx which will be canceled during the webhook HTTP call.
	w.RunOnce(runCtx)

	fwh.updateMu.Lock()
	called := fwh.updateCalled
	hadErr := fwh.updateCtxHadErr
	last := fwh.lastUpdated
	fwh.updateMu.Unlock()

	if called == 0 || last == nil {
		t.Fatalf("expected UpdateDelivery to be called even when jobCtx expires during HTTP call")
	}
	if hadErr {
		t.Fatalf("expected UpdateDelivery to use a detached non-canceled context")
	}
	// Verify DB actually persisted the outcome cleanly (never stranded in in_flight):
	// either delivered with attempts=1 (if 200 OK arrived before cancel) or released back to pending
	// with attempts=0 (if cancel aborted the HTTP call, preserving attempts without burning retries).
	dels, err := eng.ListWebhookDeliveries(ctx, "default", whRes.Webhook.ID, "", 10, "")
	if err != nil || len(dels.Deliveries) != 1 {
		t.Fatalf("expected 1 delivery in DB, got %+v err=%v", dels, err)
	}
	got := dels.Deliveries[0]
	deliveredOK := got.Status == domain.WebhookDeliveryStatusDelivered && got.Attempts == 1 && got.LeaseToken == ""
	releasedOK := got.Status == domain.WebhookDeliveryStatusPending && got.Attempts == 0 && got.LeaseToken == ""
	if !deliveredOK && !releasedOK {
		t.Fatalf("expected delivery persisted as delivered(attempts=1) or cleanly released pending(attempts=0), got %+v", got)
	}
}

func TestVerifyWebhookSignatureStrictTimestampAndTolerance(t *testing.T) {
	secret := "whsec_strict_test"
	payload := []byte(`{"event":"entry.published"}`)
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)

	validTS := "1782907200" // 2026-07-01T12:00:00Z
	sig := worker.ComputeWebhookSignature(secret, validTS, payload)
	if !worker.VerifyWebhookSignature(secret, validTS, payload, sig) {
		t.Fatal("expected valid ASCII digit timestamp to verify")
	}

	// Dotted timestamp (delimiter smuggling attack!) MUST be rejected even if signature matches ComputeWebhookSignature!
	for _, badTS := range []string{"1782907200.123", "1782907200.extra", "-1782907200", "+1782907200", "abc", "", "1782907200 1"} {
		badSig := worker.ComputeWebhookSignature(secret, badTS, payload)
		if worker.VerifyWebhookSignature(secret, badTS, payload, badSig) {
			t.Fatalf("expected VerifyWebhookSignature to reject malformed timestamp %q", badTS)
		}
		if worker.VerifyWebhookSignatureWithTolerance(secret, badTS, payload, badSig, now, 5*time.Minute) {
			t.Fatalf("expected VerifyWebhookSignatureWithTolerance to reject malformed timestamp %q", badTS)
		}
	}

	// Tolerance checks
	if !worker.VerifyWebhookSignatureWithTolerance(secret, validTS, payload, sig, now.Add(4*time.Minute), 5*time.Minute) {
		t.Fatal("expected timestamp within 5m tolerance to pass")
	}
	if worker.VerifyWebhookSignatureWithTolerance(secret, validTS, payload, sig, now.Add(6*time.Minute), 5*time.Minute) {
		t.Fatal("expected timestamp older than 5m tolerance to be rejected")
	}
	if worker.VerifyWebhookSignatureWithTolerance(secret, validTS, payload, sig, now.Add(-6*time.Minute), 5*time.Minute) {
		t.Fatal("expected future timestamp beyond 5m tolerance to be rejected")
	}
}

func TestWebhookSecretKeyRotationReencryptAndRetryableDecryptFailure(t *testing.T) {
	ctx := context.Background()
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "worker-rotation.db")
	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	var (
		mu      sync.Mutex
		gotSigs []string
		gotTSs  []string
		gotBody [][]byte
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotSigs = append(gotSigs, r.Header.Get("X-OvertCMS-Signature"))
		gotTSs = append(gotTSs, r.Header.Get("X-OvertCMS-Timestamp"))
		gotBody = append(gotBody, body)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	keyA := "key-a-secret-0123456789abcdef0123456789"
	keyB := "key-b-secret-fedcba9876543210fedcba9876"
	keyC := "key-c-secret-11112222333344445555666677"

	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	makeCfg := func(primary, prev string) config.Config {
		cfg := config.Default()
		cfg.DBDSN = dbPath
		cfg.MediaLocalDir = filepath.Join(tmp, "media")
		cfg.SecretKey = primary
		cfg.PreviousSecretKey = prev
		cfg.WebhookAllowPrivateIPs = true
		return cfg
	}

	// 1. Create site, post type, and webhook encrypted with Key A.
	cfgA := makeCfg(keyA, "")
	engA := core.NewEngine(st, cfgA, logger)
	engA.SetClock(func() time.Time { return now })
	t.Cleanup(func() { _ = engA.Close() })
	if _, _, err := engA.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if _, err := engA.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "posts",
		SingularName: "Post",
		PluralName:   "Posts",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
		},
	}); err != nil {
		t.Fatalf("create posts: %v", err)
	}
	whRes, err := engA.CreateWebhook(ctx, "default", actor, core.CreateWebhookInput{
		Name:   "Rotated Hook",
		URL:    srv.URL,
		Events: []string{domain.EventEntryPublished},
	})
	if err != nil {
		t.Fatalf("create webhook: %v", err)
	}
	// Drain bootstrap outbox events.
	worker.New(engA, cfgA, logger).RunOnce(ctx)

	// 2. Rotate Engine to Key B with PreviousSecretKey = Key A -> webhook delivery succeeds!
	cfgB := makeCfg(keyB, keyA)
	engB := core.NewEngine(st, cfgB, logger)
	engB.SetClock(func() time.Time { return now })
	t.Cleanup(func() { _ = engB.Close() })
	workerB := worker.New(engB, cfgB, logger)

	if _, err := engB.CreateEntry(ctx, "default", "posts", actor, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"title": "Rotated Delivery 1", "slug": "rotated-1"},
	}); err != nil {
		t.Fatalf("create entry 1: %v", err)
	}
	statsB := workerB.RunOnce(ctx)
	if statsB.WebhooksDelivered != 1 {
		t.Fatalf("expected delivery to succeed during Key A -> Key B rotation, got %+v", statsB)
	}
	mu.Lock()
	if len(gotSigs) != 1 || !worker.VerifyWebhookSignature(whRes.SigningSecret, gotTSs[0], gotBody[0], gotSigs[0]) {
		mu.Unlock()
		t.Fatalf("expected valid HMAC signature matching original signing secret after key rotation")
	}
	mu.Unlock()

	// 3. Secret was transparently re-encrypted under Key B: a Key-B-ONLY engine delivers cleanly!
	cfgBOnly := makeCfg(keyB, "")
	engBOnly := core.NewEngine(st, cfgBOnly, logger)
	engBOnly.SetClock(func() time.Time { return now })
	t.Cleanup(func() { _ = engBOnly.Close() })
	workerBOnly := worker.New(engBOnly, cfgBOnly, logger)

	if _, err := engBOnly.CreateEntry(ctx, "default", "posts", actor, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"title": "Re-encrypted Delivery 2", "slug": "rotated-2"},
	}); err != nil {
		t.Fatalf("create entry 2: %v", err)
	}
	statsBOnly := workerBOnly.RunOnce(ctx)
	if statsBOnly.WebhooksDelivered != 1 {
		t.Fatalf("expected transparently re-encrypted webhook to succeed on Key-B-only engine, got %+v", statsBOnly)
	}

	// 4. Unmatched key (Key C with no PreviousSecretKey) -> decrypt failure MUST be retryable (failed, NOT immediate dead_letter)!
	cfgC := makeCfg(keyC, "")
	engC := core.NewEngine(st, cfgC, logger)
	engC.SetClock(func() time.Time { return now })
	t.Cleanup(func() { _ = engC.Close() })
	workerC := worker.New(engC, cfgC, logger)

	if _, err := engC.CreateEntry(ctx, "default", "posts", actor, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"title": "Retryable Decrypt Fail", "slug": "decrypt-retry"},
	}); err != nil {
		t.Fatalf("create entry 3: %v", err)
	}
	statsC1 := workerC.RunOnce(ctx)
	if statsC1.WebhooksFailed != 1 || statsC1.WebhooksDeadLettered != 0 {
		t.Fatalf("expected first decrypt failure to be retryable (WebhooksFailed=1, WebhooksDeadLettered=0), got %+v", statsC1)
	}
	dels, err := engC.ListWebhookDeliveries(ctx, "default", whRes.Webhook.ID, domain.WebhookDeliveryStatusFailed, 10, "")
	if err != nil || len(dels.Deliveries) != 1 || dels.Deliveries[0].Attempts != 1 {
		t.Fatalf("expected 1 failed retryable delivery with attempts=1, got %+v err=%v", dels, err)
	}
}

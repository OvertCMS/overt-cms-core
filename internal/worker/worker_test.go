package worker_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
	"github.com/OvertCMS/overt-cms-core/internal/worker"
)

func setupWorkerEnv(t *testing.T, allowPrivate bool, cdnURL, cdnSecret string) (*core.Engine, *worker.Worker, *time.Time) {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	st, err := sqlite.Open(ctx, filepath.Join(tmp, "worker.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	cfg := config.Default()
	cfg.SetupToken = "test-only-owner-setup-token-0123456789"
	cfg.DBDSN = filepath.Join(tmp, "worker.db")
	cfg.MediaLocalDir = filepath.Join(tmp, "media")
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"
	cfg.WebhookAllowPrivateIPs = allowPrivate
	cfg.CDNPurgeWebhookURL = cdnURL
	cfg.CDNPurgeSecret = cdnSecret

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	engine := core.NewEngine(st, cfg, logger)
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	engine.SetClock(func() time.Time { return now })
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap default site: %v", err)
	}
	if _, err := engine.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "posts",
		SingularName: "Post",
		PluralName:   "Posts",
		URLTemplate:  "/posts/{slug}",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
		},
	}); err != nil {
		t.Fatalf("create posts type: %v", err)
	}

	w := worker.New(engine, cfg, logger)
	return engine, w, &now
}

func TestWorkerSchedulerHMACWebhookCDNPurgeAndDLQ(t *testing.T) {
	ctx := context.Background()
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	var (
		mu             sync.Mutex
		webhookCalls   int
		webhookBody    []byte
		webhookSig     string
		webhookTS      string
		webhookEvent   string
		cdnPurgeKeys   []string
		cdnSig         string
		failTargetMode bool
	)

	whServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if failTargetMode {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		webhookCalls++
		webhookBody = body
		webhookSig = r.Header.Get("X-OvertCMS-Signature")
		webhookTS = r.Header.Get("X-OvertCMS-Timestamp")
		webhookEvent = r.Header.Get("X-OvertCMS-Event")
		w.WriteHeader(http.StatusOK)
	}))
	defer whServer.Close()

	cdnSecret := "cdn-purge-secret-xyz"
	cdnServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var p struct {
			SurrogateKeys []string `json:"surrogateKeys"`
		}
		_ = json.Unmarshal(body, &p)
		mu.Lock()
		cdnPurgeKeys = p.SurrogateKeys
		cdnSig = r.Header.Get("X-OvertCMS-Signature")
		mu.Unlock()
		if !worker.VerifyWebhookSignature(cdnSecret, r.Header.Get("X-OvertCMS-Timestamp"), body, r.Header.Get("X-OvertCMS-Signature")) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer cdnServer.Close()

	engine, w, now := setupWorkerEnv(t, true, cdnServer.URL, cdnSecret)

	// Drain initial schema.updated outbox event before registering webhook.
	w.RunOnce(ctx)

	whRes, err := engine.CreateWebhook(ctx, "default", actor, core.CreateWebhookInput{
		Name:   "Publish Hook",
		URL:    whServer.URL,
		Events: []string{domain.EventEntryPublished, domain.EventEntryUnpublished},
	})
	if err != nil {
		t.Fatalf("create webhook: %v", err)
	}

	// 1. Schedule entry for T+5m with unpublishAt T+15m.
	schedAt := now.Add(5 * time.Minute)
	unpubAt := now.Add(15 * time.Minute)
	created, err := engine.CreateEntry(ctx, "default", "posts", actor, core.CreateEntryInput{
		Status:      domain.EntryStatusScheduled,
		ScheduledAt: &schedAt,
		UnpublishAt: &unpubAt,
		Data:        map[string]any{"title": "Scheduled Launch", "slug": "scheduled-launch"},
	})
	if err != nil {
		t.Fatalf("create scheduled entry: %v", err)
	}

	// At T+0, not due yet.
	stats := w.RunOnce(ctx)
	if stats.ScheduledPublished != 0 {
		t.Fatalf("expected 0 published at T+0, got %+v", stats)
	}

	// Advance clock to T+6m -> auto-publishes + fires CDN purge + delivers HMAC webhook!
	*now = now.Add(6 * time.Minute)
	stats = w.RunOnce(ctx)
	if stats.ScheduledPublished != 1 || stats.WebhooksDelivered != 1 || stats.CDNPurgesSent < 1 {
		t.Fatalf("unexpected publish tick stats: %+v", stats)
	}

	reloaded, err := engine.GetEntry(ctx, "default", "posts", created.Entry.ID, "")
	if err != nil || reloaded.Status != domain.EntryStatusPublished {
		t.Fatalf("expected entry published, got %+v err=%v", reloaded, err)
	}

	mu.Lock()
	gotCalls := webhookCalls
	gotBody := append([]byte(nil), webhookBody...)
	gotSig := webhookSig
	gotTS := webhookTS
	gotEvent := webhookEvent
	gotCDNKeys := append([]string(nil), cdnPurgeKeys...)
	gotCDNSig := cdnSig
	mu.Unlock()

	if gotCalls != 1 || gotEvent != domain.EventEntryPublished {
		t.Fatalf("expected 1 entry.published webhook call, got calls=%d event=%q", gotCalls, gotEvent)
	}
	if !worker.VerifyWebhookSignature(whRes.SigningSecret, gotTS, gotBody, gotSig) {
		t.Fatalf("invalid webhook HMAC signature: %q (ts=%q)", gotSig, gotTS)
	}
	// Timestamp tampering must invalidate the signature.
	if worker.VerifyWebhookSignature(whRes.SigningSecret, "9999999999", gotBody, gotSig) {
		t.Fatal("expected webhook HMAC verification to reject mismatched timestamp")
	}
	if len(gotCDNKeys) == 0 || gotCDNSig == "" {
		t.Fatalf("expected CDN purge keys and signature, got keys=%v sig=%q", gotCDNKeys, gotCDNSig)
	}

	// 2. Advance clock to T+20m -> auto-unpublishes at unpublish_at!
	*now = now.Add(14 * time.Minute)
	stats = w.RunOnce(ctx)
	if stats.ScheduledUnpublished != 1 {
		t.Fatalf("expected 1 unpublished entry at T+20m, got %+v", stats)
	}
	reloaded, err = engine.GetEntry(ctx, "default", "posts", created.Entry.ID, "")
	if err != nil || reloaded.Status != domain.EntryStatusDraft {
		t.Fatalf("expected entry auto-unpublished to draft, got %+v err=%v", reloaded, err)
	}

	// 3. Test Retry + DLQ transition + Admin Replay!
	mu.Lock()
	failTargetMode = true
	mu.Unlock()

	_, err = engine.PublishEntry(ctx, "default", "posts", created.Entry.ID, actor, core.PublishEntryInput{
		ExpectedVersion: reloaded.Version,
	})
	if err != nil {
		t.Fatalf("republish entry: %v", err)
	}

	// Run 5 ticks advancing clock past retry backoff each time -> transitions to dead_letter!
	for attempt := 0; attempt < 5; attempt++ {
		w.RunOnce(ctx)
		*now = now.Add(35 * time.Minute)
	}

	dels, err := engine.ListWebhookDeliveries(ctx, "default", whRes.Webhook.ID, domain.WebhookDeliveryStatusDeadLetter, 10, "")
	if err != nil || len(dels.Deliveries) != 1 {
		t.Fatalf("expected 1 dead_letter delivery, got %+v err=%v", dels, err)
	}
	dlqID := dels.Deliveries[0].ID

	// Fix target and replay DLQ delivery -> succeeds!
	mu.Lock()
	failTargetMode = false
	mu.Unlock()
	if _, err := engine.ReplayWebhookDelivery(ctx, "default", whRes.Webhook.ID, dlqID, actor); err != nil {
		t.Fatalf("replay dlq delivery: %v", err)
	}
	stats = w.RunOnce(ctx)
	if stats.WebhooksDelivered != 1 {
		t.Fatalf("expected replayed delivery to succeed, got %+v", stats)
	}
}

func TestWorkerSSRFBlocksPrivateWebhookByDefault(t *testing.T) {
	ctx := context.Background()
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// allowPrivate = false (strict production default!)
	engine, w, now := setupWorkerEnv(t, false, "", "")
	w.RunOnce(ctx)

	// 1. Creation-time SSRF guard must reject loopback URLs immediately.
	if _, err := engine.CreateWebhook(ctx, "default", actor, core.CreateWebhookInput{
		Name:   "Loopback Attack Hook",
		URL:    srv.URL,
		Events: []string{"*"},
	}); err == nil {
		t.Fatal("expected CreateWebhook to reject loopback URL when WebhookAllowPrivateIPs=false")
	}

	// 2. Delivery-time SSRF guard must ALSO block any pre-existing/DNS-rebound loopback target
	//  and redact the resolved IP address from the stored error message.
	site, err := engine.GetSite(ctx, "default")
	if err != nil {
		t.Fatalf("get site: %v", err)
	}
	encSecret, err := auth.EncryptSecret("whsec_test_ssrf_secret", []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("encrypt secret: %v", err)
	}
	wh := &domain.Webhook{
		ID:              domain.NewID(),
		SiteID:          site.ID,
		Name:            "Preexisting Loopback Hook",
		URL:             srv.URL,
		SecretEncrypted: encSecret,
		Events:          []string{"*"},
		Enabled:         true,
		CreatedAt:       *now,
		UpdatedAt:       *now,
	}
	if err := engine.Store().Webhooks().Create(ctx, wh); err != nil {
		t.Fatalf("insert preexisting webhook: %v", err)
	}

	if _, err := engine.CreateEntry(ctx, "default", "posts", actor, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"title": "Test", "slug": "test-ssrf"},
	}); err != nil {
		t.Fatalf("create entry: %v", err)
	}

	stats := w.RunOnce(ctx)
	if called {
		t.Fatal("SECURITY VIOLATION: SSRF guard allowed loopback webhook request!")
	}
	if stats.WebhooksFailed == 0 {
		t.Fatalf("expected webhook delivery blocked & marked failed, got %+v", stats)
	}

	dels, err := engine.ListWebhookDeliveries(ctx, "default", wh.ID, "", 10, "")
	if err != nil || len(dels.Deliveries) == 0 {
		t.Fatalf("expected failed delivery record, got %+v err=%v", dels, err)
	}
	if strings.Contains(dels.Deliveries[0].LastError, "127.0.0.1") {
		t.Fatalf("expected SSRF error to redact internal IP, got %q", dels.Deliveries[0].LastError)
	}
	if !strings.Contains(dels.Deliveries[0].LastError, "disallowed IP address") {
		t.Fatalf("unexpected SSRF error message: %q", dels.Deliveries[0].LastError)
	}
}

func TestWorkerCleansStalePendingUploads(t *testing.T) {
	ctx := context.Background()
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}
	engine, w, now := setupWorkerEnv(t, true, "", "")

	intent, err := engine.CreateUploadIntent(ctx, "default", actor, core.UploadIntentInput{
		Filename:    "orphan.png",
		ContentType: "image/png",
		ByteSize:    128,
	})
	if err != nil {
		t.Fatalf("create upload intent: %v", err)
	}

	// Not stale yet at T+30m.
	*now = now.Add(30 * time.Minute)
	stats := w.RunOnce(ctx)
	if stats.StaleUploadsCleaned != 0 {
		t.Fatalf("expected 0 stale uploads cleaned at T+30m, got %+v", stats)
	}

	// Advance past 1h TTL -> worker deletes stale pending_upload asset.
	*now = now.Add(45 * time.Minute)
	stats = w.RunOnce(ctx)
	if stats.StaleUploadsCleaned != 1 {
		t.Fatalf("expected 1 stale upload cleaned after 1h TTL, got %+v", stats)
	}
	if _, err := engine.GetMedia(ctx, "default", intent.Asset.ID); err == nil {
		t.Fatal("expected stale pending_upload asset to be deleted")
	}
}

func TestWorkerWebhookCancellationNeverDeadlocksAndPreservesAttempts(t *testing.T) {
	ctx := context.Background()
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	inFlightCh := make(chan struct{}, 16)
	releaseSrv := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case inFlightCh <- struct{}{}:
		default:
		}
		select {
		case <-releaseSrv:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer func() {
		close(releaseSrv)
		srv.Close()
	}()

	engine, w, now := setupWorkerEnv(t, true, "", "")
	w.RunOnce(ctx)

	whRes, err := engine.CreateWebhook(ctx, "default", actor, core.CreateWebhookInput{
		Name:   "Slow Hook",
		URL:    srv.URL,
		Events: []string{"*"},
	})
	if err != nil {
		t.Fatalf("create webhook: %v", err)
	}

	// Enqueue 16 due deliveries (> webhookDeliveryWorkers=8) so the semaphore fills up
	// and the dispatch loop blocks inside select { case sem <- struct{}{}: case <-ctx.Done(): }.
	const totalDeliveries = 16
	for i := 0; i < totalDeliveries; i++ {
		d := &domain.WebhookDelivery{
			ID: domain.NewID(), WebhookID: whRes.Webhook.ID, OutboxEventID: domain.NewID(),
			EventType: domain.EventEntryPublished, RequestURL: srv.URL, Payload: json.RawMessage(`{"n":1}`),
			Status: domain.WebhookDeliveryStatusPending, Attempts: 0, MaxAttempts: 5,
			NextAttemptAt: *now, CreatedAt: now.Add(time.Duration(i) * time.Millisecond), UpdatedAt: *now,
		}
		if err := engine.Store().Webhooks().CreateDelivery(ctx, d); err != nil {
			t.Fatalf("create delivery %d: %v", i, err)
		}
	}

	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan worker.RunStats, 1)
	go func() {
		done <- w.RunOnce(runCtx)
	}()

	// Wait until all 8 worker semaphore slots are occupied, guaranteeing the dispatch loop
	// is parked on select { case sem <- struct{}{}: case <-ctx.Done(): }.
	for i := 0; i < 8; i++ {
		select {
		case <-inFlightCh:
		case <-time.After(3 * time.Second):
			cancel()
			t.Fatalf("timed out waiting for delivery worker %d to start", i)
		}
	}

	// Cancel context — previously deadlocked permanently due to unlabeled break + unmatched <-sem!
	cancel()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("DEADLOCK: processWebhookDeliveries did not return promptly on context cancellation")
	}

	// Verify ZERO deliveries had attempts burned or were marked failed/dead_letter on local cancellation!
	listed, err := engine.ListWebhookDeliveries(ctx, "default", whRes.Webhook.ID, "", 50, "")
	if err != nil || len(listed.Deliveries) != totalDeliveries {
		t.Fatalf("list deliveries: count=%d err=%v", len(listed.Deliveries), err)
	}
	for _, d := range listed.Deliveries {
		if d.Status != domain.WebhookDeliveryStatusPending {
			t.Fatalf("expected canceled delivery %s restored to pending, got status=%q attempts=%d", d.ID, d.Status, d.Attempts)
		}
		if d.Attempts != 0 {
			t.Fatalf("expected canceled delivery %s to preserve attempts=0, got %d", d.ID, d.Attempts)
		}
	}
}

func TestWorkerGracefulStopDrainsActiveTickWithoutBurningAttempts(t *testing.T) {
	ctx := context.Background()
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	startedCh := make(chan struct{}, 1)
	unblockCh := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case startedCh <- struct{}{}:
		default:
		}
		select {
		case <-unblockCh:
			w.WriteHeader(http.StatusOK)
		case <-r.Context().Done():
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer srv.Close()

	tmp := t.TempDir()
	st, err := sqlite.Open(ctx, filepath.Join(tmp, "drain.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	cfg := config.Default()
	cfg.DBDSN = filepath.Join(tmp, "drain.db")
	cfg.MediaLocalDir = filepath.Join(tmp, "media")
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"
	cfg.WebhookAllowPrivateIPs = true
	cfg.WorkerPollInterval = 20 * time.Millisecond

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	engine := core.NewEngine(st, cfg, logger)
	now := time.Now().UTC().Truncate(time.Microsecond)
	engine.SetClock(func() time.Time { return now })
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	whRes, err := engine.CreateWebhook(ctx, "default", actor, core.CreateWebhookInput{
		Name:   "Drain Hook",
		URL:    srv.URL,
		Events: []string{"*"},
	})
	if err != nil {
		t.Fatalf("create webhook: %v", err)
	}
	del := &domain.WebhookDelivery{
		ID: domain.NewID(), WebhookID: whRes.Webhook.ID, OutboxEventID: domain.NewID(),
		EventType: domain.EventEntryPublished, RequestURL: srv.URL, Payload: json.RawMessage(`{"drain":true}`),
		Status: domain.WebhookDeliveryStatusPending, MaxAttempts: 5,
		NextAttemptAt: now, CreatedAt: now, UpdatedAt: now,
	}
	if err := st.Webhooks().CreateDelivery(ctx, del); err != nil {
		t.Fatalf("create delivery: %v", err)
	}

	w := worker.New(engine, cfg, logger)
	startCtx, startCancel := context.WithCancel(ctx)
	w.Start(startCtx)

	select {
	case <-startedCh:
	case <-time.After(3 * time.Second):
		startCancel()
		close(unblockCh)
		t.Fatal("timed out waiting for active webhook delivery to start")
	}

	// Simulate server.go SIGINT: cancel startCtx AND call Stop with a generous drain budget.
	startCancel()
	stopDone := make(chan error, 1)
	go func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		stopDone <- w.Stop(stopCtx)
	}()

	// Release the in-flight HTTP response after a short delay; Stop must drain it cleanly!
	time.Sleep(50 * time.Millisecond)
	close(unblockCh)

	select {
	case err := <-stopDone:
		if err != nil {
			t.Fatalf("expected graceful Stop to succeed, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Stop to return")
	}

	got, err := st.Webhooks().GetDeliveryByID(ctx, whRes.Webhook.ID, del.ID)
	if err != nil || got.Status != domain.WebhookDeliveryStatusDelivered {
		t.Fatalf("expected in-flight delivery to complete as delivered during graceful Stop, got %+v err=%v", got, err)
	}
}

type panicStoreWrapper struct {
	store.Store
	panicOutbox  bool
	panicWebhook bool
}

func (p *panicStoreWrapper) Outbox() store.OutboxStore {
	if p.panicOutbox {
		return &panickingOutboxStore{OutboxStore: p.Store.Outbox()}
	}
	return p.Store.Outbox()
}

func (p *panicStoreWrapper) Webhooks() store.WebhookStore {
	if p.panicWebhook {
		return &panickingWebhookStore{WebhookStore: p.Store.Webhooks()}
	}
	return p.Store.Webhooks()
}

type panickingOutboxStore struct {
	store.OutboxStore
}

func (p *panickingOutboxStore) ClaimDue(ctx context.Context, holderID string, now time.Time, leaseTTL time.Duration, limit int) ([]domain.OutboxEvent, error) {
	panic("simulated outbox store panic")
}

type panickingWebhookStore struct {
	store.WebhookStore
}

func (p *panickingWebhookStore) GetByIDAnySite(ctx context.Context, id string) (*domain.Webhook, error) {
	panic("simulated webhook delivery goroutine panic")
}

func TestWorkerPanicRecoveryDoesNotCrashOrStrandLeases(t *testing.T) {
	ctx := context.Background()
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}
	tmp := t.TempDir()
	baseStore, err := sqlite.Open(ctx, filepath.Join(tmp, "panic.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = baseStore.Close() })
	if err := baseStore.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	cfg := config.Default()
	cfg.DBDSN = filepath.Join(tmp, "panic.db")
	cfg.MediaLocalDir = filepath.Join(tmp, "media")
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"
	cfg.WebhookAllowPrivateIPs = true
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	now := time.Now().UTC().Truncate(time.Microsecond)
	wrapped := &panicStoreWrapper{Store: baseStore, panicOutbox: true, panicWebhook: true}
	engine := core.NewEngine(wrapped, cfg, logger)
	engine.SetClock(func() time.Time { return now })
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	whRes, err := engine.CreateWebhook(ctx, "default", actor, core.CreateWebhookInput{
		Name:   "Panic Hook",
		URL:    "https://hooks.example.com/panic",
		Events: []string{"*"},
	})
	if err != nil {
		t.Fatalf("create webhook: %v", err)
	}
	del := &domain.WebhookDelivery{
		ID: domain.NewID(), WebhookID: whRes.Webhook.ID, OutboxEventID: domain.NewID(),
		EventType: domain.EventEntryPublished, RequestURL: "https://hooks.example.com/panic",
		Payload: json.RawMessage(`{}`), Status: domain.WebhookDeliveryStatusPending,
		MaxAttempts: 5, NextAttemptAt: now, CreatedAt: now, UpdatedAt: now,
	}
	if err := baseStore.Webhooks().CreateDelivery(ctx, del); err != nil {
		t.Fatalf("create delivery: %v", err)
	}

	w := worker.New(engine, cfg, logger)
	// Must recover BOTH the outbox ClaimDue panic AND the webhook delivery goroutine panic!
	_ = w.RunOnce(ctx)

	// Verify distributed leases were NOT stranded — another holder can acquire immediately!
	for _, leaseName := range []string{"worker:outbox_fanout", "worker:webhook_delivery"} {
		ok, err := baseStore.Leases().Acquire(ctx, leaseName, "other-worker", time.Time{}, 30*time.Second)
		if err != nil || !ok {
			t.Fatalf("expected lease %q released after panic, ok=%v err=%v", leaseName, ok, err)
		}
		_ = baseStore.Leases().Release(ctx, leaseName, "other-worker")
	}

	// Verify the panicking delivery goroutine released its in_flight delivery back to pending.
	gotDel, err := baseStore.Webhooks().GetDeliveryByID(ctx, whRes.Webhook.ID, del.ID)
	if err != nil || gotDel.Status != domain.WebhookDeliveryStatusPending || gotDel.LeaseToken != "" {
		t.Fatalf("expected delivery lease released after goroutine panic, got %+v err=%v", gotDel, err)
	}
}

func TestWorkerSSRFBlocksIPv6ZoneIDAndPrivateCDNPurge(t *testing.T) {
	ctx := context.Background()
	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	var cdnCalled atomic.Bool
	cdnSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cdnCalled.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer cdnSrv.Close()

	// allowPrivate = false with private loopback CDN purge URL -> MUST block CDN purge!
	engine, w, now := setupWorkerEnv(t, false, cdnSrv.URL, "secret")
	if _, err := engine.CreateEntry(ctx, "default", "posts", actor, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"title": "CDN SSRF Test", "slug": "cdn-ssrf-test"},
	}); err != nil {
		t.Fatalf("create entry: %v", err)
	}
	stats := w.RunOnce(ctx)
	if cdnCalled.Load() {
		t.Fatal("SECURITY VIOLATION: sendCDNPurge allowed private loopback URL when WebhookAllowPrivateIPs=false!")
	}
	if stats.CDNPurgesSent != 0 {
		t.Fatalf("expected 0 CDN purges sent, got %d", stats.CDNPurgesSent)
	}

	// Also verify IPv6 link-local zone-ID webhook URL is blocked at delivery time!
	site, err := engine.GetSite(ctx, "default")
	if err != nil {
		t.Fatalf("get site: %v", err)
	}
	encSecret, err := auth.EncryptSecret("whsec_zone_test", []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("encrypt secret: %v", err)
	}
	wh := &domain.Webhook{
		ID: domain.NewID(), SiteID: site.ID, Name: "Zone Hook",
		URL: "http://[fe80::1%25eth0]/hook", SecretEncrypted: encSecret,
		Events: []string{"*"}, Enabled: true, Version: 1, CreatedAt: *now, UpdatedAt: *now,
	}
	if err := engine.Store().Webhooks().Create(ctx, wh); err != nil {
		t.Fatalf("create zone webhook: %v", err)
	}
	del := &domain.WebhookDelivery{
		ID: domain.NewID(), WebhookID: wh.ID, OutboxEventID: domain.NewID(),
		EventType: domain.EventEntryPublished, RequestURL: wh.URL,
		Payload: json.RawMessage(`{}`), Status: domain.WebhookDeliveryStatusPending,
		MaxAttempts: 5, NextAttemptAt: *now, CreatedAt: *now, UpdatedAt: *now,
	}
	if err := engine.Store().Webhooks().CreateDelivery(ctx, del); err != nil {
		t.Fatalf("create zone delivery: %v", err)
	}
	stats = w.RunOnce(ctx)
	if stats.WebhooksFailed == 0 {
		t.Fatalf("expected IPv6 zone-ID webhook to be blocked and failed, got %+v", stats)
	}
	gotDel, err := engine.Store().Webhooks().GetDeliveryByID(ctx, wh.ID, del.ID)
	if err != nil || !strings.Contains(gotDel.LastError, "disallowed IP address") {
		t.Fatalf("expected SSRF disallowed IP error for zone-ID IPv6, got %+v err=%v", gotDel, err)
	}
}

func TestWorkerPrunesExpiredUserSessions(t *testing.T) {
	ctx := context.Background()
	engine, w, now := setupWorkerEnv(t, true, "", "")

	ownerRes, err := engine.SetupInitialOwner(ctx, core.SetupOwnerInput{
		SetupToken:  engine.Config().SetupToken,
		Email:       "owner@example.com",
		Password:    "OwnerPass#123",
		DisplayName: "Owner",
	})
	if err != nil {
		t.Fatalf("setup initial owner: %v", err)
	}

	expiredSess := &domain.UserSession{
		ID:               domain.NewID(),
		UserID:           ownerRes.User.ID,
		FamilyID:         domain.NewID(),
		RefreshTokenHash: "hash-expired-session",
		State:            domain.SessionStateActive,
		ExpiresAt:        now.Add(-5 * time.Minute),
		CreatedAt:        now.Add(-2 * time.Hour),
	}
	activeSess := &domain.UserSession{
		ID:               domain.NewID(),
		UserID:           ownerRes.User.ID,
		FamilyID:         domain.NewID(),
		RefreshTokenHash: "hash-active-session",
		State:            domain.SessionStateActive,
		ExpiresAt:        now.Add(2 * time.Hour),
		CreatedAt:        *now,
	}
	if err := engine.Store().Users().CreateSession(ctx, expiredSess); err != nil {
		t.Fatalf("create expired session: %v", err)
	}
	if err := engine.Store().Users().CreateSession(ctx, activeSess); err != nil {
		t.Fatalf("create active session: %v", err)
	}

	stats := w.RunOnce(ctx)
	if stats.SessionsPruned < 1 {
		t.Fatalf("expected at least 1 expired session pruned, got %+v", stats)
	}

	if _, err := engine.Store().Users().GetSessionByID(ctx, expiredSess.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expected expired session to be deleted, got err=%v", err)
	}
	if got, err := engine.Store().Users().GetSessionByID(ctx, activeSess.ID); err != nil || got == nil {
		t.Fatalf("expected active session to remain intact, got %+v err=%v", got, err)
	}
}

func TestWorkerNoGoroutineLeak(t *testing.T) {
	baseline := goleak.IgnoreCurrent()

	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "worker-goleak.db")

	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := st.Migrate(ctx); err != nil {
		_ = st.Close()
		t.Fatalf("migrate: %v", err)
	}

	cfg := config.Default()
	cfg.DBDSN = dbPath
	cfg.MediaLocalDir = filepath.Join(tmp, "media")
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"
	cfg.WorkerPollInterval = 100 * time.Millisecond

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	engine := core.NewEngine(st, cfg, logger)
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		_ = engine.Close()
		_ = st.Close()
		t.Fatalf("bootstrap default site: %v", err)
	}

	w := worker.New(engine, cfg, logger)
	runCtx, cancelRun := context.WithCancel(ctx)
	w.Start(runCtx)
	time.Sleep(150 * time.Millisecond)
	_ = w.RunOnce(ctx)
	cancelRun()

	stopCtx, cancelStop := context.WithTimeout(ctx, 5*time.Second)
	defer cancelStop()
	if err := w.Stop(stopCtx); err != nil {
		t.Fatalf("worker Stop: %v", err)
	}
	if err := engine.Close(); err != nil {
		t.Fatalf("engine Close: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("store Close: %v", err)
	}

	goleak.VerifyNone(t, baseline)
}

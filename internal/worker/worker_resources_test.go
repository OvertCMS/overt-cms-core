package worker

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

type closeIdleTrackingTransport struct {
	base             http.RoundTripper
	closeIdleCounter atomic.Int32
}

func (t *closeIdleTrackingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return t.base.RoundTrip(req)
}

func (t *closeIdleTrackingTransport) CloseIdleConnections() {
	t.closeIdleCounter.Add(1)
}

func TestBuildWebhookHTTPClientTransportTuning(t *testing.T) {
	for _, allowPrivate := range []bool{false, true} {
		client := buildWebhookHTTPClient(allowPrivate)
		tr, ok := client.Transport.(*http.Transport)
		if !ok || tr == nil {
			t.Fatalf("allowPrivate=%v: expected *http.Transport, got %T", allowPrivate, client.Transport)
		}
		if tr.MaxIdleConnsPerHost != webhookDeliveryWorkers {
			t.Fatalf("allowPrivate=%v: expected MaxIdleConnsPerHost=%d, got %d", allowPrivate, webhookDeliveryWorkers, tr.MaxIdleConnsPerHost)
		}
	}
}

func TestWorkerStopClosesIdleConnections(t *testing.T) {
	w := New(nil, config.Config{WorkerPollInterval: 50 * time.Millisecond}, nil)
	tracker := &closeIdleTrackingTransport{base: w.httpClient.Transport}
	w.httpClient.Transport = tracker

	// Normal Start -> Stop path closes idle connections.
	w.Start(context.Background())
	if err := w.Stop(context.Background()); err != nil {
		t.Fatalf("Stop normal: %v", err)
	}
	if got := tracker.closeIdleCounter.Load(); got != 1 {
		t.Fatalf("expected 1 CloseIdleConnections call after normal Stop, got %d", got)
	}

	// Timeout Stop path also closes idle connections.
	w.mu.Lock()
	w.state = workerRunning
	w.stopTickCh = make(chan struct{})
	w.doneCh = make(chan struct{})
	w.jobCancel = func() {
		close(w.doneCh)
	}
	w.mu.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := w.Stop(ctx); err != context.Canceled {
		t.Fatalf("expected context.Canceled on timeout Stop, got %v", err)
	}
	if got := tracker.closeIdleCounter.Load(); got != 2 {
		t.Fatalf("expected 2 CloseIdleConnections calls after timeout Stop, got %d", got)
	}
}

type stubPruneStore struct {
	store.Store
	outbox   *stubPruneOutboxStore
	webhooks *stubPruneWebhookStore
	audits   *stubPruneAuditStore
}

func (s *stubPruneStore) Outbox() store.OutboxStore    { return s.outbox }
func (s *stubPruneStore) Webhooks() store.WebhookStore { return s.webhooks }
func (s *stubPruneStore) Users() store.UserStore       { return nil }
func (s *stubPruneStore) AuditLogs() store.AuditLogStore {
	if s.audits == nil {
		return nil
	}
	return s.audits
}

type stubPruneAuditStore struct {
	store.AuditLogStore
	remaining int64
	calls     int
}

func (s *stubPruneAuditStore) PruneOlderThanBatch(_ context.Context, _ time.Time, limit int) (int64, error) {
	s.calls++
	if s.remaining <= 0 {
		return 0, nil
	}
	n := int64(limit)
	if s.remaining < n {
		n = s.remaining
	}
	s.remaining -= n
	return n, nil
}

type stubPruneOutboxStore struct {
	store.OutboxStore
	remaining int64
	calls     int
}

func (s *stubPruneOutboxStore) PruneCompleted(_ context.Context, _ time.Time, limit int) (int64, error) {
	s.calls++
	if s.remaining <= 0 {
		return 0, nil
	}
	n := int64(limit)
	if s.remaining < n {
		n = s.remaining
	}
	s.remaining -= n
	return n, nil
}

type stubPruneWebhookStore struct {
	store.WebhookStore
	remaining int64
	calls     int
}

func (s *stubPruneWebhookStore) PruneDeliveries(_ context.Context, _ time.Time, limit int) (int64, error) {
	s.calls++
	if s.remaining <= 0 {
		return 0, nil
	}
	n := int64(limit)
	if s.remaining < n {
		n = s.remaining
	}
	s.remaining -= n
	return n, nil
}

func TestMaybePruneRetentionRepeatsBatchesUntilDrained(t *testing.T) {
	w := New(nil, config.Config{WorkerPollInterval: time.Second}, nil)
	st := &stubPruneStore{
		outbox:   &stubPruneOutboxStore{remaining: 1120},
		webhooks: &stubPruneWebhookStore{remaining: 1050},
		audits:   &stubPruneAuditStore{remaining: 650},
	}

	var stats RunStats
	w.maybePruneRetention(context.Background(), st, time.Now().UTC(), &stats)

	if stats.OutboxPruned != 1120 || st.outbox.calls != 3 {
		t.Fatalf("expected 1120 outbox rows pruned across 3 batches, got pruned=%d calls=%d", stats.OutboxPruned, st.outbox.calls)
	}
	if stats.DeliveriesPruned != 1050 || st.webhooks.calls != 3 {
		t.Fatalf("expected 1050 delivery rows pruned across 3 batches, got pruned=%d calls=%d", stats.DeliveriesPruned, st.webhooks.calls)
	}
	if st.audits.remaining != 0 || st.audits.calls != 2 {
		t.Fatalf("expected 650 audit rows pruned across 2 batches, got remaining=%d calls=%d", st.audits.remaining, st.audits.calls)
	}
}

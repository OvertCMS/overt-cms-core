package worker

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/media"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

const (
	leaseNameScheduler       = "worker:scheduler"
	leaseNameSchemaReindex   = "worker:schema_reindex"
	leaseNameOutboxFanOut    = "worker:outbox_fanout"
	leaseNameWebhookDelivery = "worker:webhook_delivery"

	defaultWebhookHTTPTimeout = 15 * time.Second
	maxOutboxAttempts         = 5
	webhookDeliveryWorkers    = 8

	outboxBatchSize          = 100
	maxOutboxBatchesPerTick  = 10
	webhookBatchSize         = 100
	maxWebhookBatchesPerTick = 10

	defaultPruneInterval     = 1 * time.Hour
	defaultOutboxRetention   = 7 * 24 * time.Hour
	defaultDeliveryRetention = 30 * 24 * time.Hour
	pruneBatchLimit          = 500
	defaultPruneTimeBudget   = 5 * time.Second
)

type workerState int

const (
	workerIdle workerState = iota
	workerRunning
	workerStopping
	workerStopped
)

// RunStats reports deterministic counters from a single Worker.RunOnce tick.
type RunStats struct {
	ScheduledPublished   int
	ScheduledUnpublished int
	EphemeralCleaned     int
	StaleUploadsCleaned  int
	OutboxProcessed      int
	CDNPurgesSent        int
	WebhooksEnqueued     int
	WebhooksDelivered    int
	WebhooksFailed       int
	WebhooksDeadLettered int
	OutboxPruned         int64
	DeliveriesPruned     int64
	SessionsPruned       int64
}

// Worker runs distributed-lease background jobs: scheduled publish/unpublish,
// ephemeral media cleanup, outbox fan-out + CDN Surrogate-Key purge, and HMAC webhook delivery + DLQ.
type Worker struct {
	engine     *core.Engine
	cfg        config.Config
	logger     *slog.Logger
	holderID   string
	leaseTTL   time.Duration
	httpClient *http.Client

	mu         sync.Mutex
	state      workerState
	stopTickCh chan struct{}
	jobCancel  context.CancelFunc
	doneCh     chan struct{}
	lastPrune  time.Time
	metrics    core.MetricsRecorder
}

// New constructs a Worker plane runner.
func New(engine *core.Engine, cfg config.Config, logger *slog.Logger) *Worker {
	if logger == nil {
		logger = slog.Default()
	}
	poll := cfg.WorkerPollInterval
	if poll <= 0 {
		poll = config.DefaultWorkerPollInterval
	}
	leaseTTL := 3 * poll
	if leaseTTL < 30*time.Second {
		leaseTTL = 30 * time.Second
	}

	return &Worker{
		engine:     engine,
		cfg:        cfg,
		logger:     logger,
		holderID:   domain.NewID(),
		leaseTTL:   leaseTTL,
		httpClient: buildWebhookHTTPClient(cfg.WebhookAllowPrivateIPs),
		state:      workerIdle,
	}
}

// HolderID returns this worker instance's unique distributed lease holder ID.
func (w *Worker) HolderID() string {
	return w.holderID
}

// SetMetricsRecorder registers an optional MetricsRecorder for outbox/webhook delivery counters.
func (w *Worker) SetMetricsRecorder(recorder core.MetricsRecorder) {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.metrics = recorder
	w.mu.Unlock()
}

func (w *Worker) incOutboxDelivery(status string) {
	if w == nil {
		return
	}
	w.mu.Lock()
	mr := w.metrics
	w.mu.Unlock()
	if mr != nil {
		mr.IncOutboxDelivery(status)
		return
	}
	if w.engine != nil {
		w.engine.RecordOutboxDelivery(status)
	}
}

// Start begins the background worker polling loop. Safe to call when idle or after Stop completes.
func (w *Worker) Start(ctx context.Context) {
	w.mu.Lock()
	if w.state != workerIdle && w.state != workerStopped {
		w.mu.Unlock()
		return
	}
	stopTickCh := make(chan struct{})
	doneCh := make(chan struct{})
	// Decouple in-flight job cancellation from parent ctx / Stop ticker halt so
	// Stop(drainCtx) can let the active tick finish cleanly before force-canceling.
	jobCtx, jobCancel := context.WithCancel(context.WithoutCancel(ctx))
	w.stopTickCh = stopTickCh
	w.doneCh = doneCh
	w.jobCancel = jobCancel
	w.state = workerRunning
	w.mu.Unlock()

	poll := w.cfg.WorkerPollInterval
	if poll <= 0 {
		poll = config.DefaultWorkerPollInterval
	}

	go func() {
		defer func() {
			jobCancel()
			w.mu.Lock()
			w.state = workerStopped
			w.mu.Unlock()
			close(doneCh)
		}()

		ticker := time.NewTicker(poll)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-stopTickCh:
				return
			case <-ticker.C:
				w.runTickSafe(jobCtx)
			}
		}
	}()
}

func (w *Worker) runTickSafe(ctx context.Context) {
	defer func() {
		if r := recover(); r != nil {
			w.logRecoveredPanic("worker_tick", r)
		}
	}()
	w.RunOnce(ctx)
}

// Stop stops scheduling new ticks and waits for any active tick to drain within ctx.
// In-flight jobs are only canceled if ctx expires before draining completes.
func (w *Worker) Stop(ctx context.Context) error {
	w.mu.Lock()
	switch w.state {
	case workerIdle, workerStopped:
		w.mu.Unlock()
		if w.httpClient != nil {
			w.httpClient.CloseIdleConnections()
		}
		return nil
	case workerRunning:
		w.state = workerStopping
		close(w.stopTickCh)
	case workerStopping:
		// Another caller already initiated stop; wait on the same doneCh.
	}
	done := w.doneCh
	cancelJobs := w.jobCancel
	w.mu.Unlock()

	defer func() {
		if w.httpClient != nil {
			w.httpClient.CloseIdleConnections()
		}
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		// Drain budget exhausted: force-cancel active jobs and give a brief window for lease release.
		cancelJobs()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
		return ctx.Err()
	}
}

func (w *Worker) logRecoveredPanic(component string, r any, attrs ...any) {
	logAttrs := make([]any, 0, len(attrs)+3)
	logAttrs = append(logAttrs,
		slog.String("component", component),
		slog.Any("panic", r),
		slog.String("stack", string(debug.Stack())),
	)
	logAttrs = append(logAttrs, attrs...)
	w.logger.Error("worker_panic_recovered", logAttrs...)
}

func (w *Worker) claimClock(st store.Store) time.Time {
	// On PostgreSQL, pass zero time so ClaimDue / ClaimDueDeliveries evaluate lease
	// timing against PostgreSQL's single authoritative NOW() clock without clock skew.
	if st != nil && st.Driver() == "postgres" {
		return time.Time{}
	}
	return w.engine.Now()
}

// RunOnce synchronously executes one deterministic worker tick across all 3 jobs
// using distributed leases in worker_leases.
func (w *Worker) RunOnce(ctx context.Context) RunStats {
	var stats RunStats

	// 1. Publish & Unpublish Scheduler + Ephemeral Media, Stale Upload & Retention Cleanup
	w.withLease(ctx, leaseNameScheduler, func(jobCtx context.Context, now time.Time) {
		pub, unpub, err := w.engine.RunScheduledPublications(jobCtx, now)
		if err != nil {
			w.logger.Warn("worker_scheduler_error", slog.Any("error", err))
		}
		stats.ScheduledPublished = pub
		stats.ScheduledUnpublished = unpub

		cleaned, err := w.engine.CleanupExpiredEphemeralMedia(jobCtx, now)
		if err != nil {
			w.logger.Warn("worker_ephemeral_cleanup_error", slog.Any("error", err))
		}
		stats.EphemeralCleaned = cleaned

		staleCleaned, err := w.engine.CleanupStalePendingUploads(jobCtx, now)
		if err != nil {
			w.logger.Warn("worker_stale_upload_cleanup_error", slog.Any("error", err))
		}
		stats.StaleUploadsCleaned = staleCleaned

		// Purge expired idempotency operations, preview tokens, user sessions, and aged outbox/delivery/auth history.
		if st := w.engine.Store(); st != nil {
			opDeadline := time.Now().Add(defaultPruneTimeBudget)
			if st.Operations() != nil {
				for jobCtx.Err() == nil && time.Now().Before(opDeadline) {
					pruned, err := st.Operations().PruneExpiredOperationsBatch(jobCtx, now, pruneBatchLimit)
					if err != nil {
						w.logger.Warn("worker_operations_cleanup_error", slog.Any("error", err))
						break
					}
					if pruned < pruneBatchLimit {
						break
					}
				}
			}
			if st.PreviewTokens() != nil {
				for jobCtx.Err() == nil && time.Now().Before(opDeadline) {
					pruned, err := st.PreviewTokens().PruneExpiredBatch(jobCtx, now, pruneBatchLimit)
					if err != nil {
						w.logger.Warn("worker_preview_tokens_cleanup_error", slog.Any("error", err))
						break
					}
					if pruned < pruneBatchLimit {
						break
					}
				}
			}
			if st.Users() != nil {
				for jobCtx.Err() == nil && time.Now().Before(opDeadline) {
					pruned, err := st.Users().PruneExpiredSessionsBatch(jobCtx, now, pruneBatchLimit)
					if err != nil {
						w.logger.Warn("worker_sessions_cleanup_error", slog.Any("error", err))
						break
					}
					stats.SessionsPruned += pruned
					if pruned < pruneBatchLimit {
						break
					}
				}
			}
			w.maybePruneRetention(jobCtx, st, now, &stats)
		}
	})

	// 2. Outbox Fan-Out & CDN Surrogate-Key Cache Purge
	w.withLease(ctx, leaseNameOutboxFanOut, func(jobCtx context.Context, now time.Time) {
		w.processOutbox(jobCtx, now, &stats)
	})

	// 3. Outbound HMAC Webhook Delivery & Retry / DLQ
	w.withLease(ctx, leaseNameWebhookDelivery, func(jobCtx context.Context, now time.Time) {
		w.processWebhookDeliveries(jobCtx, now, &stats)
	})

	// 4. Durable Post-Commit Schema Reindex Jobs
	w.withLease(ctx, leaseNameSchemaReindex, func(jobCtx context.Context, _ time.Time) {
		if _, err := w.engine.ProcessPendingSchemaReindexJobs(jobCtx, 40); err != nil {
			w.logger.Warn("worker_schema_reindex_error", slog.Any("error", err))
		}
	})

	return stats
}

func (w *Worker) maybePruneRetention(ctx context.Context, st store.Store, now time.Time, stats *RunStats) {
	if ctx.Err() != nil {
		return
	}
	w.mu.Lock()
	shouldPrune := w.lastPrune.IsZero() || now.Sub(w.lastPrune) >= defaultPruneInterval || now.Before(w.lastPrune)
	if shouldPrune {
		w.lastPrune = now
	}
	w.mu.Unlock()
	if !shouldPrune {
		return
	}

	deadline := time.Now().Add(defaultPruneTimeBudget)
	pruneCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	if st.Outbox() != nil {
		cutoff := now.Add(-defaultOutboxRetention)
		for pruneCtx.Err() == nil && time.Now().Before(deadline) {
			pruned, err := st.Outbox().PruneCompleted(pruneCtx, cutoff, pruneBatchLimit)
			if err != nil {
				w.logger.Warn("worker_outbox_prune_error", slog.Any("error", err))
				break
			}
			stats.OutboxPruned += pruned
			if pruned < pruneBatchLimit {
				break
			}
		}
	}
	if st.Webhooks() != nil {
		cutoff := now.Add(-defaultDeliveryRetention)
		for pruneCtx.Err() == nil && time.Now().Before(deadline) {
			pruned, err := st.Webhooks().PruneDeliveries(pruneCtx, cutoff, pruneBatchLimit)
			if err != nil {
				w.logger.Warn("worker_webhook_deliveries_prune_error", slog.Any("error", err))
				break
			}
			stats.DeliveriesPruned += pruned
			if pruned < pruneBatchLimit {
				break
			}
		}
	}
	if st.Users() != nil {
		for pruneCtx.Err() == nil && time.Now().Before(deadline) {
			pruned, err := st.Users().PruneExpiredPasswordResetTokens(pruneCtx, now, pruneBatchLimit)
			if err != nil {
				w.logger.Warn("worker_password_resets_prune_error", slog.Any("error", err))
				break
			}
			if pruned < pruneBatchLimit {
				break
			}
		}
		for pruneCtx.Err() == nil && time.Now().Before(deadline) {
			pruned, err := st.Users().PruneExpiredInvitations(pruneCtx, now, pruneBatchLimit)
			if err != nil {
				w.logger.Warn("worker_invitations_prune_error", slog.Any("error", err))
				break
			}
			if pruned < pruneBatchLimit {
				break
			}
		}
	}
	if st.AuditLogs() != nil {
		auditCutoff := now.Add(-365 * 24 * time.Hour)
		for pruneCtx.Err() == nil && time.Now().Before(deadline) {
			pruned, err := st.AuditLogs().PruneOlderThanBatch(pruneCtx, auditCutoff, pruneBatchLimit)
			if err != nil {
				w.logger.Warn("worker_audit_logs_prune_error", slog.Any("error", err))
				break
			}
			if pruned < pruneBatchLimit {
				break
			}
		}
	}
}

func (w *Worker) withLease(ctx context.Context, leaseName string, fn func(jobCtx context.Context, now time.Time)) bool {
	if w.engine == nil || w.engine.Store() == nil || w.engine.Store().Leases() == nil {
		return false
	}
	now := w.engine.Now()
	// Pass zero time so PostgreSQL uses DB NOW() for distributed lease timing (eliminating clock skew).
	acquired, err := w.engine.Store().Leases().Acquire(ctx, leaseName, w.holderID, time.Time{}, w.leaseTTL)
	if err != nil {
		w.logger.Warn("worker_lease_acquire_error", slog.String("lease", leaseName), slog.Any("error", err))
		return false
	}
	if !acquired {
		return false
	}
	defer func(parent context.Context) {
		relCtx, cancel := detachedSaveCtx(parent)
		defer cancel()
		_ = w.engine.Store().Leases().Release(relCtx, leaseName, w.holderID)
	}(ctx)

	// Generous safety upper bound >> leaseTTL; lease renewal strictly guards overlap
	// and cancels jobCtx immediately if the lease is lost.
	maxJobDuration := 10 * w.leaseTTL
	if maxJobDuration < 30*time.Second {
		maxJobDuration = 30 * time.Second
	}
	jobCtx, jobCancel := context.WithTimeout(ctx, maxJobDuration)
	defer jobCancel()

	// Periodically renew the distributed lease via strict Renew (never Acquire);
	// if renewal fails or loses ownership, cancel jobCtx immediately.
	renewDone := make(chan struct{})
	renewInterval := w.leaseTTL / 3
	if renewInterval < 50*time.Millisecond {
		renewInterval = 50 * time.Millisecond
	}
	go func() {
		defer close(renewDone)
		defer func() {
			if r := recover(); r != nil {
				w.logRecoveredPanic("worker_lease_renew", r, slog.String("lease", leaseName))
				jobCancel()
			}
		}()
		ticker := time.NewTicker(renewInterval)
		defer ticker.Stop()
		for {
			select {
			case <-jobCtx.Done():
				return
			case <-ticker.C:
				rCtx, rCancel := context.WithTimeout(jobCtx, 3*time.Second)
				ok, rErr := w.engine.Store().Leases().Renew(rCtx, leaseName, w.holderID, time.Time{}, w.leaseTTL)
				rCancel()
				if rErr != nil || !ok {
					w.logger.Warn("worker_lease_renew_lost", slog.String("lease", leaseName), slog.Any("error", rErr))
					jobCancel()
					return
				}
			}
		}
	}()

	func() {
		defer func() {
			if r := recover(); r != nil {
				w.logRecoveredPanic("worker_job", r, slog.String("lease", leaseName))
			}
		}()
		fn(jobCtx, now)
	}()
	jobCancel()
	<-renewDone
	return true
}

func detachedSaveCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
}

func outboxFallbackStatus(attempts int) string {
	if attempts > 0 {
		return domain.OutboxStatusFailed
	}
	return domain.OutboxStatusPending
}

func deliveryFallbackStatus(attempts int) string {
	if attempts > 0 {
		return domain.WebhookDeliveryStatusFailed
	}
	return domain.WebhookDeliveryStatusPending
}

func (w *Worker) releaseOutboxEventLease(ctx context.Context, ev domain.OutboxEvent) {
	if ev.LeaseToken == "" {
		return
	}
	saveCtx, saveCancel := detachedSaveCtx(ctx)
	defer saveCancel()
	nextAt := ev.NextAttemptAt
	if nextAt.IsZero() {
		nextAt = w.engine.Now()
	}
	if _, err := w.engine.Store().Outbox().ReleaseLease(saveCtx, ev.ID, ev.LeaseToken, outboxFallbackStatus(ev.Attempts), nextAt); err != nil {
		w.logger.Warn("worker_outbox_release_lease_failed", slog.String("outbox_id", ev.ID), slog.Any("error", err))
	}
}

func (w *Worker) releaseRemainingOutbox(ctx context.Context, events []domain.OutboxEvent) {
	for _, ev := range events {
		w.releaseOutboxEventLease(ctx, ev)
	}
}

func (w *Worker) processOutbox(ctx context.Context, _ time.Time, stats *RunStats) {
	st := w.engine.Store()
	for batch := 0; batch < maxOutboxBatchesPerTick; batch++ {
		if ctx.Err() != nil {
			return
		}
		events, err := st.Outbox().ClaimDue(ctx, w.holderID, w.claimClock(st), w.leaseTTL, outboxBatchSize)
		if err != nil {
			w.logger.Warn("worker_outbox_claim_error", slog.Any("error", err))
			return
		}
		if len(events) == 0 {
			return
		}

		webhooksBySite := make(map[string][]domain.Webhook)

		for i, ev := range events {
			if ctx.Err() != nil {
				w.releaseRemainingOutbox(ctx, events[i:])
				return
			}
			evNow := w.engine.Now()
			if len(ev.SurrogateKeys) > 0 {
				w.engine.InvalidateDeliveryCache(ctx, ev.SurrogateKeys...)
			}

			// Fan out to matching enabled webhooks FIRST (idempotent via UNIQUE(webhook_id, outbox_event_id))
			// so a transient CDN purge outage can never block or drop outbound webhooks.
			var enqueueErr error
			webhooks, cached := webhooksBySite[ev.SiteID]
			if !cached {
				var listErr error
				webhooks, listErr = st.Webhooks().ListBySite(ctx, ev.SiteID)
				if listErr != nil {
					enqueueErr = listErr
				} else {
					webhooksBySite[ev.SiteID] = webhooks
				}
			}
			if enqueueErr == nil {
				for _, wh := range webhooks {
					if !wh.MatchesEvent(ev.EventType) {
						continue
					}
					d := &domain.WebhookDelivery{
						ID:            domain.NewID(),
						WebhookID:     wh.ID,
						OutboxEventID: ev.ID,
						EventType:     ev.EventType,
						RequestURL:    wh.URL,
						Payload:       ev.Payload,
						Status:        domain.WebhookDeliveryStatusPending,
						Attempts:      0,
						MaxAttempts:   domain.DefaultWebhookMaxAttempts,
						NextAttemptAt: evNow,
						CreatedAt:     evNow,
						UpdatedAt:     evNow,
					}
					created, err := st.Webhooks().CreateDeliveryIfNew(ctx, d)
					if err != nil {
						w.logger.Warn("worker_enqueue_webhook_failed", slog.String("webhook_id", wh.ID), slog.Any("error", err))
						if enqueueErr == nil {
							enqueueErr = err
						}
						continue
					}
					if created {
						stats.WebhooksEnqueued++
					}
				}
			}

			// CDN Surrogate-Key purge hook (optional, decoupled from webhook fan-out)
			var cdnErr error
			if strings.TrimSpace(w.cfg.CDNPurgeWebhookURL) != "" && len(ev.SurrogateKeys) > 0 {
				if err := w.sendCDNPurge(ctx, ev, evNow); err != nil {
					cdnErr = err
					w.logger.Warn("worker_cdn_purge_failed", slog.String("outbox_id", ev.ID), slog.Any("error", err))
				} else {
					stats.CDNPurgesSent++
				}
			}

			if enqueueErr != nil || cdnErr != nil {
				// Local shutdown or lease loss must NOT burn attempts or dead-letter healthy events.
				if ctx.Err() != nil {
					w.releaseOutboxEventLease(ctx, ev)
					w.releaseRemainingOutbox(ctx, events[i+1:])
					return
				}
				failErr := enqueueErr
				if failErr == nil {
					failErr = cdnErr
				}
				attempts := ev.Attempts + 1
				terminal := attempts >= maxOutboxAttempts
				saveCtx, saveCancel := detachedSaveCtx(ctx)
				markedFailed, _ := st.Outbox().MarkFailedWithLease(saveCtx, ev.ID, ev.LeaseToken, attempts, evNow.Add(retryBackoff(attempts)), failErr.Error(), terminal, evNow)
				saveCancel()
				if markedFailed {
					if terminal {
						w.incOutboxDelivery("dlq")
					} else {
						w.incOutboxDelivery("retry")
					}
				}
				continue
			}

			saveCtx, saveCancel := detachedSaveCtx(ctx)
			marked, markErr := st.Outbox().MarkProcessedWithLease(saveCtx, ev.ID, ev.LeaseToken, evNow)
			saveCancel()
			if markErr != nil {
				w.logger.Warn("worker_outbox_mark_processed_failed", slog.String("outbox_id", ev.ID), slog.Any("error", markErr))
				continue
			}
			if marked {
				stats.OutboxProcessed++
				w.incOutboxDelivery("success")
			}
		}

		if len(events) < outboxBatchSize {
			return
		}
	}
}

func (w *Worker) sendCDNPurge(ctx context.Context, ev domain.OutboxEvent, now time.Time) error {
	if err := validateWebhookTargetURL(w.cfg.CDNPurgeWebhookURL, w.cfg.WebhookAllowPrivateIPs); err != nil {
		return err
	}
	payload, err := json.Marshal(map[string]any{
		"eventId":       ev.ID,
		"eventType":     ev.EventType,
		"siteId":        ev.SiteID,
		"surrogateKeys": ev.SurrogateKeys,
		"timestamp":     now.UTC().Format(time.RFC3339),
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.cfg.CDNPurgeWebhookURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	ts := strconv.FormatInt(now.UTC().Unix(), 10)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "OvertCMS-CDNPurge/1.0")
	req.Header.Set("X-OvertCMS-Event", ev.EventType)
	req.Header.Set("X-OvertCMS-Timestamp", ts)
	if w.cfg.CDNPurgeSecret != "" {
		req.Header.Set("X-OvertCMS-Signature", ComputeWebhookSignature(w.cfg.CDNPurgeSecret, ts, payload))
	}

	resp, err := w.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("cdn purge endpoint returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func (w *Worker) releaseDeliveryLease(ctx context.Context, d domain.WebhookDelivery) {
	if d.LeaseToken == "" {
		return
	}
	saveCtx, saveCancel := detachedSaveCtx(ctx)
	defer saveCancel()
	now := w.engine.Now()
	nextAt := d.NextAttemptAt
	if nextAt.IsZero() {
		nextAt = now
	}
	if _, err := w.engine.Store().Webhooks().ReleaseDeliveryLease(saveCtx, d.ID, d.LeaseToken, deliveryFallbackStatus(d.Attempts), nextAt, now); err != nil {
		w.logger.Warn("worker_release_delivery_lease_error", slog.String("delivery_id", d.ID), slog.Any("error", err))
	}
}

func (w *Worker) releaseRemainingDeliveries(ctx context.Context, deliveries []domain.WebhookDelivery) {
	for _, d := range deliveries {
		w.releaseDeliveryLease(ctx, d)
	}
}

func (w *Worker) processWebhookDeliveries(ctx context.Context, _ time.Time, stats *RunStats) {
	st := w.engine.Store()
	for batch := 0; batch < maxWebhookBatchesPerTick; batch++ {
		if ctx.Err() != nil {
			return
		}
		deliveries, err := st.Webhooks().ClaimDueDeliveries(ctx, w.claimClock(st), w.leaseTTL, webhookBatchSize)
		if err != nil {
			w.logger.Warn("worker_claim_deliveries_error", slog.Any("error", err))
			return
		}
		if len(deliveries) == 0 {
			return
		}

		// Dispatch due webhook deliveries with bounded concurrency so one slow endpoint cannot
		// head-of-line block the remaining batch.
		concurrency := webhookDeliveryWorkers
		if len(deliveries) < concurrency {
			concurrency = len(deliveries)
		}
		sem := make(chan struct{}, concurrency)
		var (
			wg      sync.WaitGroup
			statsMu sync.Mutex
		)
		whCache := newBatchWebhookCache(st.Webhooks())

	batchLoop:
		for i, item := range deliveries {
			if ctx.Err() != nil {
				w.releaseRemainingDeliveries(ctx, deliveries[i:])
				break batchLoop
			}
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				w.releaseRemainingDeliveries(ctx, deliveries[i:])
				break batchLoop
			}
			if ctx.Err() != nil {
				<-sem
				w.releaseRemainingDeliveries(ctx, deliveries[i:])
				break batchLoop
			}
			d := item
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer func() { <-sem }()
				defer func() {
					if r := recover(); r != nil {
						w.logRecoveredPanic("webhook_delivery", r, slog.String("delivery_id", d.ID), slog.String("webhook_id", d.WebhookID))
						w.releaseDeliveryLease(ctx, d)
					}
				}()
				w.handleClaimedDelivery(ctx, d, whCache, &statsMu, stats)
			}()
		}
		wg.Wait()

		if len(deliveries) < webhookBatchSize {
			return
		}
	}
}

type webhookCacheEntry struct {
	wh       *domain.Webhook
	notFound bool
}

// batchWebhookCache deduplicates GetByIDAnySite lookups across concurrent deliveries
// in a single worker batch. Transient errors are never cached so retry behavior is unchanged.
type batchWebhookCache struct {
	store store.WebhookStore
	mu    sync.RWMutex
	items map[string]webhookCacheEntry
}

func newBatchWebhookCache(st store.WebhookStore) *batchWebhookCache {
	return &batchWebhookCache{
		store: st,
		items: make(map[string]webhookCacheEntry),
	}
}

func (c *batchWebhookCache) Get(ctx context.Context, webhookID string) (*domain.Webhook, error) {
	if c == nil {
		return nil, store.ErrNotFound
	}
	c.mu.RLock()
	entry, ok := c.items[webhookID]
	c.mu.RUnlock()
	if ok {
		if entry.notFound {
			return nil, store.ErrNotFound
		}
		return entry.wh, nil
	}

	wh, err := c.store.GetByIDAnySite(ctx, webhookID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			c.mu.Lock()
			c.items[webhookID] = webhookCacheEntry{notFound: true}
			c.mu.Unlock()
		}
		return nil, err
	}

	c.mu.Lock()
	c.items[webhookID] = webhookCacheEntry{wh: wh}
	c.mu.Unlock()
	return wh, nil
}

func (w *Worker) handleClaimedDelivery(ctx context.Context, d domain.WebhookDelivery, whCache *batchWebhookCache, statsMu *sync.Mutex, stats *RunStats) {
	st := w.engine.Store()
	leaseToken := d.LeaseToken

	completeDelivery := func(updated *domain.WebhookDelivery) bool {
		saveCtx, saveCancel := detachedSaveCtx(ctx)
		defer saveCancel()
		ok, err := st.Webhooks().CompleteDeliveryWithLease(saveCtx, updated, leaseToken)
		if err != nil {
			w.logger.Warn("worker_update_delivery_error", slog.String("delivery_id", updated.ID), slog.Any("error", err))
			return false
		}
		return ok
	}

	if ctx.Err() != nil {
		w.releaseDeliveryLease(ctx, d)
		return
	}

	wh, err := whCache.Get(ctx, d.WebhookID)
	if err != nil {
		if ctx.Err() != nil {
			w.releaseDeliveryLease(ctx, d)
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			d.Attempts++
			d.Status = domain.WebhookDeliveryStatusDeadLetter
			d.LastError = "webhook subscription no longer exists"
			d.UpdatedAt = w.engine.Now()
			if completeDelivery(&d) {
				statsMu.Lock()
				stats.WebhooksDeadLettered++
				statsMu.Unlock()
				w.incOutboxDelivery("dlq")
			}
			return
		}
		w.logger.Warn("worker_webhook_lookup_transient_error", slog.String("webhook_id", d.WebhookID), slog.String("delivery_id", d.ID), slog.Any("error", err))
		w.releaseDeliveryLease(ctx, d)
		return
	}
	if !wh.Enabled {
		d.Attempts++
		d.Status = domain.WebhookDeliveryStatusDeadLetter
		d.LastError = "webhook subscription is disabled"
		d.UpdatedAt = w.engine.Now()
		if completeDelivery(&d) {
			statsMu.Lock()
			stats.WebhooksDeadLettered++
			statsMu.Unlock()
			w.incOutboxDelivery("dlq")
		}
		return
	}

	secret, err := w.engine.DecryptWebhookSecretForWebhook(ctx, wh)
	if err != nil {
		attemptNow := w.engine.Now()
		d.Attempts++
		d.LastError = fmt.Sprintf("failed to decrypt signing secret: %v", err)
		d.UpdatedAt = attemptNow.UTC()
		maxAttempts := d.MaxAttempts
		if maxAttempts <= 0 {
			maxAttempts = domain.DefaultWebhookMaxAttempts
		}
		isDLQ := d.Attempts >= maxAttempts
		if isDLQ {
			d.Status = domain.WebhookDeliveryStatusDeadLetter
		} else {
			d.Status = domain.WebhookDeliveryStatusFailed
			d.NextAttemptAt = attemptNow.Add(retryBackoff(d.Attempts))
		}
		if completeDelivery(&d) {
			statsMu.Lock()
			if isDLQ {
				stats.WebhooksDeadLettered++
			} else {
				stats.WebhooksFailed++
			}
			statsMu.Unlock()
			if isDLQ {
				w.incOutboxDelivery("dlq")
			} else {
				w.incOutboxDelivery("retry")
			}
		}
		return
	}

	customHeaders, hdrErr := w.engine.DecryptWebhookHeadersForWebhook(ctx, wh)
	if hdrErr != nil {
		attemptNow := w.engine.Now()
		d.Attempts++
		d.LastError = fmt.Sprintf("failed to decrypt custom headers: %v", hdrErr)
		d.UpdatedAt = attemptNow.UTC()
		maxAttempts := d.MaxAttempts
		if maxAttempts <= 0 {
			maxAttempts = domain.DefaultWebhookMaxAttempts
		}
		isDLQ := d.Attempts >= maxAttempts
		if isDLQ {
			d.Status = domain.WebhookDeliveryStatusDeadLetter
		} else {
			d.Status = domain.WebhookDeliveryStatusFailed
			d.NextAttemptAt = attemptNow.Add(retryBackoff(d.Attempts))
		}
		if completeDelivery(&d) {
			statsMu.Lock()
			if isDLQ {
				stats.WebhooksDeadLettered++
			} else {
				stats.WebhooksFailed++
			}
			statsMu.Unlock()
			if isDLQ {
				w.incOutboxDelivery("dlq")
			} else {
				w.incOutboxDelivery("retry")
			}
		}
		return
	}

	// Always use the freshly loaded webhook URL (so URL updates apply to retries/replays)
	// and current attempt timestamp for HMAC signing and backoff calculation.
	if strings.TrimSpace(wh.URL) != "" {
		d.RequestURL = wh.URL
	}
	attemptNow := w.engine.Now()
	statusCode, sendErr := w.deliverWebhookHTTP(ctx, &d, secret, customHeaders, attemptNow)

	if sendErr != nil && ctx.Err() != nil {
		// Local shutdown or lease loss: release lease without burning delivery attempts.
		w.releaseDeliveryLease(ctx, d)
		return
	}

	d.Attempts++
	d.HTTPStatus = statusCode
	d.UpdatedAt = attemptNow.UTC()

	if sendErr == nil {
		d.Status = domain.WebhookDeliveryStatusDelivered
		d.LastError = ""
		deliveredAt := attemptNow.UTC()
		d.DeliveredAt = &deliveredAt
		if completeDelivery(&d) {
			statsMu.Lock()
			stats.WebhooksDelivered++
			statsMu.Unlock()
			w.incOutboxDelivery("success")
		}
		return
	}

	d.LastError = sendErr.Error()
	maxAttempts := d.MaxAttempts
	if maxAttempts <= 0 {
		maxAttempts = domain.DefaultWebhookMaxAttempts
	}
	isDLQ := d.Attempts >= maxAttempts
	if isDLQ {
		d.Status = domain.WebhookDeliveryStatusDeadLetter
	} else {
		d.Status = domain.WebhookDeliveryStatusFailed
		d.NextAttemptAt = attemptNow.Add(retryBackoff(d.Attempts))
	}
	if completeDelivery(&d) {
		statsMu.Lock()
		if isDLQ {
			stats.WebhooksDeadLettered++
		} else {
			stats.WebhooksFailed++
		}
		statsMu.Unlock()
		if isDLQ {
			w.incOutboxDelivery("dlq")
		} else {
			w.incOutboxDelivery("retry")
		}
	}
}

func (w *Worker) deliverWebhookHTTP(ctx context.Context, d *domain.WebhookDelivery, secret string, customHeaders map[string]string, now time.Time) (int, error) {
	if err := validateWebhookTargetURL(d.RequestURL, w.cfg.WebhookAllowPrivateIPs); err != nil {
		return 0, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.RequestURL, bytes.NewReader(d.Payload))
	if err != nil {
		return 0, err
	}
	// Apply user-configured custom headers first so OvertCMS protocol/signature headers always take precedence.
	for k, v := range customHeaders {
		lower := strings.ToLower(strings.TrimSpace(k))
		if lower == "" || lower == "host" || lower == "content-length" || lower == "transfer-encoding" ||
			lower == "connection" || lower == "content-type" || lower == "user-agent" || strings.HasPrefix(lower, "x-overtcms-") {
			continue
		}
		req.Header.Set(k, v)
	}
	ts := strconv.FormatInt(now.UTC().Unix(), 10)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "OvertCMS-Webhook/1.0")
	req.Header.Set("X-OvertCMS-Signature", ComputeWebhookSignature(secret, ts, d.Payload))
	req.Header.Set("X-OvertCMS-Event", d.EventType)
	req.Header.Set("X-OvertCMS-Delivery-ID", d.ID)
	req.Header.Set("X-OvertCMS-Timestamp", ts)

	resp, err := w.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Errorf("webhook target returned HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

// ComputeWebhookSignature computes the canonical "sha256=<hex>" HMAC-SHA-256 signature header
// over "<timestamp>.<payload>" so the timestamp is cryptographically bound against replay attacks.
func ComputeWebhookSignature(secret, timestamp string, payload []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(timestamp))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(payload)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func parseStrictWebhookTimestamp(raw string) (int64, bool) {
	ts := strings.TrimSpace(raw)
	if len(ts) == 0 {
		return 0, false
	}
	for i := 0; i < len(ts); i++ {
		if ts[i] < '0' || ts[i] > '9' {
			return 0, false
		}
	}
	sec, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return 0, false
	}
	return sec, true
}

// VerifyWebhookSignature validates an incoming X-OvertCMS-Signature header in constant time
// against the accompanying X-OvertCMS-Timestamp header and raw request payload.
func VerifyWebhookSignature(secret, timestamp string, payload []byte, signatureHeader string) bool {
	ts := strings.TrimSpace(timestamp)
	if secret == "" || signatureHeader == "" {
		return false
	}
	if _, ok := parseStrictWebhookTimestamp(ts); !ok {
		return false
	}
	expected := ComputeWebhookSignature(secret, ts, payload)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(strings.TrimSpace(signatureHeader))) == 1
}

// VerifyWebhookSignatureWithTolerance validates an incoming X-OvertCMS-Signature header in
// constant time and verifies that its Unix timestamp is within maxAge of now.
func VerifyWebhookSignatureWithTolerance(secret, timestamp string, payload []byte, signature string, now time.Time, maxAge time.Duration) bool {
	if maxAge <= 0 {
		return false
	}
	sec, ok := parseStrictWebhookTimestamp(timestamp)
	if !ok {
		return false
	}
	if !VerifyWebhookSignature(secret, timestamp, payload, signature) {
		return false
	}
	diff := now.UTC().Sub(time.Unix(sec, 0).UTC())
	if diff < 0 {
		diff = -diff
	}
	return diff <= maxAge
}

func retryBackoff(attempt int) time.Duration {
	switch attempt {
	case 1:
		return 15 * time.Second
	case 2:
		return 1 * time.Minute
	case 3:
		return 5 * time.Minute
	case 4:
		return 15 * time.Minute
	default:
		return 30 * time.Minute
	}
}

func validateWebhookTargetURL(rawURL string, allowPrivate bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return fmt.Errorf("webhook ssrf blocked: invalid url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("webhook ssrf blocked: scheme %q not allowed", u.Scheme)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return errors.New("webhook ssrf blocked: empty host")
	}
	if !allowPrivate {
		lowerHost := strings.ToLower(strings.TrimSuffix(host, "."))
		if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") {
			return errors.New("webhook ssrf blocked: host resolved to a disallowed IP address")
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			if addr.Zone() != "" || !media.IsPublicIP(addr.AsSlice()) {
				return errors.New("webhook ssrf blocked: host resolved to a disallowed IP address")
			}
		}
	}
	return nil
}

func buildWebhookHTTPClient(allowPrivate bool) *http.Client {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	dialContext := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if allowPrivate {
			return dialer.DialContext(ctx, network, addr)
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("webhook ssrf blocked: invalid addr %q", addr)
		}
		if parsedAddr, err := netip.ParseAddr(host); err == nil {
			if parsedAddr.Zone() != "" || !media.IsPublicIP(parsedAddr.AsSlice()) {
				return nil, errors.New("webhook ssrf blocked: host resolved to a disallowed IP address")
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(parsedAddr.Unmap().String(), port))
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("webhook dns resolution failed for %q", host)
		}
		for _, ipAddr := range ips {
			if ipAddr.Zone != "" || !media.IsPublicIP(ipAddr.IP) {
				return nil, errors.New("webhook ssrf blocked: host resolved to a disallowed IP address")
			}
		}
		var lastErr error
		for _, ipAddr := range ips {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ipAddr.IP.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}

	return &http.Client{
		Timeout: defaultWebhookHTTPTimeout,
		Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           dialContext,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          16,
			MaxIdleConnsPerHost:   webhookDeliveryWorkers,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: defaultWebhookHTTPTimeout,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

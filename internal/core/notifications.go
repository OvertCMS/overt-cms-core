package core

import (
	"context"
	"fmt"
	"log/slog"
	"net/mail"
	"runtime/debug"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
)

const (
	// maxAsyncNotificationConcurrency caps concurrent outbound async SMTP notification goroutines.
	maxAsyncNotificationConcurrency = 16
	// maxAsyncNotificationQueueDepth caps queued outbound notifications awaiting a free SMTP worker.
	maxAsyncNotificationQueueDepth = 256
	// defaultNotificationTimeout bounds each asynchronous notification SMTP delivery attempt.
	defaultNotificationTimeout = 10 * time.Second
	// defaultCriticalEnqueueTimeout bounds SendBlockingContext when caller ctx has no deadline.
	defaultCriticalEnqueueTimeout = 5 * time.Second
	// defaultCriticalDrainGrace bounds how long Close waits for queued critical mail before canceling.
	defaultCriticalDrainGrace = 1500 * time.Millisecond
)

type notificationJob struct {
	to       string
	subject  string
	body     string
	critical bool
}

// notificationSender abstracts plain-text email delivery for NotificationDispatcher.
type notificationSender interface {
	IsVerified() bool
	SendPlainText(ctx context.Context, to, subject, body string) error
}

// NotificationDispatcher manages bounded asynchronous notification delivery
// with panic recovery, a non-blocking path for best-effort alerts, a bounded FIFO queue
// with blocking enqueue for critical mail (e.g. password resets), and clean draining on Close.
type NotificationDispatcher struct {
	sender             notificationSender
	logger             *slog.Logger
	timeout            time.Duration
	criticalDrainGrace time.Duration

	mu                    sync.Mutex
	closed                bool
	canceled              bool
	rejectCh              chan struct{}
	closeCh               chan struct{}
	criticalPending       int
	criticalDrained       chan struct{}
	criticalDrainedClosed bool
	nextOpID              uint64
	cancels               map[uint64]context.CancelFunc
	cancelPeak            int
	wg                    sync.WaitGroup
	sem                   chan struct{}
	queueSlots            chan struct{}
	criticalQueue         []notificationJob
}

// NewNotificationDispatcher constructs a NotificationDispatcher with the default concurrency limit and timeout.
func NewNotificationDispatcher(sender notificationSender, logger *slog.Logger) *NotificationDispatcher {
	return newNotificationDispatcher(sender, logger, maxAsyncNotificationConcurrency, defaultNotificationTimeout)
}

func newNotificationDispatcher(sender notificationSender, logger *slog.Logger, maxConcurrency int, timeout time.Duration) *NotificationDispatcher {
	if logger == nil {
		logger = slog.Default()
	}
	if maxConcurrency <= 0 {
		maxConcurrency = maxAsyncNotificationConcurrency
	}
	if timeout <= 0 {
		timeout = defaultNotificationTimeout
	}
	return &NotificationDispatcher{
		sender:             sender,
		logger:             logger,
		timeout:            timeout,
		criticalDrainGrace: defaultCriticalDrainGrace,
		rejectCh:           make(chan struct{}),
		closeCh:            make(chan struct{}),
		criticalDrained:    make(chan struct{}),
		cancels:            make(map[uint64]context.CancelFunc),
		sem:                make(chan struct{}, maxConcurrency),
		queueSlots:         make(chan struct{}, maxAsyncNotificationQueueDepth),
	}
}

// Send enqueues a plain-text notification email in a detached bounded goroutine when the sender is verified.
// It returns true if the notification was scheduled, or false if skipped, dropped at capacity, or closed.
func (d *NotificationDispatcher) Send(to, subject, body string) bool {
	return d.SendContext(context.Background(), to, subject, body)
}

// SendContext enqueues a best-effort plain-text notification email in a detached bounded goroutine
// inheriting non-cancellation values from ctx when the sender is verified.
func (d *NotificationDispatcher) SendContext(ctx context.Context, to, subject, body string) bool {
	if d == nil || d.sender == nil || !d.sender.IsVerified() {
		return false
	}
	recipient := strings.TrimSpace(to)
	if recipient == "" {
		return false
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return false
	}
	select {
	case d.sem <- struct{}{}:
	default:
		d.mu.Unlock()
		d.logger.Warn("dropping async notification email: concurrency limit reached",
			slog.String("to", redactEmail(recipient)),
			slog.String("subject", subject),
			slog.Int("max_concurrency", cap(d.sem)),
		)
		return false
	}
	d.wg.Add(1)
	d.mu.Unlock()

	d.spawnWorker(context.WithoutCancel(ctx), notificationJob{
		to:      recipient,
		subject: subject,
		body:    body,
	})
	return true
}

// SendBlockingContext enqueues a critical plain-text notification email (such as password reset).
// If all SMTP worker slots are busy, it queues onto the bounded critical FIFO queue (blocking up
// to ctx's deadline when the queue itself is full) instead of dropping concurrent requests.
func (d *NotificationDispatcher) SendBlockingContext(ctx context.Context, to, subject, body string) bool {
	if d == nil || d.sender == nil || !d.sender.IsVerified() {
		return false
	}
	recipient := strings.TrimSpace(to)
	if recipient == "" {
		return false
	}

	job := notificationJob{
		to:       recipient,
		subject:  subject,
		body:     body,
		critical: true,
	}
	detachedCtx := context.WithoutCancel(ctx)

	// Fast path: claim a free worker slot directly if available.
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return false
	}
	select {
	case d.sem <- struct{}{}:
		d.criticalPending++
		d.wg.Add(1)
		d.mu.Unlock()
		d.spawnWorker(detachedCtx, job)
		return true
	default:
	}
	d.mu.Unlock()

	// All workers are busy: wait for a bounded critical queue slot (with default timeout
	// when caller ctx has no deadline so callers can never block indefinitely).
	enqueueCtx := ctx
	var enqueueCancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		enqueueCtx, enqueueCancel = context.WithTimeout(ctx, defaultCriticalEnqueueTimeout)
		defer enqueueCancel()
	}
	select {
	case <-d.rejectCh:
		return false
	case <-enqueueCtx.Done():
		return false
	case d.queueSlots <- struct{}{}:
	}

	// Atomically enqueue onto criticalQueue and ensure a worker is running under d.mu
	// so a job can never be stranded between the last worker exiting and enqueueing.
	d.mu.Lock()
	if d.closed {
		<-d.queueSlots
		d.mu.Unlock()
		return false
	}
	d.criticalQueue = append(d.criticalQueue, job)
	d.criticalPending++
	spawn := false
	select {
	case d.sem <- struct{}{}:
		d.wg.Add(1)
		spawn = true
	default:
	}
	d.mu.Unlock()

	if spawn {
		go d.runWorker(detachedCtx, nil)
	}
	return true
}

func (d *NotificationDispatcher) spawnWorker(ctx context.Context, first notificationJob) {
	firstCopy := first
	go d.runWorker(ctx, &firstCopy)
}

func (d *NotificationDispatcher) runWorker(ctx context.Context, first *notificationJob) {
	defer d.wg.Done()
	if first != nil {
		d.deliverOne(ctx, *first)
		if first.critical {
			d.finishCritical()
		}
	}
	for {
		d.mu.Lock()
		if d.canceled || len(d.criticalQueue) == 0 {
			<-d.sem
			d.mu.Unlock()
			return
		}
		job := d.criticalQueue[0]
		d.criticalQueue[0] = notificationJob{}
		d.criticalQueue = d.criticalQueue[1:]
		if len(d.criticalQueue) == 0 {
			d.criticalQueue = nil
		}
		<-d.queueSlots
		d.mu.Unlock()

		d.deliverOne(ctx, job)
		if job.critical {
			d.finishCritical()
		}
	}
}

func (d *NotificationDispatcher) finishCritical() {
	d.mu.Lock()
	if d.criticalPending > 0 {
		d.criticalPending--
	}
	if d.closed && d.criticalPending == 0 && !d.criticalDrainedClosed {
		d.criticalDrainedClosed = true
		close(d.criticalDrained)
	}
	d.mu.Unlock()
}

func (d *NotificationDispatcher) deliverOne(parentCtx context.Context, job notificationJob) {
	defer func() {
		if rec := recover(); rec != nil {
			d.logger.Error("panic recovered in async notification email",
				slog.String("to", redactEmail(job.to)),
				slog.String("subject", job.subject),
				slog.Any("panic", rec),
				slog.String("stack", string(debug.Stack())),
			)
		}
	}()

	sendCtx, cancel := context.WithTimeout(parentCtx, d.timeout)
	defer cancel()

	// Register cancel so Close() cancels sendCtx immediately without a per-notification watcher goroutine.
	opID, registered := d.registerCancel(cancel)
	if !registered {
		cancel()
	} else {
		defer d.unregisterCancel(opID)
	}

	if err := d.sender.SendPlainText(sendCtx, job.to, job.subject, job.body); err != nil {
		d.logger.Warn("failed to send notification email",
			slog.String("to", redactEmail(job.to)),
			slog.String("subject", job.subject),
			slog.Any("error", err),
		)
	}
}

// redactEmail masks the local-part of an email address (e.g. "user@domain.com" -> "u***@domain.com")
// so recipient PII is not written verbatim into structured logs.
func redactEmail(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if parsed, err := mail.ParseAddress(s); err == nil && parsed.Address != "" {
		s = parsed.Address
	}
	at := strings.LastIndex(s, "@")
	if at <= 0 || at == len(s)-1 {
		return "***"
	}
	local := s[:at]
	domainPart := s[at+1:]
	firstRune, _ := utf8.DecodeRuneInString(local)
	if firstRune == utf8.RuneError {
		return "***@" + domainPart
	}
	return string(firstRune) + "***@" + domainPart
}

func (d *NotificationDispatcher) registerCancel(cancel context.CancelFunc) (uint64, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.canceled {
		return 0, false
	}
	if d.cancels == nil {
		d.cancels = make(map[uint64]context.CancelFunc)
	}
	d.nextOpID++
	id := d.nextOpID
	d.cancels[id] = cancel
	if len(d.cancels) > d.cancelPeak {
		d.cancelPeak = len(d.cancels)
	}
	return id, true
}

func (d *NotificationDispatcher) unregisterCancel(id uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cancels == nil {
		return
	}
	delete(d.cancels, id)
	d.cancels = compactMapIfSparse(d.cancels, &d.cancelPeak)
}

// Close rejects new notifications, allows queued critical notifications a bounded grace
// window to drain, then cancels any remaining in-flight sends and waits for all workers to exit.
// Calling Close multiple times is safe and idempotent.
func (d *NotificationDispatcher) Close() {
	if d == nil {
		return
	}
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		d.wg.Wait()
		return
	}
	d.closed = true
	close(d.rejectCh)
	waitCritical := d.criticalPending > 0
	if !waitCritical && !d.criticalDrainedClosed {
		d.criticalDrainedClosed = true
		close(d.criticalDrained)
	}
	grace := d.criticalDrainGrace
	d.mu.Unlock()

	if waitCritical && grace > 0 {
		timer := time.NewTimer(grace)
		select {
		case <-d.criticalDrained:
			timer.Stop()
		case <-timer.C:
		}
	}

	d.mu.Lock()
	var (
		active  map[uint64]context.CancelFunc
		dropped []notificationJob
	)
	if !d.canceled {
		d.canceled = true
		close(d.closeCh)
		if len(d.criticalQueue) > 0 {
			dropped = make([]notificationJob, len(d.criticalQueue))
			copy(dropped, d.criticalQueue)
		}
		for len(d.criticalQueue) > 0 {
			d.criticalQueue[0] = notificationJob{}
			d.criticalQueue = d.criticalQueue[1:]
			<-d.queueSlots
		}
		d.criticalQueue = nil
		active = d.cancels
		d.cancels = nil
		d.cancelPeak = 0
	}
	d.mu.Unlock()

	for _, job := range dropped {
		d.logger.Error("dropping queued critical notification email on shutdown after drain grace expired",
			slog.String("to", redactEmail(job.to)),
			slog.String("subject", job.subject),
		)
	}

	for _, cancel := range active {
		cancel()
	}

	d.wg.Wait()
}

// sendNotificationAsync delivers a plain-text notification email in a detached bounded worker
// when SMTP is verified. Failures and panics are logged and never affect the primary mutation.
func (e *Engine) sendNotificationAsync(ctx context.Context, to, subject, body string) {
	if e.notifications == nil {
		return
	}
	e.notifications.SendContext(ctx, to, subject, body)
}

// sendNotificationBlocking enqueues a critical plain-text notification email (such as password
// reset) onto the bounded notification queue, waiting up to ctx's deadline instead of dropping bursts.
func (e *Engine) sendNotificationBlocking(ctx context.Context, to, subject, body string) {
	if e.notifications == nil {
		return
	}
	e.notifications.SendBlockingContext(ctx, to, subject, body)
}

func (e *Engine) notifyAgentKillSwitch(ctx context.Context, site *domain.Site, paused bool) {
	if site == nil || e.mailer == nil || !e.mailer.IsVerified() {
		return
	}
	org, err := e.store.Organizations().GetByID(ctx, site.OrganizationID)
	if err != nil || org == nil || !org.Notifications.AgentKillSwitchAlerts {
		return
	}
	users, err := e.store.Users().ListByOrg(ctx, site.OrganizationID)
	if err != nil {
		return
	}
	actor := ActorFromContext(ctx)
	stateVerb := "resumed"
	if paused {
		stateVerb = "paused"
	}
	subject := fmt.Sprintf("AI Agent writes %s on site %s", stateVerb, site.Name)
	body := fmt.Sprintf(
		"Hello,\n\nAI Agent writes have been %s on site %q (%s) in organization %q.\n\nInitiated by: %s\nTime (UTC): %s\n",
		stateVerb,
		site.Name,
		site.Slug,
		org.Name,
		actor.Name,
		e.now().UTC().Format(time.RFC3339),
	)
	for _, u := range users {
		if u.Status != domain.UserStatusActive {
			continue
		}
		if u.Role != auth.RoleOwner && u.Role != auth.RoleAdmin {
			continue
		}
		e.sendNotificationAsync(ctx, u.Email, subject, body)
	}
}

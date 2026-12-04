package core

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"
)

type stubNotificationSender struct {
	verified bool
	sendFn   func(ctx context.Context, to, subject, body string) error
}

func (s *stubNotificationSender) IsVerified() bool {
	return s.verified
}

func (s *stubNotificationSender) SendPlainText(ctx context.Context, to, subject, body string) error {
	if s.sendFn != nil {
		return s.sendFn(ctx, to, subject, body)
	}
	return nil
}

type syncedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newTestSlog(buf *syncedBuffer) *slog.Logger {
	return slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func TestNotificationDispatcherBoundedConcurrency(t *testing.T) {
	defer goleak.VerifyNone(t)

	const limit = 3
	started := make(chan struct{}, limit)
	release := make(chan struct{})
	var active atomic.Int32
	var maxObserved atomic.Int32
	var delivered atomic.Int32

	sender := &stubNotificationSender{
		verified: true,
		sendFn: func(ctx context.Context, to, subject, body string) error {
			cur := active.Add(1)
			for {
				prev := maxObserved.Load()
				if cur <= prev || maxObserved.CompareAndSwap(prev, cur) {
					break
				}
			}
			started <- struct{}{}
			<-release
			active.Add(-1)
			delivered.Add(1)
			return nil
		},
	}

	var logBuf syncedBuffer
	d := newNotificationDispatcher(sender, newTestSlog(&logBuf), limit, 5*time.Second)

	for i := 0; i < limit; i++ {
		if !d.Send("ops@example.com", "Alert", "Body") {
			t.Fatalf("expected send %d to be enqueued", i)
		}
	}
	for i := 0; i < limit; i++ {
		<-started
	}

	// Additional sends beyond maxConcurrency must drop immediately without blocking.
	if d.Send("ops@example.com", "Overflow 1", "Body") {
		t.Fatal("expected overflow notification 1 to be dropped")
	}
	if d.Send("ops@example.com", "Overflow 2", "Body") {
		t.Fatal("expected overflow notification 2 to be dropped")
	}

	close(release)
	d.Close()

	if got := delivered.Load(); got != limit {
		t.Fatalf("expected %d delivered notifications, got %d", limit, got)
	}
	if got := maxObserved.Load(); got > limit {
		t.Fatalf("expected max concurrency <= %d, got %d", limit, got)
	}
	logs := logBuf.String()
	if !strings.Contains(logs, "dropping async notification email: concurrency limit reached") {
		t.Fatalf("expected drop warning log, got: %s", logs)
	}
	if !strings.Contains(logs, "max_concurrency=3") {
		t.Fatalf("expected max_concurrency=3 in drop log, got: %s", logs)
	}
}

func TestNotificationDispatcherPanicRecovery(t *testing.T) {
	defer goleak.VerifyNone(t)

	var calls atomic.Int32
	sender := &stubNotificationSender{
		verified: true,
		sendFn: func(ctx context.Context, to, subject, body string) error {
			if calls.Add(1) == 1 {
				panic("simulated smtp panic")
			}
			return nil
		},
	}

	var logBuf syncedBuffer
	// Concurrency of 1 ensures the semaphore slot is freed after panic recovery.
	d := newNotificationDispatcher(sender, newTestSlog(&logBuf), 1, 5*time.Second)

	if !d.Send("ops@example.com", "First", "Will panic") {
		t.Fatal("expected first send to be enqueued")
	}

	// Wait until the panicking goroutine finishes and frees the single semaphore slot.
	deadline := time.Now().Add(2 * time.Second)
	for !d.Send("ops@example.com", "Second", "Should succeed") {
		if time.Now().After(deadline) {
			t.Fatal("semaphore slot was not released after panic recovery")
		}
		time.Sleep(5 * time.Millisecond)
	}

	d.Close()

	if got := calls.Load(); got != 2 {
		t.Fatalf("expected 2 send calls, got %d", got)
	}
	logs := logBuf.String()
	if !strings.Contains(logs, "panic recovered in async notification email") {
		t.Fatalf("expected panic recovery log, got: %s", logs)
	}
	if !strings.Contains(logs, "simulated smtp panic") {
		t.Fatalf("expected panic value in log, got: %s", logs)
	}
}

func TestNotificationDispatcherCloseCancelsInFlightAndDrains(t *testing.T) {
	defer goleak.VerifyNone(t)

	const inFlight = 4
	started := make(chan struct{}, inFlight)
	var canceledCount atomic.Int32

	sender := &stubNotificationSender{
		verified: true,
		sendFn: func(ctx context.Context, to, subject, body string) error {
			started <- struct{}{}
			<-ctx.Done()
			if errors.Is(ctx.Err(), context.Canceled) {
				canceledCount.Add(1)
			}
			return ctx.Err()
		},
	}

	var logBuf syncedBuffer
	// Long timeout proves Close() cancels in-flight sends immediately rather than waiting for timeout.
	d := newNotificationDispatcher(sender, newTestSlog(&logBuf), inFlight, 30*time.Second)

	for i := 0; i < inFlight; i++ {
		if !d.Send("ops@example.com", "Slow Alert", "Body") {
			t.Fatalf("expected send %d to be enqueued", i)
		}
	}
	for i := 0; i < inFlight; i++ {
		<-started
	}

	start := time.Now()
	d.Close()
	elapsed := time.Since(start)
	// Second Close must be a safe, idempotent no-op.
	d.Close()

	if elapsed > 2*time.Second {
		t.Fatalf("Close() took too long (%v); expected immediate cancellation", elapsed)
	}
	if got := canceledCount.Load(); got != inFlight {
		t.Fatalf("expected %d canceled in-flight sends, got %d", inFlight, got)
	}
	if d.Send("ops@example.com", "After Close", "Ignored") {
		t.Fatal("expected Send after Close to return false")
	}
	if !strings.Contains(logBuf.String(), "failed to send notification email") {
		t.Fatalf("expected send error warning log, got: %s", logBuf.String())
	}
}

func TestNotificationDispatcherDefaultsGuardsAndConcurrentClose(t *testing.T) {
	defer goleak.VerifyNone(t)

	// Nil receiver guards.
	var nilDispatcher *NotificationDispatcher
	if nilDispatcher.Send("ops@example.com", "Subj", "Body") {
		t.Fatal("expected nil dispatcher Send to return false")
	}
	nilDispatcher.Close()

	// Unverified sender and blank recipient guards.
	unverified := &stubNotificationSender{verified: false}
	dUnverified := NewNotificationDispatcher(unverified, nil)
	if cap(dUnverified.sem) != maxAsyncNotificationConcurrency {
		t.Fatalf("expected default concurrency %d, got %d", maxAsyncNotificationConcurrency, cap(dUnverified.sem))
	}
	if dUnverified.Send("ops@example.com", "Subj", "Body") {
		t.Fatal("expected unverified sender Send to return false")
	}
	dUnverified.Close()

	var logBuf syncedBuffer
	verified := &stubNotificationSender{
		verified: true,
		sendFn: func(ctx context.Context, to, subject, body string) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(5 * time.Millisecond):
				return errors.New("smtp temporary failure")
			}
		},
	}
	d := NewNotificationDispatcher(verified, newTestSlog(&logBuf))
	if d.Send("   ", "Blank", "Body") {
		t.Fatal("expected blank recipient Send to return false")
	}

	// Stress concurrent Send() and Close() under -race.
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 10; j++ {
				d.Send("ops@example.com", "Stress", "Body")
			}
		}()
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			time.Sleep(2 * time.Millisecond)
			d.Close()
		}()
	}
	close(start)
	wg.Wait()
}

func TestNotificationDispatcherCancelRegistryCompactionAndCleanClose(t *testing.T) {
	defer goleak.VerifyNone(t)

	const burst = 300
	started := make(chan struct{}, burst)
	release := make(chan struct{})

	sender := &stubNotificationSender{
		verified: true,
		sendFn: func(ctx context.Context, to, subject, body string) error {
			started <- struct{}{}
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	}

	var logBuf syncedBuffer
	d := newNotificationDispatcher(sender, newTestSlog(&logBuf), burst, 10*time.Second)

	for i := 0; i < burst; i++ {
		if !d.Send("ops@example.com", "Burst", "Body") {
			t.Fatalf("expected burst send %d enqueued", i)
		}
	}
	for i := 0; i < burst; i++ {
		<-started
	}

	d.mu.Lock()
	activeAtPeak := len(d.cancels)
	peakObserved := d.cancelPeak
	ptrAtPeak := reflect.ValueOf(d.cancels).Pointer()
	d.mu.Unlock()
	if activeAtPeak != burst || peakObserved != burst {
		t.Fatalf("expected %d active cancels at peak, got len=%d peak=%d", burst, activeAtPeak, peakObserved)
	}

	// Let all burst sends finish; defer unregisterCancel must drain and compact d.cancels.
	close(release)
	deadline := time.Now().Add(3 * time.Second)
	for {
		d.mu.Lock()
		n := len(d.cancels)
		peak := d.cancelPeak
		ptrNow := reflect.ValueOf(d.cancels).Pointer()
		d.mu.Unlock()
		if n == 0 {
			if peak != 0 {
				t.Fatalf("expected cancelPeak reset to 0 after empty compaction, got %d", peak)
			}
			if ptrNow == ptrAtPeak {
				t.Fatal("expected cancels map to be compacted after burst drained to 0")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for cancels map to drain, remaining=%d", n)
		}
		time.Sleep(5 * time.Millisecond)
	}

	d.Close()
	d.mu.Lock()
	nilAfterClose := d.cancels == nil
	d.mu.Unlock()
	if !nilAfterClose {
		t.Fatal("expected cancels map to be nil after Close")
	}
}

func TestNotificationDispatcherRedactsRecipientEmailsInLogs(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, tc := range []struct {
		raw  string
		want string
	}{
		{raw: "", want: ""},
		{raw: "alice@example.com", want: "a***@example.com"},
		{raw: "u@domain.com", want: "u***@domain.com"},
		{raw: "  Bob <bob.smith@corp.example.org> ", want: "b***@corp.example.org"},
		{raw: "not-an-email", want: "***"},
		{raw: "@domain.com", want: "***"},
		{raw: "user@", want: "***"},
	} {
		if got := redactEmail(tc.raw); got != tc.want {
			t.Errorf("redactEmail(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	const secretEmail = "sensitive.user@private-corp.example"
	const redactedEmail = "s***@private-corp.example"

	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var call atomic.Int32
	sender := &stubNotificationSender{
		verified: true,
		sendFn: func(ctx context.Context, to, subject, body string) error {
			switch call.Add(1) {
			case 1:
				started <- struct{}{}
				<-release
				return errors.New("smtp failure")
			default:
				panic("boom")
			}
		},
	}

	var logBuf syncedBuffer
	d := newNotificationDispatcher(sender, newTestSlog(&logBuf), 1, 5*time.Second)

	// 1. Occupy the single worker slot, trigger overflow drop warning, then release to trigger send-error warning.
	if !d.Send(secretEmail, "First", "Body") {
		t.Fatal("expected first send enqueued")
	}
	<-started
	if d.Send(secretEmail, "Dropped", "Body") {
		t.Fatal("expected overflow send dropped")
	}
	close(release)

	// 2. Wait for slot and trigger panic recovery error log.
	deadline := time.Now().Add(2 * time.Second)
	for !d.Send(secretEmail, "Panic", "Body") {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for worker slot")
		}
		time.Sleep(5 * time.Millisecond)
	}
	d.Close()

	logs := logBuf.String()
	if strings.Contains(logs, secretEmail) {
		t.Fatalf("L9 PII LEAK: raw recipient email %q appeared in notification logs:\n%s", secretEmail, logs)
	}
	if !strings.Contains(logs, redactedEmail) {
		t.Fatalf("expected redacted recipient %q in notification logs:\n%s", redactedEmail, logs)
	}
	for _, msg := range []string{
		"dropping async notification email: concurrency limit reached",
		"failed to send notification email",
		"panic recovered in async notification email",
	} {
		if !strings.Contains(logs, msg) {
			t.Fatalf("expected log message %q in:\n%s", msg, logs)
		}
	}
}

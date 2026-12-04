package ratelimit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"go.uber.org/goleak"
)

func newTestRedisClient(addr string) *redis.Client {
	return redis.NewClient(&redis.Options{
		Addr:                  addr,
		Protocol:              2,
		DisableIdentity:       true,
		ContextTimeoutEnabled: true,
	})
}

func TestRedisLimiterCapsSlidingWindowAndOverflow(t *testing.T) {
	defer goleak.VerifyNone(t)

	ctx := context.Background()
	mr := miniredis.RunT(t)
	defer mr.Close()
	client := newTestRedisClient(mr.Addr())
	defer func() { _ = client.Close() }()

	now := time.Date(2026, 5, 1, 14, 30, 20, 0, time.UTC)
	rl := NewRedisLimiterWithClock(client, func() time.Time { return now })

	// RPM sliding window.
	if ok, _, err := rl.AllowRequest(ctx, "key-1", 2); err != nil || !ok {
		t.Fatalf("expected req 1 allowed, got ok=%v err=%v", ok, err)
	}
	if ok, _, err := rl.AllowRequest(ctx, "key-1", 2); err != nil || !ok {
		t.Fatalf("expected req 2 allowed, got ok=%v err=%v", ok, err)
	}
	if ok, retry, err := rl.AllowRequest(ctx, "key-1", 2); err != nil || ok || retry <= 0 {
		t.Fatalf("expected req 3 denied with retry>0, got ok=%v retry=%d err=%v", ok, retry, err)
	}

	// Daily write cap.
	if ok, err := rl.AllowDailyWrite(ctx, "key-1", 2); err != nil || !ok {
		t.Fatalf("expected write 1 allowed, got ok=%v err=%v", ok, err)
	}
	if ok, err := rl.AllowDailyWrite(ctx, "key-1", 2); err != nil || !ok {
		t.Fatalf("expected write 2 allowed, got ok=%v err=%v", ok, err)
	}
	if ok, err := rl.AllowDailyWrite(ctx, "key-1", 2); err != nil || ok {
		t.Fatalf("expected write 3 denied, got ok=%v err=%v", ok, err)
	}

	// Atomic batch writes.
	if ok, err := rl.AllowDailyWriteN(ctx, "batch-key", 3, 5); err != nil || !ok {
		t.Fatalf("expected batch 3 allowed, got ok=%v err=%v", ok, err)
	}
	if ok, err := rl.AllowDailyWriteN(ctx, "batch-key", 3, 5); err != nil || ok {
		t.Fatalf("expected batch 3 denied when 3+3>5, got ok=%v err=%v", ok, err)
	}
	if ok, err := rl.AllowDailyWriteN(ctx, "batch-key", 2, 5); err != nil || !ok {
		t.Fatalf("expected batch 2 allowed after denied batch 3, got ok=%v err=%v", ok, err)
	}

	// Daily media bytes cap (denied write must not burn quota).
	if ok, err := rl.AllowDailyMediaBytes(ctx, "key-1", 600, 1000); err != nil || !ok {
		t.Fatalf("expected 600 bytes allowed, got ok=%v err=%v", ok, err)
	}
	if ok, err := rl.AllowDailyMediaBytes(ctx, "key-1", 500, 1000); err != nil || ok {
		t.Fatalf("expected 600+500 bytes denied, got ok=%v err=%v", ok, err)
	}
	if ok, err := rl.AllowDailyMediaBytes(ctx, "key-1", 400, 1000); err != nil || !ok {
		t.Fatalf("expected 400 bytes allowed after denied 500, got ok=%v err=%v", ok, err)
	}

	// Overflow guards before Lua.
	if ok, err := rl.AllowDailyMediaBytes(ctx, "r-media", 1, 100); err != nil || !ok {
		t.Fatalf("expected 1 byte allowed, got ok=%v err=%v", ok, err)
	}
	if ok, err := rl.AllowDailyMediaBytes(ctx, "r-media", math.MaxInt64, 100); err != nil || ok {
		t.Fatalf("expected math.MaxInt64 denied before Lua, got ok=%v err=%v", ok, err)
	}
	if ok, err := rl.AllowDailyMediaBytes(ctx, "r-media", 99, 100); err != nil || !ok {
		t.Fatalf("expected remaining 99 bytes allowed, got ok=%v err=%v", ok, err)
	}

	if ok, err := rl.AllowDailyWriteN(ctx, "r-write", 1, 10); err != nil || !ok {
		t.Fatalf("expected 1 write allowed, got ok=%v err=%v", ok, err)
	}
	if ok, err := rl.AllowDailyWriteN(ctx, "r-write", math.MaxInt, 10); err != nil || ok {
		t.Fatalf("expected math.MaxInt writes denied before Lua, got ok=%v err=%v", ok, err)
	}
	if ok, err := rl.AllowDailyWriteN(ctx, "r-write", 9, 10); err != nil || !ok {
		t.Fatalf("expected remaining 9 writes allowed, got ok=%v err=%v", ok, err)
	}

	// AllowWindow multi-hit, TTL check, and SCRIPT FLUSH NOSCRIPT fallback.
	now = time.Date(2026, 11, 25, 14, 0, 10, 0, time.UTC)
	if ok, retry, err := rl.AllowWindow(ctx, "login:bob", 2, 30*time.Second); err != nil || !ok || retry != 0 {
		t.Fatalf("expected hit 1 allowed, got ok=%v retry=%d err=%v", ok, retry, err)
	}
	if err := client.ScriptFlush(ctx).Err(); err != nil {
		t.Fatalf("ScriptFlush: %v", err)
	}
	if ok, retry, err := rl.AllowWindow(ctx, "login:bob", 2, 30*time.Second); err != nil || !ok || retry != 0 {
		t.Fatalf("expected hit 2 allowed after ScriptFlush, got ok=%v retry=%d err=%v", ok, retry, err)
	}
	if ok, retry, err := rl.AllowWindow(ctx, "login:bob", 2, 30*time.Second); err != nil || ok || retry != 20 {
		t.Fatalf("expected hit 3 denied with retry=20, got ok=%v retry=%d err=%v", ok, retry, err)
	}

	bucket := now.Unix() / 30
	winKey := fmt.Sprintf("overtcms:rl:win:{30:login:bob}:%d", bucket)
	if ttl := mr.TTL(winKey); ttl != 65*time.Second {
		t.Fatalf("expected sliding-window TTL == 65s, got %v", ttl)
	}

	// Sub-second window clamps to 1s; sliding window blocks boundary burst.
	if ok, _, err := rl.AllowWindow(ctx, "once:tok", 1, 200*time.Millisecond); err != nil || !ok {
		t.Fatalf("expected first single-use allowed, got ok=%v err=%v", ok, err)
	}
	if ok, retry, err := rl.AllowWindow(ctx, "once:tok", 1, 200*time.Millisecond); err != nil || ok || retry != 1 {
		t.Fatalf("expected second single-use denied with retry=1, got ok=%v retry=%d err=%v", ok, retry, err)
	}
	now = now.Add(time.Second)
	if ok, retry, err := rl.AllowWindow(ctx, "once:tok", 1, 200*time.Millisecond); err != nil || ok || retry < 1 {
		t.Fatalf("expected sliding window to block boundary burst at +1s, got ok=%v retry=%d err=%v", ok, retry, err)
	}
	now = now.Add(time.Second)
	if ok, _, err := rl.AllowWindow(ctx, "once:tok", 1, 200*time.Millisecond); err != nil || !ok {
		t.Fatalf("expected single-use allowed after sliding window elapsed, got ok=%v err=%v", ok, err)
	}

	// Boundary burst protection across minute boundary for both AllowWindow and AllowRequest.
	now = time.Date(2026, 11, 28, 14, 0, 59, 900_000_000, time.UTC)
	for i := 0; i < 5; i++ {
		if ok, retry, err := rl.AllowWindow(ctx, "mfa:user1", 5, time.Minute); err != nil || !ok || retry != 0 {
			t.Fatalf("pre-boundary attempt %d: ok=%v retry=%d err=%v", i+1, ok, retry, err)
		}
	}
	now = now.Add(200 * time.Millisecond)
	if ok, retry, err := rl.AllowWindow(ctx, "mfa:user1", 5, time.Minute); err != nil || ok || retry < 1 {
		t.Fatalf("expected sliding window to block boundary burst at +200ms, got ok=%v retry=%d err=%v", ok, retry, err)
	}

	now = time.Date(2026, 11, 28, 15, 0, 59, 900_000_000, time.UTC)
	for i := 0; i < 3; i++ {
		if ok, _, err := rl.AllowRequest(ctx, "api-key-1", 3); err != nil || !ok {
			t.Fatalf("rpm attempt %d: ok=%v err=%v", i+1, ok, err)
		}
	}
	now = now.Add(200 * time.Millisecond)
	if ok, retry, err := rl.AllowRequest(ctx, "api-key-1", 3); err != nil || ok || retry < 1 {
		t.Fatalf("expected RPM sliding window to block boundary burst at +200ms, got ok=%v retry=%d err=%v", ok, retry, err)
	}

	// Disabled limits allow cleanly even with nil client.
	var nilRL *RedisLimiter
	if ok, retry, err := nilRL.AllowRequest(ctx, "k", 0); err != nil || !ok || retry != 0 {
		t.Fatalf("nil AllowRequest disabled limit: ok=%v retry=%d err=%v", ok, retry, err)
	}
	if _, _, err := nilRL.AllowRequest(ctx, "k", 10); !errors.Is(err, ErrNilClient) {
		t.Fatalf("expected ErrNilClient on nil RedisLimiter with active limit, got %v", err)
	}
	if ok, retry, err := rl.AllowWindow(ctx, "mfa:user1", 5, 0); err != nil || !ok || retry != 0 {
		t.Fatalf("expected window<=0 allowed, got ok=%v retry=%d err=%v", ok, retry, err)
	}

	// Propagated canceled context fails immediately.
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := rl.AllowRequest(canceledCtx, "ctx-key", 10); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled from AllowRequest, got %v", err)
	}
}

type failingBackend struct {
	err   error
	calls int
}

func (f *failingBackend) AllowRequest(context.Context, string, int) (bool, int, error) {
	f.calls++
	return false, 0, f.err
}
func (f *failingBackend) AllowDailyWrite(context.Context, string, int) (bool, error) {
	f.calls++
	return false, f.err
}
func (f *failingBackend) AllowDailyWriteN(context.Context, string, int, int) (bool, error) {
	f.calls++
	return false, f.err
}
func (f *failingBackend) AllowDailyMediaBytes(context.Context, string, int64, int64) (bool, error) {
	f.calls++
	return false, f.err
}
func (f *failingBackend) AllowWindow(context.Context, string, int, time.Duration) (bool, int, error) {
	f.calls++
	return false, 0, f.err
}

func TestFallbackLimiterComposesAnyBackendAndDegradesGracefully(t *testing.T) {
	// go-redis/v9's ConnPool.tryDial sleeps 1s before checking pool closure when a
	// connection fails after mr.Close(); ignore only that third-party pool backoff goroutine.
	defer goleak.VerifyNone(t,
		goleak.IgnoreAnyFunction("github.com/redis/go-redis/v9/internal/pool.(*ConnPool).tryDial"),
	)

	ctx := context.Background()

	t.Run("falls back to MemoryLimiter when miniredis stops and rate-limits warning logs", func(t *testing.T) {
		mr := miniredis.RunT(t)
		defer mr.Close()
		client := newTestRedisClient(mr.Addr())
		defer func() { _ = client.Close() }()

		now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
		var logBuf bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

		fl := NewFallbackLimiter(
			NewRedisLimiterWithClock(client, func() time.Time { return now }),
			NewMemoryLimiterWithClock(func() time.Time { return now }),
			logger,
		)

		// While Redis is healthy, requests are tracked in Redis.
		if ok, _ := fl.AllowRequest(ctx, "k1", 2); !ok {
			t.Fatal("expected req 1 allowed via Redis")
		}
		if ok, _ := fl.AllowRequest(ctx, "k1", 2); !ok {
			t.Fatal("expected req 2 allowed via Redis")
		}
		if ok, _ := fl.AllowRequest(ctx, "k1", 2); ok {
			t.Fatal("expected req 3 denied via Redis")
		}
		if logBuf.Len() != 0 {
			t.Fatalf("expected no warning logs while Redis is healthy, got %q", logBuf.String())
		}

		// Kill Redis -> FallbackLimiter degrades gracefully to fallback Limiter and logs once!
		mr.Close()
		if ok, _ := fl.AllowRequest(ctx, "k-down", 1); !ok {
			t.Fatal("expected first fallback AllowRequest allowed")
		}
		if ok, _ := fl.AllowRequest(ctx, "k-down", 1); ok {
			t.Fatal("expected second fallback AllowRequest denied")
		}
		if !fl.AllowDailyWrite(ctx, "k-down", 1) || fl.AllowDailyWrite(ctx, "k-down", 1) {
			t.Fatal("expected fallback AllowDailyWrite to enforce cap 1")
		}
		if !fl.AllowDailyWriteN(ctx, "k-down-n", 2, 2) || fl.AllowDailyWriteN(ctx, "k-down-n", 1, 2) {
			t.Fatal("expected fallback AllowDailyWriteN to enforce cap 2")
		}
		if !fl.AllowDailyMediaBytes(ctx, "k-down-m", 10, 10) || fl.AllowDailyMediaBytes(ctx, "k-down-m", 1, 10) {
			t.Fatal("expected fallback AllowDailyMediaBytes to enforce cap 10")
		}
		if ok, _ := fl.AllowWindow(ctx, "k-down-w", 1, time.Minute); !ok {
			t.Fatal("expected first fallback AllowWindow allowed")
		}
		if ok, retry := fl.AllowWindow(ctx, "k-down-w", 1, time.Minute); ok || retry < 1 {
			t.Fatalf("expected second fallback AllowWindow denied, got ok=%v retry=%d", ok, retry)
		}

		// Warning should have been emitted once (rate-limited across all 9 fallback calls).
		warnCount := strings.Count(logBuf.String(), "primary rate limiter backend error")
		if warnCount != 1 {
			t.Fatalf("expected exactly 1 rate-limited warning log, got %d (%q)", warnCount, logBuf.String())
		}
	})

	t.Run("accepts arbitrary Backend and Limiter implementations and nil safety", func(t *testing.T) {
		var nilFL *FallbackLimiter
		if ok, retry := nilFL.AllowRequest(ctx, "k", 10); !ok || retry != 0 {
			t.Fatalf("nil FallbackLimiter.AllowRequest: ok=%v retry=%d", ok, retry)
		}
		if !nilFL.AllowDailyWrite(ctx, "k", 10) || !nilFL.AllowDailyWriteN(ctx, "k", 1, 10) || !nilFL.AllowDailyMediaBytes(ctx, "k", 10, 100) {
			t.Fatal("nil FallbackLimiter daily methods expected true")
		}
		if ok, retry := nilFL.AllowWindow(ctx, "k", 10, time.Minute); !ok || retry != 0 {
			t.Fatalf("nil FallbackLimiter.AllowWindow: ok=%v retry=%d", ok, retry)
		}

		primary := &failingBackend{err: errors.New("synthetic transport failure")}
		fallback := NewMemoryLimiter()
		fl := NewFallbackLimiter(primary, fallback, slog.Default())
		if ok, _ := fl.AllowRequest(ctx, "custom-key", 1); !ok {
			t.Fatal("expected custom fallback AllowRequest allowed")
		}
		if primary.calls != 1 {
			t.Fatalf("expected primary called once, got %d", primary.calls)
		}
		if ok, _ := fl.AllowRequest(ctx, "custom-key", 1); ok {
			t.Fatal("expected custom fallback AllowRequest denied on 2nd hit")
		}
	})
}

func TestRedisLimiterNormalizesIPv6Prefix(t *testing.T) {
	mr := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	defer func() { _ = client.Close() }()

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	rl := NewRedisLimiterWithClock(client, func() time.Time { return now })
	ctx := context.Background()

	// Different IPv6 host identifiers in the same /64 MUST share one Redis rate-limit bucket.
	if ok, _, err := rl.AllowRequest(ctx, "ip:2001:db8:cafe:1::1001", 1); err != nil || !ok {
		t.Fatalf("first AllowRequest failed: ok=%v err=%v", ok, err)
	}
	if ok, retry, err := rl.AllowRequest(ctx, "ip:2001:db8:cafe:1::9999", 1); err != nil || ok || retry < 1 {
		t.Fatalf("expected second host in same IPv6 /64 to be rate-limited, got ok=%v retry=%d err=%v", ok, retry, err)
	}

	// Same /64 grouping across AllowWindow, AllowDailyWriteN, and AllowDailyMediaBytes.
	if ok, _, err := rl.AllowWindow(ctx, "auth:login:2001:db8:abcd:2::1", 1, time.Minute); err != nil || !ok {
		t.Fatalf("first AllowWindow failed: ok=%v err=%v", ok, err)
	}
	if ok, retry, err := rl.AllowWindow(ctx, "auth:login:[2001:db8:abcd:2::ff]:443", 1, time.Minute); err != nil || ok || retry < 1 {
		t.Fatalf("expected same /64 in AllowWindow to be denied, got ok=%v retry=%d err=%v", ok, retry, err)
	}

	if ok, err := rl.AllowDailyWriteN(ctx, "ip:2001:db8:beef:3::1", 1, 1); err != nil || !ok {
		t.Fatalf("first AllowDailyWriteN failed: ok=%v err=%v", ok, err)
	}
	if ok, err := rl.AllowDailyWriteN(ctx, "ip:2001:db8:beef:3::2", 1, 1); err != nil || ok {
		t.Fatalf("expected same /64 in AllowDailyWriteN to be denied, got ok=%v err=%v", ok, err)
	}

	if ok, err := rl.AllowDailyMediaBytes(ctx, "ip:2001:db8:dead:4::1", 50, 50); err != nil || !ok {
		t.Fatalf("first AllowDailyMediaBytes failed: ok=%v err=%v", ok, err)
	}
	if ok, err := rl.AllowDailyMediaBytes(ctx, "ip:2001:db8:dead:4::2", 1, 50); err != nil || ok {
		t.Fatalf("expected same /64 in AllowDailyMediaBytes to be denied, got ok=%v err=%v", ok, err)
	}
}

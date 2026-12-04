package ratelimit

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"
)

var _ Limiter = (*FallbackLimiter)(nil)

const defaultFallbackWarnInterval = 30 * time.Second

// FallbackLimiter composes any distributed Backend (e.g. RedisLimiter) with any
// fallback Limiter (e.g. MemoryLimiter). When the primary backend returns an error,
// it logs a rate-limited structured warning and delegates seamlessly to the fallback.
type FallbackLimiter struct {
	primary      Backend
	fallback     Limiter
	logger       *slog.Logger
	warnInterval time.Duration
	lastWarnNano atomic.Int64
}

// NewFallbackLimiter constructs a FallbackLimiter wrapping primary with fallback.
// If fallback is nil, a default MemoryLimiter is used; if logger is nil, slog.Default() is used.
func NewFallbackLimiter(primary Backend, fallback Limiter, logger *slog.Logger) *FallbackLimiter {
	if fallback == nil {
		fallback = NewMemoryLimiter()
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &FallbackLimiter{
		primary:      primary,
		fallback:     fallback,
		logger:       logger,
		warnInterval: defaultFallbackWarnInterval,
	}
}

func (f *FallbackLimiter) warnFallback(op string, err error) {
	if f == nil || f.logger == nil || err == nil {
		return
	}
	interval := f.warnInterval
	if interval <= 0 {
		interval = defaultFallbackWarnInterval
	}
	nowNano := time.Now().UnixNano()
	prev := f.lastWarnNano.Load()
	if prev != 0 && nowNano-prev < interval.Nanoseconds() {
		return
	}
	if !f.lastWarnNano.CompareAndSwap(prev, nowNano) {
		return
	}
	f.logger.Warn("primary rate limiter backend error; falling back to local limiter",
		slog.String("op", op),
		slog.Any("error", err),
	)
}

func (f *FallbackLimiter) AllowRequest(ctx context.Context, keyID string, rpm int) (bool, int) {
	if f == nil {
		return true, 0
	}
	if f.primary != nil {
		allowed, retryAfter, err := f.primary.AllowRequest(ctx, keyID, rpm)
		if err == nil {
			return allowed, retryAfter
		}
		f.warnFallback("allow_request", err)
		if f.fallback == nil {
			return false, 1
		}
	}
	if f.fallback != nil {
		return f.fallback.AllowRequest(ctx, keyID, rpm)
	}
	return true, 0
}

func (f *FallbackLimiter) AllowDailyWrite(ctx context.Context, keyID string, dailyCap int) bool {
	if f == nil {
		return true
	}
	if f.primary != nil {
		allowed, err := f.primary.AllowDailyWrite(ctx, keyID, dailyCap)
		if err == nil {
			return allowed
		}
		f.warnFallback("allow_daily_write", err)
		if f.fallback == nil {
			return false
		}
	}
	if f.fallback != nil {
		return f.fallback.AllowDailyWrite(ctx, keyID, dailyCap)
	}
	return true
}

func (f *FallbackLimiter) AllowDailyWriteN(ctx context.Context, keyID string, count int, dailyCap int) bool {
	if f == nil {
		return true
	}
	if f.primary != nil {
		allowed, err := f.primary.AllowDailyWriteN(ctx, keyID, count, dailyCap)
		if err == nil {
			return allowed
		}
		f.warnFallback("allow_daily_write_n", err)
		if f.fallback == nil {
			return false
		}
	}
	if f.fallback != nil {
		return f.fallback.AllowDailyWriteN(ctx, keyID, count, dailyCap)
	}
	return true
}

func (f *FallbackLimiter) AllowDailyMediaBytes(ctx context.Context, keyID string, bytes int64, dailyCap int64) bool {
	if f == nil {
		return true
	}
	if f.primary != nil {
		allowed, err := f.primary.AllowDailyMediaBytes(ctx, keyID, bytes, dailyCap)
		if err == nil {
			return allowed
		}
		f.warnFallback("allow_daily_media_bytes", err)
		if f.fallback == nil {
			return false
		}
	}
	if f.fallback != nil {
		return f.fallback.AllowDailyMediaBytes(ctx, keyID, bytes, dailyCap)
	}
	return true
}

func (f *FallbackLimiter) AllowWindow(ctx context.Context, keyID string, limit int, window time.Duration) (bool, int) {
	if f == nil {
		return true, 0
	}
	if f.primary != nil {
		allowed, retryAfter, err := f.primary.AllowWindow(ctx, keyID, limit, window)
		if err == nil {
			return allowed, retryAfter
		}
		f.warnFallback("allow_window", err)
		if f.fallback == nil {
			return false, 1
		}
	}
	if f.fallback != nil {
		return f.fallback.AllowWindow(ctx, keyID, limit, window)
	}
	return true, 0
}

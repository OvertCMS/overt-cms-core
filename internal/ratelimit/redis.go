package ratelimit

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/redis/go-redis/v9"
)

const defaultRedisOpTimeout = 2 * time.Second

// atomicCapIncrScript performs atomic cap-check + INCRBY + EXPIRE with zero rollback races
// via EVALSHA with automatic NOSCRIPT fallback.
// KEYS[1] = counter key
// ARGV[1] = delta (non-negative integer)
// ARGV[2] = cap (positive integer)
// ARGV[3] = ttlSeconds (positive integer)
// Returns 1 if allowed and incremented, 0 if denied (counter untouched).
var atomicCapIncrScript = redis.NewScript(`
local cur = tonumber(redis.call('GET', KEYS[1]) or '0')
local delta = tonumber(ARGV[1])
local cap = tonumber(ARGV[2])
local ttl = tonumber(ARGV[3])
if delta > cap or cur > cap - delta then
	return 0
end
local newVal = redis.call('INCRBY', KEYS[1], delta)
if newVal == delta or redis.call('TTL', KEYS[1]) < 0 then
	redis.call('EXPIRE', KEYS[1], ttl)
end
return 1
`)

// slidingWindowCapScript implements an atomic weighted two-window sliding counter
// using exact integer arithmetic to eliminate 2x fixed-window boundary bursts.
// KEYS[1] = current window bucket key (same hash tag as KEYS[2])
// KEYS[2] = previous window bucket key
// ARGV[1] = limit (positive integer)
// ARGV[2] = windowMs (positive integer)
// ARGV[3] = remainingMs in current bucket (1..windowMs)
// ARGV[4] = ttlSeconds (2*windowSec + 5 so previous bucket survives full next window)
// Returns {allowed (1 or 0), retryAfterSec}.
var slidingWindowCapScript = redis.NewScript(`
local cur = tonumber(redis.call('GET', KEYS[1]) or '0')
local prev = tonumber(redis.call('GET', KEYS[2]) or '0')
local limit = tonumber(ARGV[1])
local windowMs = tonumber(ARGV[2])
local remMs = tonumber(ARGV[3])
local ttl = tonumber(ARGV[4])
if prev * remMs + (cur + 1) * windowMs > limit * windowMs then
	if cur >= limit or prev == 0 then
		local retry = math.ceil(remMs / 1000)
		if retry < 1 then retry = 1 end
		return {0, retry}
	end
	local avail = (limit - cur - 1) * windowMs
	local targetRem = math.floor(avail / prev)
	local waitMs = remMs - targetRem
	local retry = math.ceil(waitMs / 1000)
	if retry < 1 then retry = 1 end
	return {0, retry}
end
local newVal = redis.call('INCRBY', KEYS[1], 1)
if newVal == 1 or redis.call('TTL', KEYS[1]) < 0 then
	redis.call('EXPIRE', KEYS[1], ttl)
end
return {1, 0}
`)

var _ Backend = (*RedisLimiter)(nil)

// RedisLimiter implements Backend backed by atomic Redis/Valkey Lua scripts via go-redis/v9.
type RedisLimiter struct {
	client redis.UniversalClient
	now    func() time.Time
}

// NewRedisLimiter creates a Redis-backed rate-limiting Backend using wall-clock UTC time.
func NewRedisLimiter(client redis.UniversalClient) *RedisLimiter {
	return NewRedisLimiterWithClock(client, nil)
}

// NewRedisLimiterWithClock creates a Redis-backed rate-limiting Backend with an injectable clock.
func NewRedisLimiterWithClock(client redis.UniversalClient, nowFn func() time.Time) *RedisLimiter {
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &RedisLimiter{
		client: client,
		now:    nowFn,
	}
}

func (l *RedisLimiter) safeNow() time.Time {
	if l != nil && l.now != nil {
		return l.now().UTC()
	}
	return time.Now().UTC()
}

func opContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, defaultRedisOpTimeout)
}

func (l *RedisLimiter) evalSlidingWindow(
	ctx context.Context,
	curKey, prevKey string,
	limit int,
	windowMs, remMs, ttlSec int64,
) (allowed bool, retryAfter int, err error) {
	opCtx, cancel := opContext(ctx)
	defer cancel()

	res, err := slidingWindowCapScript.Run(
		opCtx,
		l.client,
		[]string{curKey, prevKey},
		limit,
		windowMs,
		remMs,
		ttlSec,
	).Int64Slice()
	if err != nil {
		return false, 0, err
	}
	if len(res) < 2 {
		return false, 0, fmt.Errorf("ratelimit: unexpected sliding window script response len=%d", len(res))
	}
	return res[0] == 1, int(res[1]), nil
}

func (l *RedisLimiter) AllowRequest(ctx context.Context, keyID string, rpm int) (bool, int, error) {
	if rpm <= 0 || keyID == "" {
		return true, 0, nil
	}
	if l == nil || l.client == nil {
		return false, 0, ErrNilClient
	}
	keyID = NormalizeRateLimitKey(keyID)

	const windowSec int64 = 60
	const windowMs int64 = windowSec * 1000
	now := l.safeNow()
	nowMs := now.UnixMilli()
	bucket := floorDivInt64(nowMs, windowMs)
	elapsedMs := nowMs - bucket*windowMs
	remMs := windowMs - elapsedMs
	if remMs < 1 {
		remMs = 1
	}

	prefix := "overtcms:rl:rpm:{" + keyID + "}:"
	curKey := prefix + strconv.FormatInt(bucket, 10)
	prevKey := prefix + strconv.FormatInt(bucket-1, 10)

	return l.evalSlidingWindow(ctx, curKey, prevKey, rpm, windowMs, remMs, 2*windowSec+5)
}

func (l *RedisLimiter) AllowWindow(ctx context.Context, keyID string, limit int, window time.Duration) (bool, int, error) {
	if limit <= 0 || keyID == "" || window <= 0 {
		return true, 0, nil
	}
	if l == nil || l.client == nil {
		return false, 0, ErrNilClient
	}
	keyID = NormalizeRateLimitKey(keyID)

	effWindow := window
	if effWindow < time.Second {
		effWindow = time.Second
	}
	windowSec := int64(effWindow / time.Second)
	if effWindow%time.Second != 0 {
		windowSec++
	}
	if windowSec < 1 {
		windowSec = 1
	}
	windowMs := windowSec * 1000

	now := l.safeNow()
	nowMs := now.UnixMilli()
	bucket := floorDivInt64(nowMs, windowMs)
	elapsedMs := nowMs - bucket*windowMs
	remMs := windowMs - elapsedMs
	if remMs < 1 {
		remMs = 1
	}

	prefix := "overtcms:rl:win:{" + strconv.FormatInt(windowSec, 10) + ":" + keyID + "}:"
	curKey := prefix + strconv.FormatInt(bucket, 10)
	prevKey := prefix + strconv.FormatInt(bucket-1, 10)

	return l.evalSlidingWindow(ctx, curKey, prevKey, limit, windowMs, remMs, 2*windowSec+5)
}

func (l *RedisLimiter) AllowDailyWrite(ctx context.Context, keyID string, dailyCap int) (bool, error) {
	return l.AllowDailyWriteN(ctx, keyID, 1, dailyCap)
}

func (l *RedisLimiter) AllowDailyWriteN(ctx context.Context, keyID string, count int, dailyCap int) (bool, error) {
	if dailyCap <= 0 || keyID == "" || count <= 0 {
		return true, nil
	}
	if count > dailyCap {
		return false, nil
	}
	if l == nil || l.client == nil {
		return false, ErrNilClient
	}
	keyID = NormalizeRateLimitKey(keyID)

	day := l.safeNow().Format("2006-01-02")
	redisKey := "overtcms:rl:writes:" + keyID + ":" + day

	opCtx, cancel := opContext(ctx)
	defer cancel()

	allowed, err := atomicCapIncrScript.Run(
		opCtx,
		l.client,
		[]string{redisKey},
		count,
		dailyCap,
		90000,
	).Int64()
	if err != nil {
		return false, err
	}
	return allowed == 1, nil
}

func (l *RedisLimiter) AllowDailyMediaBytes(ctx context.Context, keyID string, bytes int64, dailyCap int64) (bool, error) {
	if dailyCap <= 0 || keyID == "" {
		return true, nil
	}
	if bytes <= 0 {
		return true, nil
	}
	if bytes > dailyCap {
		return false, nil
	}
	if l == nil || l.client == nil {
		return false, ErrNilClient
	}
	keyID = NormalizeRateLimitKey(keyID)

	day := l.safeNow().Format("2006-01-02")
	redisKey := "overtcms:rl:media:" + keyID + ":" + day

	opCtx, cancel := opContext(ctx)
	defer cancel()

	allowed, err := atomicCapIncrScript.Run(
		opCtx,
		l.client,
		[]string{redisKey},
		bytes,
		dailyCap,
		90000,
	).Int64()
	if err != nil {
		return false, err
	}
	return allowed == 1, nil
}

func floorDivInt64(a, b int64) int64 {
	q := a / b
	if a%b != 0 && (a < 0) != (b < 0) {
		q--
	}
	return q
}

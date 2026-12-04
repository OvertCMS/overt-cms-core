package ratelimit

import (
	"container/list"
	"context"
	"math"
	"sort"
	"strings"
	"sync"
	"time"
)

var _ Limiter = (*MemoryLimiter)(nil)

const (
	maxRateLimiterKeys       = 10000
	rateLimiterSweepInterval = time.Minute
	mapCompactEmptyMinPeak   = 256
	mapCompactSparseMinPeak  = 1024
)

func shouldCompactMap(peak, current int) bool {
	return (peak >= mapCompactEmptyMinPeak && current == 0) ||
		(peak >= mapCompactSparseMinPeak && current <= peak/4)
}

func compactMapIfSparse[K comparable, V any](m map[K]V, peak *int) map[K]V {
	if m == nil || !shouldCompactMap(*peak, len(m)) {
		return m
	}
	rebuilt := make(map[K]V, len(m))
	for k, v := range m {
		rebuilt[k] = v
	}
	*peak = len(rebuilt)
	return rebuilt
}

type dailyUsage struct {
	day        string
	writes     int
	mediaBytes int64
}

type rpmEntry struct {
	timestamps []int64 // sorted UnixNano timestamps; active entries live in timestamps[head:]
	head       int
	lruElem    *list.Element
}

type windowEntry struct {
	window     time.Duration
	timestamps []int64 // sorted UnixNano timestamps; active entries live in timestamps[head:]
	head       int
	lruElem    *list.Element
}

type windowPartition uint8

const (
	windowPartitionProtected windowPartition = iota
	windowPartitionPublic
	windowPartitionSecurity
)

// isPublicRateLimitKey identifies unauthenticated / attacker-controlled bucket keys
// so they are isolated into their own bounded, O(1)-LRU-evictable partitions and
// cannot fail-close authenticated API keys or per-user security lockouts.
func isPublicRateLimitKey(keyID string) bool {
	return strings.HasPrefix(keyID, "auth:") ||
		strings.HasPrefix(keyID, "login_email:") ||
		strings.HasPrefix(keyID, "public:") ||
		strings.HasPrefix(keyID, "ip:") ||
		strings.HasPrefix(keyID, "pw_reset_ip:") ||
		strings.HasPrefix(keyID, "pw_reset_email:") ||
		strings.HasPrefix(keyID, "pw_reset_confirm:") ||
		strings.HasPrefix(keyID, "collab_token:ip:")
}

// isSecurityRateLimitKey identifies per-user security counters (MFA lockouts,
// challenge attempt counters, TOTP confirmation, password change) that live in a
// dedicated fail-closed partition unreachable by unauthenticated traffic.
func isSecurityRateLimitKey(keyID string) bool {
	return strings.HasPrefix(keyID, "mfa_user:") ||
		strings.HasPrefix(keyID, "mfa_jti_try:") ||
		strings.HasPrefix(keyID, "totp_confirm:") ||
		strings.HasPrefix(keyID, "login_user:") ||
		strings.HasPrefix(keyID, "pw_reset_user:") ||
		strings.HasPrefix(keyID, "change_password:")
}

func classifyWindowPartition(keyID string) windowPartition {
	if isPublicRateLimitKey(keyID) {
		return windowPartitionPublic
	}
	if isSecurityRateLimitKey(keyID) {
		return windowPartitionSecurity
	}
	return windowPartitionProtected
}

// MemoryLimiter is a concurrency-safe pure-Go in-memory Limiter for single-node deployments
// and graceful degradation fallback.
type MemoryLimiter struct {
	mu                  sync.Mutex
	now                 func() time.Time
	lastSweep           time.Time
	rpm                 map[string]*rpmEntry
	rpmPeak             int
	publicRPM           map[string]*rpmEntry
	publicRPMPeak       int
	publicRPMLRU        *list.List
	daily               map[string]*dailyUsage
	dailyPeak           int
	windows             map[string]*windowEntry
	windowsPeak         int
	securityWindows     map[string]*windowEntry
	securityWindowsPeak int
	publicWindows       map[string]*windowEntry
	publicWindowsPeak   int
	publicWindowsLRU    *list.List
}

// NewMemoryLimiter constructs a MemoryLimiter using wall-clock UTC time.
func NewMemoryLimiter() *MemoryLimiter {
	return NewMemoryLimiterWithClock(nil)
}

// NewMemoryLimiterWithClock constructs a MemoryLimiter with an injectable clock for deterministic tests.
func NewMemoryLimiterWithClock(nowFn func() time.Time) *MemoryLimiter {
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &MemoryLimiter{
		now:              nowFn,
		rpm:              make(map[string]*rpmEntry),
		publicRPM:        make(map[string]*rpmEntry),
		publicRPMLRU:     list.New(),
		daily:            make(map[string]*dailyUsage),
		windows:          make(map[string]*windowEntry),
		securityWindows:  make(map[string]*windowEntry),
		publicWindows:    make(map[string]*windowEntry),
		publicWindowsLRU: list.New(),
	}
}

func (l *MemoryLimiter) rpmBucketLocked(isPublic bool) (map[string]*rpmEntry, *int) {
	if isPublic {
		if l.publicRPM == nil {
			l.publicRPM = make(map[string]*rpmEntry)
		}
		if l.publicRPMLRU == nil {
			l.publicRPMLRU = list.New()
		}
		return l.publicRPM, &l.publicRPMPeak
	}
	if l.rpm == nil {
		l.rpm = make(map[string]*rpmEntry)
	}
	return l.rpm, &l.rpmPeak
}

func (l *MemoryLimiter) windowBucketLocked(part windowPartition) (map[string]*windowEntry, *int) {
	switch part {
	case windowPartitionPublic:
		if l.publicWindows == nil {
			l.publicWindows = make(map[string]*windowEntry)
		}
		if l.publicWindowsLRU == nil {
			l.publicWindowsLRU = list.New()
		}
		return l.publicWindows, &l.publicWindowsPeak
	case windowPartitionSecurity:
		if l.securityWindows == nil {
			l.securityWindows = make(map[string]*windowEntry)
		}
		return l.securityWindows, &l.securityWindowsPeak
	default:
		if l.windows == nil {
			l.windows = make(map[string]*windowEntry)
		}
		return l.windows, &l.windowsPeak
	}
}

func (l *MemoryLimiter) touchPublicRPMLRULocked(keyID string, entry *rpmEntry) {
	if l.publicRPMLRU == nil {
		l.publicRPMLRU = list.New()
	}
	if entry.lruElem != nil {
		l.publicRPMLRU.MoveToFront(entry.lruElem)
		return
	}
	entry.lruElem = l.publicRPMLRU.PushFront(keyID)
}

func (l *MemoryLimiter) evictOldestPublicRPMLocked() {
	if l.publicRPMLRU != nil {
		for back := l.publicRPMLRU.Back(); back != nil; back = l.publicRPMLRU.Back() {
			victimKey, _ := back.Value.(string)
			l.publicRPMLRU.Remove(back)
			if ent, exists := l.publicRPM[victimKey]; exists {
				if ent != nil {
					ent.lruElem = nil
				}
				delete(l.publicRPM, victimKey)
				return
			}
		}
	}
	for k := range l.publicRPM {
		delete(l.publicRPM, k)
		return
	}
}

func (l *MemoryLimiter) touchPublicWindowLRULocked(keyID string, entry *windowEntry) {
	if l.publicWindowsLRU == nil {
		l.publicWindowsLRU = list.New()
	}
	if entry.lruElem != nil {
		l.publicWindowsLRU.MoveToFront(entry.lruElem)
		return
	}
	entry.lruElem = l.publicWindowsLRU.PushFront(keyID)
}

func (l *MemoryLimiter) evictOldestPublicWindowLocked() {
	if l.publicWindowsLRU != nil {
		for back := l.publicWindowsLRU.Back(); back != nil; back = l.publicWindowsLRU.Back() {
			victimKey, _ := back.Value.(string)
			l.publicWindowsLRU.Remove(back)
			if ent, exists := l.publicWindows[victimKey]; exists {
				if ent != nil {
					ent.lruElem = nil
				}
				delete(l.publicWindows, victimKey)
				return
			}
		}
	}
	for k := range l.publicWindows {
		delete(l.publicWindows, k)
		return
	}
}

// AllowRequest enforces a 60-second sliding-window requests-per-minute limit for keyID.
// When rpm <= 0 or keyID == "", no limit is enforced.
func (l *MemoryLimiter) AllowRequest(_ context.Context, keyID string, rpm int) (bool, int) {
	if rpm <= 0 || keyID == "" {
		return true, 0
	}
	keyID = NormalizeRateLimitKey(keyID)

	now := l.now().UTC()
	cutoff := now.Add(-time.Minute)

	l.mu.Lock()
	defer l.mu.Unlock()

	l.maybeSweepLocked(now)

	isPublic := isPublicRateLimitKey(keyID)
	bucket, peak := l.rpmBucketLocked(isPublic)

	entry, exists := bucket[keyID]
	if !exists && len(bucket) >= maxRateLimiterKeys {
		if isPublic {
			// O(1) LRU eviction prevents unauthenticated floods from stalling the global mutex
			// or fail-closing legitimate callers.
			l.evictOldestPublicRPMLocked()
		} else {
			l.sweepLocked(now)
			bucket, peak = l.rpmBucketLocked(isPublic)
			if len(bucket) >= maxRateLimiterKeys {
				// Fail closed for authenticated/protected buckets rather than evicting active limits.
				return false, 60
			}
		}
	}

	nowNano := now.UnixNano()
	cutoffNano := cutoff.UnixNano()

	var (
		timestamps []int64
		head       int
	)
	if entry != nil {
		timestamps, head = pruneTimestamps(entry.timestamps, entry.head, cutoffNano)
	}

	activeCount := len(timestamps) - head
	if activeCount >= rpm {
		oldestNano := timestamps[head]
		wait := time.Duration(oldestNano+int64(time.Minute)-nowNano) * time.Nanosecond
		retrySec := int(math.Ceil(wait.Seconds()))
		if retrySec < 1 {
			retrySec = 1
		}
		if entry == nil {
			entry = &rpmEntry{}
			bucket[keyID] = entry
			if len(bucket) > *peak {
				*peak = len(bucket)
			}
		}
		entry.timestamps = timestamps
		entry.head = head
		if isPublic {
			l.touchPublicRPMLRULocked(keyID, entry)
		}
		return false, retrySec
	}

	timestamps = appendSortedTimestamp(timestamps, head, nowNano)
	if entry == nil {
		entry = &rpmEntry{}
		bucket[keyID] = entry
		if len(bucket) > *peak {
			*peak = len(bucket)
		}
	}
	entry.timestamps = timestamps
	entry.head = head
	if isPublic {
		l.touchPublicRPMLRULocked(keyID, entry)
	}
	return true, 0
}

// AllowWindow enforces an arbitrary sliding-window rate limit for keyID over window.
// When limit <= 0, keyID == "", or window <= 0, no limit is enforced.
func (l *MemoryLimiter) AllowWindow(_ context.Context, keyID string, limit int, window time.Duration) (bool, int) {
	if limit <= 0 || keyID == "" || window <= 0 {
		return true, 0
	}
	keyID = NormalizeRateLimitKey(keyID)

	now := l.now().UTC()
	cutoff := now.Add(-window)

	l.mu.Lock()
	defer l.mu.Unlock()

	l.maybeSweepLocked(now)

	part := classifyWindowPartition(keyID)
	bucket, peak := l.windowBucketLocked(part)

	entry, exists := bucket[keyID]
	if !exists && len(bucket) >= maxRateLimiterKeys {
		if part == windowPartitionPublic {
			// O(1) LRU eviction on public buckets keeps unauthenticated floods strictly O(1).
			l.evictOldestPublicWindowLocked()
		} else {
			l.sweepLocked(now)
			bucket, peak = l.windowBucketLocked(part)
			if len(bucket) >= maxRateLimiterKeys {
				// Fail closed rather than randomly evicting active security lockouts or replay guards.
				retrySec := int(math.Ceil(window.Seconds()))
				if retrySec < 1 {
					retrySec = 1
				}
				if retrySec > 60 {
					retrySec = 60
				}
				return false, retrySec
			}
		}
	}

	nowNano := now.UnixNano()
	cutoffNano := cutoff.UnixNano()

	var (
		timestamps []int64
		head       int
	)
	if entry != nil {
		timestamps, head = pruneTimestamps(entry.timestamps, entry.head, cutoffNano)
	}

	activeCount := len(timestamps) - head
	if activeCount >= limit {
		oldestNano := timestamps[head]
		wait := time.Duration(oldestNano+int64(window)-nowNano) * time.Nanosecond
		retrySec := int(math.Ceil(wait.Seconds()))
		if retrySec < 1 {
			retrySec = 1
		}
		if entry == nil {
			entry = &windowEntry{}
			bucket[keyID] = entry
			if len(bucket) > *peak {
				*peak = len(bucket)
			}
		}
		entry.window = window
		entry.timestamps = timestamps
		entry.head = head
		if part == windowPartitionPublic {
			l.touchPublicWindowLRULocked(keyID, entry)
		}
		return false, retrySec
	}

	timestamps = appendSortedTimestamp(timestamps, head, nowNano)
	if entry == nil {
		entry = &windowEntry{}
		bucket[keyID] = entry
		if len(bucket) > *peak {
			*peak = len(bucket)
		}
	}
	entry.window = window
	entry.timestamps = timestamps
	entry.head = head
	if part == windowPartitionPublic {
		l.touchPublicWindowLRULocked(keyID, entry)
	}
	return true, 0
}

// AllowDailyWrite increments and checks keyID's UTC daily write count against dailyCap.
// When dailyCap <= 0, no cap is enforced.
func (l *MemoryLimiter) AllowDailyWrite(ctx context.Context, keyID string, dailyCap int) bool {
	return l.AllowDailyWriteN(ctx, keyID, 1, dailyCap)
}

// AllowDailyWriteN atomically charges count writes against keyID's UTC daily write cap.
// When dailyCap <= 0 or count <= 0, no cap is enforced.
func (l *MemoryLimiter) AllowDailyWriteN(_ context.Context, keyID string, count int, dailyCap int) bool {
	if dailyCap <= 0 || keyID == "" || count <= 0 {
		return true
	}
	if count > dailyCap {
		return false
	}

	now := l.now().UTC()
	day := now.Format("2006-01-02")

	l.mu.Lock()
	defer l.mu.Unlock()

	l.maybeSweepLocked(now)
	u := l.getOrResetDailyLocked(keyID, day, now)
	if u == nil {
		return false
	}
	if count > dailyCap || u.writes > dailyCap-count {
		return false
	}
	u.writes += count
	return true
}

// AllowDailyMediaBytes increments and checks keyID's UTC daily media bytes against dailyCap.
// When dailyCap <= 0, no cap is enforced.
func (l *MemoryLimiter) AllowDailyMediaBytes(_ context.Context, keyID string, bytes int64, dailyCap int64) bool {
	if dailyCap <= 0 || keyID == "" {
		return true
	}
	if bytes <= 0 {
		return true
	}
	if bytes > dailyCap {
		return false
	}

	now := l.now().UTC()
	day := now.Format("2006-01-02")

	l.mu.Lock()
	defer l.mu.Unlock()

	l.maybeSweepLocked(now)
	u := l.getOrResetDailyLocked(keyID, day, now)
	if u == nil {
		return false
	}
	if u.mediaBytes > dailyCap-bytes {
		return false
	}
	u.mediaBytes += bytes
	return true
}

func (l *MemoryLimiter) getOrResetDailyLocked(keyID, day string, now time.Time) *dailyUsage {
	if l.daily == nil {
		l.daily = make(map[string]*dailyUsage)
	}
	u, ok := l.daily[keyID]
	if !ok {
		if len(l.daily) >= maxRateLimiterKeys {
			l.sweepLocked(now)
			if len(l.daily) >= maxRateLimiterKeys {
				return nil
			}
		}
		u = &dailyUsage{day: day}
		l.daily[keyID] = u
		if len(l.daily) > l.dailyPeak {
			l.dailyPeak = len(l.daily)
		}
		return u
	}
	if u.day != day {
		u = &dailyUsage{day: day}
		l.daily[keyID] = u
	}
	return u
}

func (l *MemoryLimiter) maybeSweepLocked(now time.Time) {
	if l.lastSweep.IsZero() {
		l.lastSweep = now
		return
	}
	if now.Sub(l.lastSweep) >= rateLimiterSweepInterval {
		l.sweepLocked(now)
	}
}

func (l *MemoryLimiter) sweepLocked(now time.Time) {
	cutoff := now.Add(-time.Minute)
	sweepRPMMap(l.rpm, nil, cutoff)
	l.rpm = compactMapIfSparse(l.rpm, &l.rpmPeak)

	sweepRPMMap(l.publicRPM, l.publicRPMLRU, cutoff)
	l.publicRPM = compactMapIfSparse(l.publicRPM, &l.publicRPMPeak)

	today := now.Format("2006-01-02")
	for k, u := range l.daily {
		if u.day != today {
			delete(l.daily, k)
		}
	}
	l.daily = compactMapIfSparse(l.daily, &l.dailyPeak)

	sweepWindowMap(l.windows, nil, now)
	l.windows = compactMapIfSparse(l.windows, &l.windowsPeak)

	sweepWindowMap(l.securityWindows, nil, now)
	l.securityWindows = compactMapIfSparse(l.securityWindows, &l.securityWindowsPeak)

	sweepWindowMap(l.publicWindows, l.publicWindowsLRU, now)
	l.publicWindows = compactMapIfSparse(l.publicWindows, &l.publicWindowsPeak)

	l.lastSweep = now
}

func sweepRPMMap(m map[string]*rpmEntry, lru *list.List, cutoff time.Time) {
	cutoffNano := cutoff.UnixNano()
	for k, e := range m {
		if e == nil {
			delete(m, k)
			continue
		}
		ts, head := pruneTimestamps(e.timestamps, e.head, cutoffNano)
		if len(ts)-head == 0 {
			if lru != nil && e.lruElem != nil {
				lru.Remove(e.lruElem)
				e.lruElem = nil
			}
			delete(m, k)
		} else {
			e.timestamps = ts
			e.head = head
		}
	}
}

func sweepWindowMap(m map[string]*windowEntry, lru *list.List, now time.Time) {
	for k, e := range m {
		if e == nil {
			delete(m, k)
			continue
		}
		wCutoffNano := now.Add(-e.window).UnixNano()
		ts, head := pruneTimestamps(e.timestamps, e.head, wCutoffNano)
		if len(ts)-head == 0 {
			if lru != nil && e.lruElem != nil {
				lru.Remove(e.lruElem)
				e.lruElem = nil
			}
			delete(m, k)
		} else {
			e.timestamps = ts
			e.head = head
		}
	}
}

// pruneTimestamps drops all entries <= cutoffNano from the sorted active slice
// ts[head:] in O(1) when the head is still fresh or O(log n) when entries expired,
// compacting and shrinking backing storage only when head space or excess capacity grows large.
func pruneTimestamps(ts []int64, head int, cutoffNano int64) ([]int64, int) {
	n := len(ts)
	if head >= n {
		return shrinkTimestampSlice(ts[:0]), 0
	}
	if ts[head] <= cutoffNano {
		if ts[n-1] <= cutoffNano {
			return shrinkTimestampSlice(ts[:0]), 0
		}
		active := ts[head:]
		adv := sort.Search(len(active), func(i int) bool {
			return active[i] > cutoffNano
		})
		head += adv
	}
	activeLen := n - head
	if head >= 64 && head*2 >= n {
		copy(ts, ts[head:])
		ts = ts[:activeLen]
		head = 0
	}
	if head == 0 {
		ts = shrinkTimestampSlice(ts)
	}
	return ts, head
}

// appendSortedTimestamp appends nowNano in O(1) for monotonic clocks and falls back
// to an ordered insert if an injected test clock moves backward.
func appendSortedTimestamp(ts []int64, head int, nowNano int64) []int64 {
	if len(ts) == head || nowNano >= ts[len(ts)-1] {
		return append(ts, nowNano)
	}
	active := ts[head:]
	pos := head + sort.Search(len(active), func(i int) bool {
		return active[i] > nowNano
	})
	ts = append(ts, 0)
	copy(ts[pos+1:], ts[pos:])
	ts[pos] = nowNano
	return ts
}

func shrinkTimestampSlice(ts []int64) []int64 {
	if cap(ts) > 16 && cap(ts) > 4*len(ts) {
		shrunk := make([]int64, len(ts))
		copy(shrunk, ts)
		return shrunk
	}
	return ts
}

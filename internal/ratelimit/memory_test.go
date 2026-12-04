package ratelimit

import (
	"context"
	"fmt"
	"math"
	"reflect"
	"sync"
	"testing"
	"time"
)

func TestMemoryLimiterSlidingWindowAndDailyCaps(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	lim := NewMemoryLimiterWithClock(func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	})

	// 3 RPM limit
	for i := 0; i < 3; i++ {
		ok, retry := lim.AllowRequest(ctx, "key-1", 3)
		if !ok || retry != 0 {
			t.Fatalf("req %d expected allowed, got ok=%v retry=%d", i, ok, retry)
		}
	}
	ok, retry := lim.AllowRequest(ctx, "key-1", 3)
	if ok || retry <= 0 {
		t.Fatalf("4th req expected rate limited with retryAfter>0, got ok=%v retry=%d", ok, retry)
	}

	// Advance 61 seconds -> sliding window clears
	mu.Lock()
	now = now.Add(61 * time.Second)
	mu.Unlock()
	if ok, _ := lim.AllowRequest(ctx, "key-1", 3); !ok {
		t.Fatal("expected request allowed after sliding window elapsed")
	}

	// Daily write cap (2 writes/day)
	if !lim.AllowDailyWrite(ctx, "key-1", 2) {
		t.Fatal("expected 1st daily write allowed")
	}
	if !lim.AllowDailyWrite(ctx, "key-1", 2) {
		t.Fatal("expected 2nd daily write allowed")
	}
	if lim.AllowDailyWrite(ctx, "key-1", 2) {
		t.Fatal("expected 3rd daily write rejected")
	}

	// Daily media bytes cap (1000 bytes/day)
	if !lim.AllowDailyMediaBytes(ctx, "key-1", 600, 1000) {
		t.Fatal("expected 600 bytes allowed")
	}
	if lim.AllowDailyMediaBytes(ctx, "key-1", 500, 1000) {
		t.Fatal("expected 600+500 > 1000 bytes rejected")
	}
	if !lim.AllowDailyMediaBytes(ctx, "key-1", 400, 1000) {
		t.Fatal("expected 600+400 == 1000 bytes allowed")
	}

	// Advance to next UTC calendar day -> daily quotas reset
	mu.Lock()
	now = now.Add(24 * time.Hour)
	mu.Unlock()
	if !lim.AllowDailyWrite(ctx, "key-1", 2) {
		t.Fatal("expected daily writes reset on next UTC day")
	}
	if !lim.AllowDailyMediaBytes(ctx, "key-1", 1000, 1000) {
		t.Fatal("expected daily media bytes reset on next UTC day")
	}
}

func TestMemoryLimiterOverflowAndWindow(t *testing.T) {
	ctx := context.Background()

	t.Run("AllowDailyMediaBytes guards int64 overflow without corrupting usage", func(t *testing.T) {
		now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
		lim := NewMemoryLimiterWithClock(func() time.Time { return now })

		if !lim.AllowDailyMediaBytes(ctx, "k-media", 1, 100) {
			t.Fatal("expected initial 1 byte allowed under cap 100")
		}
		if lim.AllowDailyMediaBytes(ctx, "k-media", math.MaxInt64, 100) {
			t.Fatal("expected math.MaxInt64 bytes denied under cap 100")
		}
		lim.mu.Lock()
		gotBytes := lim.daily["k-media"].mediaBytes
		lim.mu.Unlock()
		if gotBytes != 1 {
			t.Fatalf("expected mediaBytes to remain 1 after overflow attempt, got %d", gotBytes)
		}

		// Boundary case where bytes <= dailyCap but u.mediaBytes + bytes would overflow int64.
		if !lim.AllowDailyMediaBytes(ctx, "k-max", 1, math.MaxInt64) {
			t.Fatal("expected 1 byte allowed under MaxInt64 cap")
		}
		if lim.AllowDailyMediaBytes(ctx, "k-max", math.MaxInt64, math.MaxInt64) {
			t.Fatal("expected 1 + MaxInt64 denied without int64 wraparound")
		}
		lim.mu.Lock()
		gotMaxBytes := lim.daily["k-max"].mediaBytes
		lim.mu.Unlock()
		if gotMaxBytes != 1 {
			t.Fatalf("expected k-max mediaBytes to remain 1, got %d", gotMaxBytes)
		}

		if !lim.AllowDailyMediaBytes(ctx, "k-media", 99, 100) {
			t.Fatal("expected remaining 99 bytes allowed")
		}
		if lim.AllowDailyMediaBytes(ctx, "k-media", 1, 100) {
			t.Fatal("expected 101st byte denied")
		}
		if !lim.AllowDailyMediaBytes(ctx, "k-media", 0, 100) || !lim.AllowDailyMediaBytes(ctx, "k-media", -5, 100) {
			t.Fatal("expected non-positive bytes allowed")
		}
	})

	t.Run("AllowDailyWriteN guards int overflow without corrupting usage", func(t *testing.T) {
		now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
		lim := NewMemoryLimiterWithClock(func() time.Time { return now })

		if !lim.AllowDailyWriteN(ctx, "k-write", 1, 10) {
			t.Fatal("expected initial 1 write allowed under cap 10")
		}
		if lim.AllowDailyWriteN(ctx, "k-write", math.MaxInt, 10) {
			t.Fatal("expected math.MaxInt writes denied under cap 10")
		}
		lim.mu.Lock()
		gotWrites := lim.daily["k-write"].writes
		lim.mu.Unlock()
		if gotWrites != 1 {
			t.Fatalf("expected writes to remain 1 after overflow attempt, got %d", gotWrites)
		}

		if !lim.AllowDailyWriteN(ctx, "k-wmax", 1, math.MaxInt) {
			t.Fatal("expected 1 write allowed under MaxInt cap")
		}
		if lim.AllowDailyWriteN(ctx, "k-wmax", math.MaxInt, math.MaxInt) {
			t.Fatal("expected 1 + MaxInt denied without int wraparound")
		}
		lim.mu.Lock()
		gotMaxWrites := lim.daily["k-wmax"].writes
		lim.mu.Unlock()
		if gotMaxWrites != 1 {
			t.Fatalf("expected k-wmax writes to remain 1, got %d", gotMaxWrites)
		}

		if !lim.AllowDailyWriteN(ctx, "k-write", 9, 10) {
			t.Fatal("expected remaining 9 writes allowed")
		}
		if lim.AllowDailyWriteN(ctx, "k-write", 1, 10) {
			t.Fatal("expected 11th write denied")
		}
	})

	t.Run("AllowWindow enforces multi-hit, single-use, expiry reset, and bounded map", func(t *testing.T) {
		now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
		lim := NewMemoryLimiterWithClock(func() time.Time { return now })
		var wlim Limiter = lim

		if ok, retry := wlim.AllowWindow(ctx, "", 1, time.Minute); !ok || retry != 0 {
			t.Fatalf("expected empty key allowed, got ok=%v retry=%d", ok, retry)
		}
		if ok, retry := wlim.AllowWindow(ctx, "login:a", 0, time.Minute); !ok || retry != 0 {
			t.Fatalf("expected limit<=0 allowed, got ok=%v retry=%d", ok, retry)
		}

		for i := 0; i < 3; i++ {
			if ok, retry := wlim.AllowWindow(ctx, "login:alice", 3, 15*time.Minute); !ok || retry != 0 {
				t.Fatalf("attempt %d: expected allowed, got ok=%v retry=%d", i+1, ok, retry)
			}
			now = now.Add(time.Minute)
		}
		ok, retry := wlim.AllowWindow(ctx, "login:alice", 3, 15*time.Minute)
		if ok || retry != 12*60 {
			t.Fatalf("expected denied with retry=720, got ok=%v retry=%d", ok, retry)
		}

		if ok, retry := wlim.AllowWindow(ctx, "challenge:abc", 1, 5*time.Minute); !ok || retry != 0 {
			t.Fatalf("expected first challenge use allowed, got ok=%v retry=%d", ok, retry)
		}
		if ok, retry := wlim.AllowWindow(ctx, "challenge:abc", 1, 5*time.Minute); ok || retry < 1 {
			t.Fatalf("expected replay challenge denied with positive retry, got ok=%v retry=%d", ok, retry)
		}

		now = now.Add(5*time.Minute + time.Second)
		if ok, retry := wlim.AllowWindow(ctx, "challenge:abc", 1, 5*time.Minute); !ok || retry != 0 {
			t.Fatalf("expected challenge reset after window expiry, got ok=%v retry=%d", ok, retry)
		}
		if ok, _ := wlim.AllowWindow(ctx, "login:alice", 3, 15*time.Minute); ok {
			t.Fatal("expected login:alice still blocked before 15m expiry")
		}

		now = now.Add(7 * time.Minute)
		if ok, retry := wlim.AllowWindow(ctx, "login:alice", 3, 15*time.Minute); !ok || retry != 0 {
			t.Fatalf("expected login:alice allowed after oldest entry expired, got ok=%v retry=%d", ok, retry)
		}

		for i := 0; i < maxRateLimiterKeys+50; i++ {
			wlim.AllowWindow(ctx, fmt.Sprintf("flood:%d", i), 2, 10*time.Second)
		}
		lim.mu.Lock()
		winLen := len(lim.windows)
		lim.mu.Unlock()
		if winLen > maxRateLimiterKeys {
			t.Fatalf("expected windows map bounded by %d, got %d", maxRateLimiterKeys, winLen)
		}
		now = now.Add(2 * time.Minute)
		wlim.AllowWindow(ctx, "post-sweep", 1, 10*time.Second)
		lim.mu.Lock()
		postSweepLen := len(lim.windows)
		lim.mu.Unlock()
		if postSweepLen > 5 {
			t.Fatalf("expected expired window entries swept, got %d remaining", postSweepLen)
		}
	})
}

func TestMemoryLimiterPartitionIsolationAndFailClosedCapacity(t *testing.T) {
	ctx := context.Background()

	t.Run("isolates unauthenticated floods from API keys and MFA lockouts", func(t *testing.T) {
		now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
		lim := NewMemoryLimiterWithClock(func() time.Time { return now })

		for i := 0; i < 10200; i++ {
			lim.AllowRequest(ctx, "auth:login:203.0.113."+time.Duration(i).String(), 10)
			lim.AllowWindow(ctx, "login_email:org1:user-"+time.Duration(i).String()+"@evil.test", 20, 5*time.Minute)
		}

		if ok, _ := lim.AllowRequest(ctx, "api-key-legit-1", 60); !ok {
			t.Fatal("expected authenticated API key RPM bucket to remain unaffected by unauthenticated flood")
		}
		if ok, _ := lim.AllowWindow(ctx, "mfa_user:user-legit-1", 10, 5*time.Minute); !ok {
			t.Fatal("expected mfa_user window bucket to remain unaffected by unauthenticated flood")
		}
		if ok, _ := lim.AllowRequest(ctx, "auth:login:198.51.100.42", 10); !ok {
			t.Fatal("expected public login bucket to evict oldest entry instead of global DoS")
		}
	})

	t.Run("fail-closed at capacity preserves active lockouts", func(t *testing.T) {
		now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
		lim := NewMemoryLimiterWithClock(func() time.Time { return now })

		victimKey := "mfa:victim-user"
		if ok, _ := lim.AllowWindow(ctx, victimKey, 1, 5*time.Minute); !ok {
			t.Fatal("expected first attempt on victimKey allowed")
		}
		if ok, _ := lim.AllowWindow(ctx, victimKey, 1, 5*time.Minute); ok {
			t.Fatal("expected second attempt on victimKey denied (locked out)")
		}
		for i := 0; i < maxRateLimiterKeys+50; i++ {
			_, _ = lim.AllowWindow(ctx, fmt.Sprintf("spam-win-%d", i), 10, 5*time.Minute)
		}
		if ok, _ := lim.AllowWindow(ctx, victimKey, 1, 5*time.Minute); ok {
			t.Fatal("SECURITY VIOLATION: victim lockout was evicted when rate limiter reached capacity")
		}
		if ok, retry := lim.AllowWindow(ctx, "brand-new-attacker-key", 10, 5*time.Minute); ok || retry <= 0 {
			t.Fatalf("expected fail-closed denial at capacity, got ok=%v retry=%d", ok, retry)
		}

		rpmVictim := "rpm:victim"
		if ok, _ := lim.AllowRequest(ctx, rpmVictim, 1); !ok {
			t.Fatal("expected first RPM request allowed")
		}
		for i := 0; i < maxRateLimiterKeys+50; i++ {
			_, _ = lim.AllowRequest(ctx, fmt.Sprintf("spam-rpm-%d", i), 10)
		}
		if ok, _ := lim.AllowRequest(ctx, rpmVictim, 1); ok {
			t.Fatal("SECURITY VIOLATION: rpmVictim was evicted when RPM map reached capacity")
		}
		if ok, _ := lim.AllowRequest(ctx, "brand-new-rpm-key", 10); ok {
			t.Fatal("expected new RPM key denied fail-closed at capacity")
		}

		dailyVictim := "daily:victim"
		if !lim.AllowDailyWrite(ctx, dailyVictim, 1) {
			t.Fatal("expected first daily write allowed")
		}
		for i := 0; i < maxRateLimiterKeys+50; i++ {
			_ = lim.AllowDailyWrite(ctx, fmt.Sprintf("spam-daily-%d", i), 10)
		}
		if lim.AllowDailyWrite(ctx, dailyVictim, 1) {
			t.Fatal("SECURITY VIOLATION: dailyVictim was evicted when daily map reached capacity")
		}
		if lim.AllowDailyWrite(ctx, "brand-new-daily-key", 10) {
			t.Fatal("expected new daily key denied fail-closed at capacity")
		}
	})

	t.Run("AllowDailyWriteN and sweep recovery", func(t *testing.T) {
		now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
		lim := NewMemoryLimiterWithClock(func() time.Time { return now })

		if !lim.AllowDailyWriteN(ctx, "k1", 3, 5) {
			t.Fatal("expected 3 writes allowed under cap 5")
		}
		if lim.AllowDailyWriteN(ctx, "k1", 3, 5) {
			t.Fatal("expected 3+3 > 5 denied")
		}
		if !lim.AllowDailyWriteN(ctx, "k1", 2, 5) {
			t.Fatal("expected 3+2 == 5 allowed")
		}

		for i := 0; i < 10050; i++ {
			lim.AllowRequest(ctx, "key-"+string(rune('a'+(i%26)))+"-"+time.Duration(i).String(), 5)
		}
		now = now.Add(2 * time.Minute)
		if ok, _ := lim.AllowRequest(ctx, "fresh-key", 5); !ok {
			t.Fatal("expected fresh-key allowed after sweep")
		}
	})
}

func TestMemoryLimiterCompactsMapsAfterTrafficSpike(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	lim := NewMemoryLimiterWithClock(func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	})

	// 1. Spike all 5 internal maps.
	for i := 0; i < 1200; i++ {
		lim.AllowRequest(ctx, fmt.Sprintf("api-spike-%d", i), 5)
		lim.AllowWindow(ctx, fmt.Sprintf("win-spike-%d", i), 2, 30*time.Second)
	}
	for i := 0; i < 400; i++ {
		lim.AllowRequest(ctx, fmt.Sprintf("auth:ip:%d", i), 5)
		lim.AllowWindow(ctx, fmt.Sprintf("public:burst:%d", i), 2, 30*time.Second)
		lim.AllowDailyWrite(ctx, fmt.Sprintf("daily-spike-%d", i), 5)
	}

	// Advance 45s and record live entries that must survive the upcoming sweep.
	clockMu.Lock()
	now = now.Add(45 * time.Second)
	clockMu.Unlock()
	for i := 0; i < 10; i++ {
		if ok, _ := lim.AllowRequest(ctx, fmt.Sprintf("api-live-%d", i), 1); !ok {
			t.Fatalf("expected live rpm key %d allowed", i)
		}
		if ok, _ := lim.AllowWindow(ctx, fmt.Sprintf("win-live-%d", i), 1, 10*time.Minute); !ok {
			t.Fatalf("expected live window key %d allowed", i)
		}
	}

	lim.mu.Lock()
	rpmPtrBefore := reflect.ValueOf(lim.rpm).Pointer()
	pubRPMPtrBefore := reflect.ValueOf(lim.publicRPM).Pointer()
	dailyPtrBefore := reflect.ValueOf(lim.daily).Pointer()
	winPtrBefore := reflect.ValueOf(lim.windows).Pointer()
	pubWinPtrBefore := reflect.ValueOf(lim.publicWindows).Pointer()
	if lim.rpmPeak != 1210 || lim.publicRPMPeak != 400 || lim.dailyPeak != 400 ||
		lim.windowsPeak != 1210 || lim.publicWindowsPeak != 400 {
		t.Fatalf("unexpected peaks before sweep: rpm=%d pubRPM=%d daily=%d win=%d pubWin=%d",
			lim.rpmPeak, lim.publicRPMPeak, lim.dailyPeak, lim.windowsPeak, lim.publicWindowsPeak)
	}
	lim.mu.Unlock()

	// 2. Advance 20s (total 65s since spike, 20s since live entries) -> triggers sweep!
	//  Spike rpm/publicRPM/windows/publicWindows expire; live rpm & 10m windows remain active.
	clockMu.Lock()
	now = now.Add(20 * time.Second)
	clockMu.Unlock()
	// Trigger sweep via a check on an existing live key (does not add a new key).
	if ok, _ := lim.AllowRequest(ctx, "api-live-0", 1); ok {
		t.Fatal("expected api-live-0 to remain rate-limited after sweep & compaction")
	}

	lim.mu.Lock()
	rpmPtrAfter := reflect.ValueOf(lim.rpm).Pointer()
	pubRPMPtrAfter := reflect.ValueOf(lim.publicRPM).Pointer()
	winPtrAfter := reflect.ValueOf(lim.windows).Pointer()
	pubWinPtrAfter := reflect.ValueOf(lim.publicWindows).Pointer()
	rpmLen, rpmPeak := len(lim.rpm), lim.rpmPeak
	pubRPMLen, pubRPMPeak := len(lim.publicRPM), lim.publicRPMPeak
	winLen, winPeak := len(lim.windows), lim.windowsPeak
	pubWinLen, pubWinPeak := len(lim.publicWindows), lim.publicWindowsPeak
	lim.mu.Unlock()

	if rpmPtrAfter == rpmPtrBefore || rpmLen != 10 || rpmPeak != 10 {
		t.Fatalf("expected rpm compacted to 10 live entries, got ptrChanged=%v len=%d peak=%d",
			rpmPtrAfter != rpmPtrBefore, rpmLen, rpmPeak)
	}
	if pubRPMPtrAfter == pubRPMPtrBefore || pubRPMLen != 0 || pubRPMPeak != 0 {
		t.Fatalf("expected publicRPM compacted to 0, got ptrChanged=%v len=%d peak=%d",
			pubRPMPtrAfter != pubRPMPtrBefore, pubRPMLen, pubRPMPeak)
	}
	if winPtrAfter == winPtrBefore || winLen != 10 || winPeak != 10 {
		t.Fatalf("expected windows compacted to 10 live entries, got ptrChanged=%v len=%d peak=%d",
			winPtrAfter != winPtrBefore, winLen, winPeak)
	}
	if pubWinPtrAfter == pubWinPtrBefore || pubWinLen != 0 || pubWinPeak != 0 {
		t.Fatalf("expected publicWindows compacted to 0, got ptrChanged=%v len=%d peak=%d",
			pubWinPtrAfter != pubWinPtrBefore, pubWinLen, pubWinPeak)
	}

	// Verify all surviving live keys still enforce their limits!
	for i := 0; i < 10; i++ {
		if ok, _ := lim.AllowRequest(ctx, fmt.Sprintf("api-live-%d", i), 1); ok {
			t.Fatalf("live rpm key %d lost its rate limit state after compaction", i)
		}
		if ok, _ := lim.AllowWindow(ctx, fmt.Sprintf("win-live-%d", i), 1, 10*time.Minute); ok {
			t.Fatalf("live window key %d lost its lockout state after compaction", i)
		}
	}

	// 3. Advance to next UTC day -> daily map expires and compacts to 0.
	clockMu.Lock()
	now = now.Add(24 * time.Hour)
	clockMu.Unlock()
	if !lim.AllowDailyWrite(ctx, "daily-next-day", 5) {
		t.Fatal("expected daily write allowed on next UTC day")
	}
	lim.mu.Lock()
	dailyPtrAfter := reflect.ValueOf(lim.daily).Pointer()
	dailyLen, dailyPeak := len(lim.daily), lim.dailyPeak
	lim.mu.Unlock()
	if dailyPtrAfter == dailyPtrBefore || dailyLen != 1 || dailyPeak != 1 {
		t.Fatalf("expected daily map compacted on day rollover, got ptrChanged=%v len=%d peak=%d",
			dailyPtrAfter != dailyPtrBefore, dailyLen, dailyPeak)
	}
}

func TestNormalizeIPKeyAndRateLimitKeys(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{raw: "", want: ""},
		{raw: "  203.0.113.5  ", want: "203.0.113.5"},
		{raw: "203.0.113.5:54321", want: "203.0.113.5"},
		{raw: "::ffff:203.0.113.5", want: "203.0.113.5"},
		{raw: "[::ffff:203.0.113.5]:443", want: "203.0.113.5"},
		{raw: "2001:db8:abcd:0012::1", want: "2001:db8:abcd:12::/64"},
		{raw: "2001:db8:abcd:0012:ffff:ffff:ffff:ffff", want: "2001:db8:abcd:12::/64"},
		{raw: "[2001:db8:abcd:12::beef]:8080", want: "2001:db8:abcd:12::/64"},
		{raw: "fe80::1%eth0", want: "fe80::/64"},
		{raw: "2001:db8:abcd:12::/64", want: "2001:db8:abcd:12::/64"}, // idempotent
		{raw: "unknown", want: "unknown"},
	}
	for _, tc := range cases {
		if got := NormalizeIPKey(tc.raw); got != tc.want {
			t.Errorf("NormalizeIPKey(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	keyCases := []struct {
		raw  string
		want string
	}{
		{raw: "ip:2001:db8:1:2::dead", want: "ip:2001:db8:1:2::/64"},
		{raw: "ip:::ffff:198.51.100.7", want: "ip:198.51.100.7"},
		{raw: "auth:admin_auth:2001:db8:1:2::cafe", want: "auth:admin_auth:2001:db8:1:2::/64"},
		{raw: "auth:2001:db8:1:2::cafe", want: "auth:2001:db8:1:2::/64"},
		{raw: "pw_reset_ip:2001:db8:1:2::1", want: "pw_reset_ip:2001:db8:1:2::/64"},
		{raw: "pw_reset_confirm:2001:db8:1:2::99", want: "pw_reset_confirm:2001:db8:1:2::/64"},
		{raw: "collab_token:ip:2001:db8:1:2::42", want: "collab_token:ip:2001:db8:1:2::/64"},
		{raw: "public:2001:db8:1:2::7", want: "public:2001:db8:1:2::/64"},
		{raw: "public:delivery:2001:db8:1:2::7", want: "public:delivery:2001:db8:1:2::/64"},
		{raw: "login_email:org1:alice@example.com:2001:db8:1:2::7", want: "login_email:org1:alice@example.com:2001:db8:1:2::/64"},
		{raw: "login_email:org1:alice@example.com", want: "login_email:org1:alice@example.com"},
		{raw: "mfa_user:usr-owner-1", want: "mfa_user:usr-owner-1"},
	}
	for _, tc := range keyCases {
		if got := NormalizeRateLimitKey(tc.raw); got != tc.want {
			t.Errorf("NormalizeRateLimitKey(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestMemoryLimiterH1UnauthenticatedFloodCannotLockOutOwnerMFA(t *testing.T) {
	ctx := context.Background()

	t.Run("10500 pw_reset_confirm unique IPv4 and IPv6 prefixes cannot lock out owner MFA", func(t *testing.T) {
		now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
		lim := NewMemoryLimiterWithClock(func() time.Time { return now })

		// Flood with 10,500 distinct IPv4 addresses on pw_reset_confirm: (unauthenticated endpoint).
		for i := 0; i < 10500; i++ {
			ip := fmt.Sprintf("198.51.%d.%d", (i/250)%250, i%250)
			if ok, _ := lim.AllowWindow(ctx, "pw_reset_confirm:"+ip, 15, 15*time.Minute); !ok {
				t.Fatalf("expected pw_reset_confirm for fresh IP %s allowed at i=%d", ip, i)
			}
		}

		// Also flood with 10,500 distinct IPv6 /64 prefixes across pw_reset_ip: and collab_token:ip:.
		for i := 0; i < 10500; i++ {
			ipv6 := fmt.Sprintf("2001:db8:cafe:%x::1", i)
			_, _ = lim.AllowWindow(ctx, "pw_reset_ip:"+ipv6, 15, 15*time.Minute)
			_, _ = lim.AllowWindow(ctx, "collab_token:ip:"+ipv6, 30, time.Minute)
		}

		// Verify publicWindows stayed bounded at maxRateLimiterKeys and securityWindows was untouched.
		lim.mu.Lock()
		pubLen := len(lim.publicWindows)
		pubLRULen := lim.publicWindowsLRU.Len()
		secLen := len(lim.securityWindows)
		winLen := len(lim.windows)
		lim.mu.Unlock()
		if pubLen > maxRateLimiterKeys {
			t.Fatalf("expected publicWindows bounded by %d, got %d", maxRateLimiterKeys, pubLen)
		}
		if pubLRULen != pubLen {
			t.Fatalf("expected publicWindowsLRU length %d to match publicWindows map length %d", pubLRULen, pubLen)
		}
		if secLen != 0 || winLen != 0 {
			t.Fatalf("expected unauthenticated floods isolated from securityWindows (%d) and windows (%d)", secLen, winLen)
		}

		// Owner MFA checks MUST succeed!
		if ok, retry := lim.AllowWindow(ctx, "mfa_user:owner-1", 10, 5*time.Minute); !ok || retry != 0 {
			t.Fatalf("SECURITY/DoS owner mfa_user blocked after pw_reset_confirm flood: ok=%v retry=%d", ok, retry)
		}
		if ok, retry := lim.AllowWindow(ctx, "mfa_jti_try:jti-owner-1", 5, 10*time.Minute); !ok || retry != 0 {
			t.Fatalf("SECURITY/DoS owner mfa_jti_try blocked after flood: ok=%v retry=%d", ok, retry)
		}
		if ok, retry := lim.AllowWindow(ctx, "totp_confirm:owner-1", 10, 5*time.Minute); !ok || retry != 0 {
			t.Fatalf("SECURITY/DoS owner totp_confirm blocked after flood: ok=%v retry=%d", ok, retry)
		}
		if ok, retry := lim.AllowWindow(ctx, "login_user:owner-1", 10, 5*time.Minute); !ok || retry != 0 {
			t.Fatalf("SECURITY/DoS owner login_user blocked after flood: ok=%v retry=%d", ok, retry)
		}
	})

	t.Run("single IPv6 /64 host forging 10500 addresses collapses into one bucket", func(t *testing.T) {
		now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
		lim := NewMemoryLimiterWithClock(func() time.Time { return now })

		allowedCount := 0
		for i := 0; i < 10500; i++ {
			ipv6 := fmt.Sprintf("2001:db8:dead:beef::%x", i+1)
			if ok, _ := lim.AllowWindow(ctx, "pw_reset_confirm:"+ipv6, 15, 15*time.Minute); ok {
				allowedCount++
			}
		}
		if allowedCount != 15 {
			t.Fatalf("expected IPv6 /64 grouping to cap 10,500 forged addresses at 15, got %d allowed", allowedCount)
		}
		lim.mu.Lock()
		pubLen := len(lim.publicWindows)
		lim.mu.Unlock()
		if pubLen != 1 {
			t.Fatalf("expected 1 collapsed /64 entry in publicWindows, got %d", pubLen)
		}
		if ok, _ := lim.AllowWindow(ctx, "mfa_user:owner-1", 10, 5*time.Minute); !ok {
			t.Fatal("expected owner mfa_user unaffected by IPv6 /64 flood")
		}
	})

	t.Run("public LRU evicts least recently used key in O(1)", func(t *testing.T) {
		now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
		lim := NewMemoryLimiterWithClock(func() time.Time { return now })

		// Insert key 0 first, then keys 1..maxRateLimiterKeys-1.
		// Touch key 0 again so key 1 becomes the least recently used.
		for i := 0; i < maxRateLimiterKeys; i++ {
			lim.AllowRequest(ctx, fmt.Sprintf("auth:login:203.0.%d.%d", i/250, i%250), 10)
		}
		hotKey := "auth:login:203.0.0.0"
		coldKey := "auth:login:203.0.0.1"
		lim.AllowRequest(ctx, hotKey, 10) // moves hotKey to MRU front

		// Insert one more key -> must evict coldKey (LRU back), keeping hotKey.
		lim.AllowRequest(ctx, "auth:login:198.51.100.99", 10)

		lim.mu.Lock()
		_, hotExists := lim.publicRPM[hotKey]
		_, coldExists := lim.publicRPM[coldKey]
		lruLen := lim.publicRPMLRU.Len()
		mapLen := len(lim.publicRPM)
		lim.mu.Unlock()
		if !hotExists {
			t.Fatalf("expected recently touched %q to survive LRU eviction", hotKey)
		}
		if coldExists {
			t.Fatalf("expected least recently used %q to be evicted", coldKey)
		}
		if lruLen != mapLen || mapLen != maxRateLimiterKeys {
			t.Fatalf("expected publicRPM map (%d) and LRU (%d) to both equal %d", mapLen, lruLen, maxRateLimiterKeys)
		}
	})

	t.Run("securityWindows fails closed at capacity and preserves active MFA lockouts", func(t *testing.T) {
		now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
		lim := NewMemoryLimiterWithClock(func() time.Time { return now })

		lockedUser := "mfa_user:locked-out"
		if ok, _ := lim.AllowWindow(ctx, lockedUser, 1, 5*time.Minute); !ok {
			t.Fatal("expected initial MFA attempt allowed")
		}
		if ok, _ := lim.AllowWindow(ctx, lockedUser, 1, 5*time.Minute); ok {
			t.Fatal("expected second MFA attempt denied")
		}
		for i := 0; i < maxRateLimiterKeys+50; i++ {
			_, _ = lim.AllowWindow(ctx, fmt.Sprintf("mfa_user:fill-%d", i), 10, 5*time.Minute)
		}
		if ok, _ := lim.AllowWindow(ctx, lockedUser, 1, 5*time.Minute); ok {
			t.Fatal("SECURITY VIOLATION: lockedUser MFA lockout evicted at securityWindows capacity")
		}
		if ok, retry := lim.AllowWindow(ctx, "mfa_user:brand-new", 10, 5*time.Minute); ok || retry <= 0 {
			t.Fatalf("expected fail-closed denial at securityWindows capacity, got ok=%v retry=%d", ok, retry)
		}
		// Protected windows partition remains unaffected by securityWindows saturation.
		if ok, _ := lim.AllowWindow(ctx, "other-protected-key", 5, 5*time.Minute); !ok {
			t.Fatal("expected protected windows partition isolated from securityWindows")
		}
	})
}

package delivery

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
)

func TestMediaStreamLimiterGlobalCapAndIPFallback(t *testing.T) {
	lim := newMediaStreamLimiterWithGlobal(4, 6)

	// Acquire 6 streams across 3 distinct IPs (2 each -> below per-IP cap of 4, hits global cap of 6).
	ips := []string{"198.51.100.1", "198.51.100.2", "198.51.100.3"}
	for _, ip := range ips {
		for i := 0; i < 2; i++ {
			if !lim.acquire(ip) {
				t.Fatalf("expected acquire for %s #%d to succeed", ip, i)
			}
		}
	}
	// A 4th distinct IP must be rejected by the global cap!
	if lim.acquire("198.51.100.4") {
		t.Fatal("expected 7th concurrent stream across distinct IPs to be rejected by global cap")
	}

	// Releasing one slot frees capacity for the 4th IP.
	lim.release("198.51.100.1")
	if !lim.acquire("198.51.100.4") {
		t.Fatal("expected acquire to succeed after releasing a global slot")
	}

	// Verify mediaStreamClientIPKey extracts host from r.RemoteAddr when ClientIPForConfig is empty.
	eng := core.NewEngine(nil, config.Default(), nil)
	t.Cleanup(func() { _ = eng.Close() })

	req := httptest.NewRequest(http.MethodGet, "/delivery/v1/media/1", nil)
	req.RemoteAddr = "203.0.113.42:54321"
	if got := mediaStreamClientIPKey(req, eng); got != "203.0.113.42" {
		t.Fatalf("expected 203.0.113.42, got %q", got)
	}

	// 16 IPv6 /64 subnets inside one /60 must map to the SAME /56 bucket so one attacker
	// cannot fill the global pool and starve legitimate users on unrelated IPs.
	h1Lim := newMediaStreamLimiterWithGlobal(defaultMaxMediaStreamsPerIP, defaultMaxMediaStreamsGlobal)
	v6Keys := make([]string, 16)
	for i := 0; i < 16; i++ {
		r6 := httptest.NewRequest(http.MethodGet, "/delivery/v1/media/1", nil)
		r6.RemoteAddr = "[2001:db8:abcd:000" + string(rune('0'+i%10)) + "::1]:12345"
		if i >= 10 {
			r6.RemoteAddr = "[2001:db8:abcd:000" + string(rune('a'+(i-10))) + "::1]:12345"
		}
		v6Keys[i] = mediaStreamClientIPKey(r6, eng)
	}
	for i := 1; i < len(v6Keys); i++ {
		if v6Keys[i] != v6Keys[0] {
			t.Fatalf("IPv6 /60 subnets mapped to different buckets: %q vs %q", v6Keys[0], v6Keys[i])
		}
	}
	acquired := 0
	for i := 0; i < 16; i++ {
		for j := 0; j < 16; j++ {
			if h1Lim.acquire(v6Keys[i]) {
				acquired++
			}
		}
	}
	if acquired != defaultMaxMediaStreamsPerIP {
		t.Fatalf("single IPv6 /60 acquired %d slots, want %d", acquired, defaultMaxMediaStreamsPerIP)
	}
	if !h1Lim.acquire("198.51.100.7") {
		t.Fatal("legitimate IPv4 client was starved by IPv6 /60 flood")
	}

	//  fair sharing under load: once totalActive >= maxGlobal/2, per-IP limit drops to
	// defaultMaxMediaStreamsPerIPUnderLoad (4), and once >= 3/4 of maxGlobal, chunkWriteTimeout tightens to 5s.
	loadLim := newMediaStreamLimiterWithGlobal(16, 20)
	for i := 0; i < 10; i++ {
		if !loadLim.acquire("198.51.100." + string(rune('1'+i))) {
			t.Fatalf("setup acquire %d failed", i)
		}
	}
	for i := 0; i < defaultMaxMediaStreamsPerIPUnderLoad; i++ {
		if !loadLim.acquire("203.0.113.99") {
			t.Fatalf("expected stream %d for new IP under load to succeed", i+1)
		}
	}
	if loadLim.acquire("203.0.113.99") {
		t.Fatalf("expected stream %d for same IP to be denied once totalActive >= maxGlobal/2", defaultMaxMediaStreamsPerIPUnderLoad+1)
	}
	if !loadLim.acquire("203.0.113.100") {
		t.Fatal("expected distinct IP to succeed")
	}
	if got := loadLim.chunkWriteTimeout(); got != mediaChunkWriteTimeoutPressure {
		t.Fatalf("expected tightened write timeout %v under >=75%% pressure, got %v", mediaChunkWriteTimeoutPressure, got)
	}
}

func TestMediaStreamLimiterIPv6Slash48CapAndStalledEviction(t *testing.T) {
	// 1. One IPv6 /48 rotating across 72 distinct /56 subnets MUST NOT starve legitimate users.
	lim := newMediaStreamLimiterWithGlobal(defaultMaxMediaStreamsPerIP, defaultMaxMediaStreamsGlobal)
	eng := core.NewEngine(nil, config.Default(), nil)
	t.Cleanup(func() { _ = eng.Close() })

	acquired := 0
	for i := 0; i < 72; i++ {
		r := httptest.NewRequest(http.MethodGet, "/delivery/v1/media/1", nil)
		// Each i uses a different /56 inside the same 2001:db8:abcd::/48.
		hi := "0123456789abcdef"[i/16]
		lo := "0123456789abcdef"[i%16]
		r.RemoteAddr = "[2001:db8:abcd:" + string([]byte{hi, lo}) + "00::1]:12345"
		key := mediaStreamClientIPKey(r, eng)
		for j := 0; j < 4; j++ {
			if lim.acquire(key) {
				acquired++
			}
		}
	}
	if acquired > defaultMaxMediaStreamsGlobal/8 {
		t.Fatalf("single /48 acquired %d/%d global slots (cap %d)", acquired, defaultMaxMediaStreamsGlobal, defaultMaxMediaStreamsGlobal/8)
	}
	if !lim.acquire("198.51.100.77") {
		t.Fatal("legitimate IPv4 client starved by /48 attacker")
	}

	// 2. When global pool is full with stalled streams (no progress >= evictAfterNS),
	// a new legitimate request evicts the most-stalled stream instead of getting 429.
	evLim := newMediaStreamLimiterWithGlobal(4, 4)
	evLim.evictAfterNS = 1 // 1ns for deterministic unit test
	var handles []*mediaStreamHandle
	for i := 0; i < 4; i++ {
		h := evLim.acquireStream("198.51.100." + string(rune('1'+i)))
		if h == nil {
			t.Fatalf("acquire %d failed", i)
		}
		// Force handle 0 to be the oldest stalled stream.
		h.lastProgress.Store(int64(1000 + i*100))
		handles = append(handles, h)
	}
	legit := evLim.acquireStream("203.0.113.55")
	if legit == nil {
		t.Fatal("expected stalled stream eviction when global cap is full")
	}
	if !handles[0].evicted.Load() {
		t.Fatal("expected oldest stalled stream (handle 0) to be evicted")
	}
	if handles[1].evicted.Load() || handles[2].evicted.Load() || handles[3].evicted.Load() {
		t.Fatal("expected only the single oldest stalled stream to be evicted")
	}
	evLim.releaseStream(handles[0]) // idempotent after eviction
	evLim.releaseStream(legit)
}

func TestMediaStreamLimiterProtectsPausingReadersAndIPv4Fairness(t *testing.T) {
	// 1. A pausing honest player that HAS made progress (idle 2s < 4s threshold) MUST NOT
	// be evicted ahead of zero-progress attacker streams, and MUST NOT be evicted at all while
	// idle < 4s even if all other slots are fresh zero-progress streams.
	lim := newMediaStreamLimiterWithGlobal(8, 4)
	honest := lim.acquireStream("203.0.113.10")
	if honest == nil {
		t.Fatal("acquire honest failed")
	}
	honest.markProgress() // hasProgress = true
	honest.lastProgress.Store(time.Now().Add(-2 * time.Second).UnixNano())

	// Fill remaining 3 slots with zero-progress attacker streams from another /24.
	var attackers []*mediaStreamHandle
	for i := 0; i < 3; i++ {
		a := lim.acquireStream("198.51.100." + string(rune('1'+i)))
		if a == nil {
			t.Fatalf("acquire attacker %d failed", i)
		}
		a.lastProgress.Store(time.Now().Add(-700 * time.Millisecond).UnixNano())
		attackers = append(attackers, a)
	}
	// New request arrives: MUST evict a zero-progress attacker, NEVER the honest pausing player!
	next := lim.acquireStream("192.0.2.99")
	if next == nil {
		t.Fatal("expected zero-progress attacker stream to be evicted")
	}
	if honest.evicted.Load() {
		t.Fatal("honest pausing player with progress was evicted ahead of zero-progress attackers")
	}
	evictedAttackers := 0
	for _, a := range attackers {
		if a.evicted.Load() {
			evictedAttackers++
		}
	}
	if evictedAttackers != 1 {
		t.Fatalf("expected exactly 1 zero-progress attacker evicted, got %d", evictedAttackers)
	}

	// 2. IPv4 /24 fairness tier caps one /24 well below global capacity.
	lim24 := newMediaStreamLimiterWithGlobal(defaultMaxMediaStreamsPerIP, defaultMaxMediaStreamsGlobal)
	acquired24 := 0
	for i := 1; i <= 100; i++ {
		if lim24.acquire(fmt.Sprintf("198.51.100.%d", i)) {
			acquired24++
		}
	}
	if acquired24 > defaultMaxMediaStreamsGlobal/4 {
		t.Fatalf("single IPv4 /24 acquired %d/%d global slots", acquired24, defaultMaxMediaStreamsGlobal)
	}

	// 3. calling abort() after releaseStream() MUST NOT touch ResponseController.
	rec := httptest.NewRecorder()
	rc := http.NewResponseController(rec)
	honest.bindController(rc)
	lim.releaseStream(honest)
	honest.abort() // must be a safe no-op after close()

	// 4. spread-out IPv4 attacker across 12 /24s (holding all remaining global slots with
	// brand-new <100ms streams) MUST be preempted by a fresh honest IP (weight 0 vs weight > 1),
	// while a single-stream honest pausing player (weight 1, idle 2s) is NEVER evicted.
	spreadLim := newMediaStreamLimiterWithGlobal(defaultMaxMediaStreamsPerIP, 64)
	pausingHonest := spreadLim.acquireStream("203.0.113.42")
	if pausingHonest == nil {
		t.Fatal("acquire pausingHonest failed")
	}
	pausingHonest.markProgress()
	pausingHonest.lastProgress.Store(time.Now().Add(-2 * time.Second).UnixNano())

	// Fill remaining 63 slots across 12 attacker /24s (5-6 non-draining streams per /24),
	// aged >200ms (past startup grace) and NOT actively draining (hasProgress=false).
	for i := 0; i < 63; i++ {
		subnet := i % 12
		host := (i / 12) + 1
		h := spreadLim.acquireStream(fmt.Sprintf("198.51.%d.%d", subnet, host))
		if h == nil {
			t.Fatalf("acquire spread attacker %d failed", i)
		}
		h.startedAtNS = time.Now().Add(-300 * time.Millisecond).UnixNano()
	}
	// 20 distinct honest new IPs arrive: EVERY ONE must succeed via Tier 3 preemption without
	// evicting pausingHonest!
	for i := 1; i <= 20; i++ {
		legit := spreadLim.acquireStream(fmt.Sprintf("192.0.%d.10", i+10))
		if legit == nil {
			t.Fatalf("fresh honest IP %d received nil (429) under spread /24 attack", i)
		}
		spreadLim.releaseStream(legit)
	}
	if pausingHonest.evicted.Load() {
		t.Fatal("single-stream honest pausing player was evicted under spread /24 attack")
	}

	// 4b. an honest IPv4 user with 8 actively-draining downloads (400 KiB/s) MUST NOT
	// be preempted mid-transfer by fresh attacker /24s!
	activeLim := newMediaStreamLimiterWithGlobal(defaultMaxMediaStreamsPerIP, 16)
	honestStreams := make([]*mediaStreamHandle, 0, 8)
	for i := 0; i < 8; i++ {
		h := activeLim.acquireStream("203.0.113.88")
		if h == nil {
			t.Fatalf("acquire honest download %d failed", i)
		}
		h.startedAtNS = time.Now().Add(-2 * time.Second).UnixNano()
		h.markWrite(true, 800<<10) // 400 KiB/s actively draining right now!
		honestStreams = append(honestStreams, h)
	}
	// Fill remaining 8 slots with fresh non-draining streams from 8 other /24s.
	for i := 0; i < 8; i++ {
		h := activeLim.acquireStream(fmt.Sprintf("198.18.%d.1", i+1))
		if h == nil {
			t.Fatalf("acquire filler %d failed", i)
		}
	}
	// Attacker dials from 16 fresh /24s: MUST NOT cut off any of the 8 actively-draining downloads!
	for i := 0; i < 16; i++ {
		if h := activeLim.acquireStream(fmt.Sprintf("198.19.%d.1", i+1)); h != nil {
			activeLim.releaseStream(h)
		}
	}
	for i, h := range honestStreams {
		if h.evicted.Load() {
			t.Fatalf("actively-draining honest download %d was preempted by fresh attacker /24", i)
		}
	}

	// 5. small initial write (64 KiB into kernel buffer in <10ms) MUST NOT promote
	// hasProgress, so never-reading clients are still evicted by Tier 1 after 500ms.
	cwRec := httptest.NewRecorder()
	nrHandle := spreadLim.acquireStream("192.0.2.50")
	if nrHandle == nil {
		t.Fatal("acquire nrHandle failed")
	}
	cw := newTrackedChunkDeadlineWriter(cwRec, nil, nrHandle)
	if _, err := cw.Write(make([]byte, 64<<10)); err != nil {
		t.Fatalf("initial 64 KiB write: %v", err)
	}
	if nrHandle.hasProgress.Load() {
		t.Fatal("single 64 KiB initial kernel-buffer write promoted hasProgress")
	}
	// Crossing 512 KiB proves peer actually drained kernel buffer -> promotes hasProgress.
	if _, err := cw.Write(make([]byte, 512<<10)); err != nil {
		t.Fatalf("sustained 512 KiB write: %v", err)
	}
	if !nrHandle.hasProgress.Load() {
		t.Fatal("expected sustained >512 KiB write to promote hasProgress")
	}
	spreadLim.releaseStream(nrHandle)
}

func TestMediaStreamLimiterPreemptsDistributedActiveHoarders(t *testing.T) {
	// 32 IPs across 8 /24s (4 IPs per /24, 8 streams per IP = 32 streams per /24,
	// 256 total) actively draining at ~33 KiB/s MUST NOT lock out honest single-IP
	// clients: /24 bucket weight 32 exceeds the per-IP cap (8), so Tier-3 preemption
	// reclaims slots for honest clients.
	lim := newMediaStreamLimiterWithGlobal(defaultMaxMediaStreamsPerIP, defaultMaxMediaStreamsGlobal)
	for netIdx := 0; netIdx < 8; netIdx++ {
		for hostIdx := 0; hostIdx < 4; hostIdx++ {
			ip := fmt.Sprintf("198.51.%d.%d", netIdx+1, hostIdx+10)
			for s := 0; s < 8; s++ {
				h := lim.acquireStream(ip)
				if h == nil {
					t.Fatalf("seed hoarder net=%d host=%d stream=%d returned nil", netIdx, hostIdx, s)
				}
				h.startedAtNS = time.Now().Add(-3 * time.Second).UnixNano()
				h.markWrite(true, 100<<10) // ~33 KiB/s active drain
			}
		}
	}

	admitted := 0
	for i := 0; i < 100; i++ {
		h := lim.acquireStream(fmt.Sprintf("203.0.%d.5", i+1))
		if h != nil {
			admitted++
			lim.releaseStream(h)
		}
	}
	if admitted != 100 {
		t.Fatalf("expected 100/100 honest requests admitted against distributed /24 hoarders, got %d/100", admitted)
	}
}

package core

import (
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
)

func TestEngineMediaQuotaIsolationPruningCompactionAndClose(t *testing.T) {
	day1 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	day2 := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	now := day1

	cfg := config.Default()
	cfg.MediaLocalDir = t.TempDir()

	e1 := NewEngine(nil, cfg, nil)
	e1.SetClock(func() time.Time { return now })
	defer func() { _ = e1.Close() }()

	e2 := NewEngine(nil, cfg, nil)
	e2.SetClock(func() time.Time { return now })
	defer func() { _ = e2.Close() }()

	// 1. Per-Engine isolation: quota recorded on e1 must not bleed into e2.
	key := &domain.APIKey{ID: "key-shared", DailyMediaBytesCap: 1000}
	e1.recordMediaQuotaUsed(key.ID, 600, now)
	if got := e1.remainingDailyMediaBytes(key); got != 400 {
		t.Fatalf("expected e1 remaining=400, got %d", got)
	}
	if got := e2.remainingDailyMediaBytes(key); got != 1000 {
		t.Fatalf("expected e2 remaining=1000 (isolated per Engine), got %d", got)
	}

	// 2. Stale-day pruning + empty compaction (peak >= 256 && len == 0).
	for i := 0; i < 400; i++ {
		e1.recordMediaQuotaUsed(fmt.Sprintf("day1-key-%d", i), 10, day1)
	}
	e1.mediaQuotaMu.Lock()
	lenBefore := len(e1.mediaQuotaTrack)
	peakBefore := e1.mediaQuotaPeak
	ptrBefore := reflect.ValueOf(e1.mediaQuotaTrack).Pointer()
	e1.mediaQuotaMu.Unlock()
	if lenBefore != 401 || peakBefore != 401 {
		t.Fatalf("expected 401 tracked keys on day1, got len=%d peak=%d", lenBefore, peakBefore)
	}

	now = day2
	e1.recordMediaQuotaUsed("day2-key", 250, day2)
	e1.mediaQuotaMu.Lock()
	lenAfterDay2 := len(e1.mediaQuotaTrack)
	peakAfterDay2 := e1.mediaQuotaPeak
	ptrAfterDay2 := reflect.ValueOf(e1.mediaQuotaTrack).Pointer()
	e1.mediaQuotaMu.Unlock()
	if lenAfterDay2 != 1 || peakAfterDay2 != 1 {
		t.Fatalf("expected stale day1 entries pruned and peak reset to 1, got len=%d peak=%d", lenAfterDay2, peakAfterDay2)
	}
	if ptrAfterDay2 == ptrBefore {
		t.Fatal("expected mediaQuotaTrack map to be compacted after pruning stale day")
	}
	if got := e1.remainingDailyMediaBytes(&domain.APIKey{ID: "day2-key", DailyMediaBytesCap: 1000}); got != 750 {
		t.Fatalf("expected day2-key remaining=750, got %d", got)
	}

	// 3. Partial retention compaction (peak >= 1024 && len <= peak/4) + 10,000-entry daily cap.
	e1.mediaQuotaMu.Lock()
	for i := 0; i < 1500; i++ {
		e1.mediaQuotaTrack[fmt.Sprintf("stale-%d", i)] = mediaQuotaDayEntry{day: "2026-12-01", bytes: 5}
	}
	for i := 0; i < 100; i++ {
		e1.mediaQuotaTrack[fmt.Sprintf("live-%d", i)] = mediaQuotaDayEntry{day: "2026-12-02", bytes: 42}
	}
	e1.mediaQuotaPeak = len(e1.mediaQuotaTrack)
	e1.mediaQuotaDay = "2026-12-01" // trigger stale prune on next day2 write
	ptrPartialBefore := reflect.ValueOf(e1.mediaQuotaTrack).Pointer()
	e1.mediaQuotaMu.Unlock()

	e1.recordMediaQuotaUsed("day2-trigger", 100, day2)
	e1.mediaQuotaMu.Lock()
	lenPartialAfter := len(e1.mediaQuotaTrack)
	peakPartialAfter := e1.mediaQuotaPeak
	ptrPartialAfter := reflect.ValueOf(e1.mediaQuotaTrack).Pointer()
	liveSample := e1.mediaQuotaTrack["live-50"]
	e1.mediaQuotaMu.Unlock()
	// 100 live + day2-key + day2-trigger = 102
	if lenPartialAfter != 102 || peakPartialAfter != 102 {
		t.Fatalf("expected 102 live keys retained and peak compacted to 102, got len=%d peak=%d", lenPartialAfter, peakPartialAfter)
	}
	if ptrPartialAfter == ptrPartialBefore {
		t.Fatal("expected sparse mediaQuotaTrack map to be compacted while preserving live entries")
	}
	if liveSample.day != "2026-12-02" || liveSample.bytes != 42 {
		t.Fatalf("expected live-50 preserved intact after compaction, got %+v", liveSample)
	}

	// Verify 10,000-entry cap for same-day keys.
	for i := 0; i < maxMediaQuotaTrackEntries+50; i++ {
		e2.recordMediaQuotaUsed(fmt.Sprintf("cap-%d", i), 1, day2)
	}
	e2.mediaQuotaMu.Lock()
	e2Len := len(e2.mediaQuotaTrack)
	e2.mediaQuotaMu.Unlock()
	if e2Len != maxMediaQuotaTrackEntries {
		t.Fatalf("expected mediaQuotaTrack capped at %d entries, got %d", maxMediaQuotaTrackEntries, e2Len)
	}

	// 4. Engine.Close clears mediaQuotaTrack cleanly.
	if err := e1.Close(); err != nil {
		t.Fatalf("e1.Close: %v", err)
	}
	e1.mediaQuotaMu.Lock()
	nilAfterClose := e1.mediaQuotaTrack == nil
	peakAfterClose := e1.mediaQuotaPeak
	e1.mediaQuotaMu.Unlock()
	if !nilAfterClose || peakAfterClose != 0 {
		t.Fatalf("expected e1.mediaQuotaTrack == nil and peak == 0 after Close, got nil=%v peak=%d", nilAfterClose, peakAfterClose)
	}
	if got := e1.remainingDailyMediaBytes(key); got != 1000 {
		t.Fatalf("expected remainingDailyMediaBytes safe after Close, got %d", got)
	}
}

package validate

import (
	"fmt"
	"sync"
	"testing"
)

func TestRegexpCacheRingBufferEviction(t *testing.T) {
	c := newRegexpCache(maxRegexpCacheLen)
	if len(c.ring) != c.max || cap(c.ring) != c.max {
		t.Fatalf("expected fixed ring length/cap %d, got len=%d cap=%d", c.max, len(c.ring), cap(c.ring))
	}
	initialBacking := &c.ring[0]

	const totalPatterns = 3500
	for i := 0; i < totalPatterns; i++ {
		pat := fmt.Sprintf(`^item-%d-[a-z]+$`, i)
		re, err := c.getOrCompile(pat)
		if err != nil {
			t.Fatalf("getOrCompile(%q): %v", pat, err)
		}
		if !re.MatchString(fmt.Sprintf("item-%d-ok", i)) {
			t.Fatalf("compiled regex %q did not match expected input", pat)
		}
		if len(c.entries) > c.max {
			t.Fatalf("at %d: len(c.entries)=%d exceeded c.max=%d", i, len(c.entries), c.max)
		}
		if len(c.ring) != c.max {
			t.Fatalf("at %d: len(c.ring)=%d != c.max=%d", i, len(c.ring), c.max)
		}
	}

	if len(c.entries) != c.max {
		t.Fatalf("expected len(c.entries)==%d, got %d", c.max, len(c.entries))
	}
	if len(c.ring) != c.max || cap(c.ring) != c.max {
		t.Fatalf("expected ring len/cap==%d, got len=%d cap=%d", c.max, len(c.ring), cap(c.ring))
	}
	if &c.ring[0] != initialBacking {
		t.Fatal("expected ring backing array to never reallocate across 3,500 insertions")
	}

	// Verify exact FIFO eviction: oldest (totalPatterns - c.max) patterns evicted, newest c.max retained.
	evictedCutoff := totalPatterns - c.max
	for i := 0; i < evictedCutoff; i++ {
		pat := fmt.Sprintf(`^item-%d-[a-z]+$`, i)
		if _, exists := c.entries[pat]; exists {
			t.Fatalf("expected old pattern %q to have been evicted", pat)
		}
	}
	for i := evictedCutoff; i < totalPatterns; i++ {
		pat := fmt.Sprintf(`^item-%d-[a-z]+$`, i)
		if _, exists := c.entries[pat]; !exists {
			t.Fatalf("expected recent pattern %q to remain cached", pat)
		}
	}

	// Cache hit returns identical *regexp.Regexp without advancing head.
	headBefore := c.head
	newestPat := fmt.Sprintf(`^item-%d-[a-z]+$`, totalPatterns-1)
	re1, err := c.getOrCompile(newestPat)
	if err != nil {
		t.Fatalf("re-fetch newest pattern: %v", err)
	}
	re2, err := c.getOrCompile(newestPat)
	if err != nil {
		t.Fatalf("second re-fetch newest pattern: %v", err)
	}
	if re1 != re2 || c.head != headBefore {
		t.Fatalf("expected cache hit with unchanged head=%d, got head=%d samePtr=%v", headBefore, c.head, re1 == re2)
	}

	// Concurrent compile/evict under -race.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				pat := fmt.Sprintf(`^conc-%d-%d$`, gid, i)
				if _, err := c.getOrCompile(pat); err != nil {
					t.Errorf("concurrent getOrCompile(%q): %v", pat, err)
					return
				}
			}
		}(g)
	}
	wg.Wait()

	c.mu.RLock()
	finalEntries := len(c.entries)
	finalRing := len(c.ring)
	c.mu.RUnlock()
	if finalEntries > c.max || finalRing != c.max {
		t.Fatalf("post-concurrency invariants violated: entries=%d ring=%d max=%d", finalEntries, finalRing, c.max)
	}
}

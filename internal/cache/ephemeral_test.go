package cache

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"go.uber.org/goleak"
)

func TestMemoryEphemeralStoreLifecycleAndFailClosedCapacity(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	store := NewMemoryEphemeralStoreWithClock(3, func() time.Time { return now })
	defer func() { _ = store.Close() }()

	// Validation errors.
	if err := store.Set(ctx, "", []byte("x"), time.Minute); err == nil {
		t.Fatal("expected error for empty key")
	}
	if err := store.Set(ctx, "k", []byte("x"), 0); err == nil {
		t.Fatal("expected error for non-positive ttl")
	}

	// Set, Get, byte slice immutability.
	orig := []byte("secret-value")
	if err := store.Set(ctx, "k1", orig, 5*time.Minute); err != nil {
		t.Fatalf("Set k1: %v", err)
	}
	orig[0] = 'X' // mutating caller slice must not mutate stored value
	got, ok, err := store.Get(ctx, "k1")
	if err != nil || !ok || string(got) != "secret-value" {
		t.Fatalf("Get k1: got=%q ok=%v err=%v", string(got), ok, err)
	}
	got[0] = 'Y' // mutating returned slice must not mutate stored value
	gotAgain, ok, err := store.Get(ctx, "k1")
	if err != nil || !ok || string(gotAgain) != "secret-value" {
		t.Fatalf("Get k1 again: got=%q ok=%v err=%v", string(gotAgain), ok, err)
	}

	// SetNX atomic single-use.
	ok, err = store.SetNX(ctx, "jti-1", []byte("1"), 5*time.Minute)
	if err != nil || !ok {
		t.Fatalf("first SetNX jti-1: ok=%v err=%v", ok, err)
	}
	ok, err = store.SetNX(ctx, "jti-1", []byte("1"), 5*time.Minute)
	if err != nil || ok {
		t.Fatalf("replay SetNX jti-1 expected false, got ok=%v err=%v", ok, err)
	}

	// Fill remaining capacity (max=3: k1, jti-1, k2).
	if err := store.Set(ctx, "k2", []byte("v2"), 2*time.Minute); err != nil {
		t.Fatalf("Set k2: %v", err)
	}

	// Store is now full of 3 unexpired entries -> Set and SetNX MUST fail closed (never evict live security state!).
	if err := store.Set(ctx, "k3", []byte("v3"), time.Minute); !errors.Is(err, ErrEphemeralCapacityExceeded) {
		t.Fatalf("expected ErrEphemeralCapacityExceeded on Set when full, got %v", err)
	}
	if ok, err := store.SetNX(ctx, "jti-2", []byte("1"), time.Minute); ok || !errors.Is(err, ErrEphemeralCapacityExceeded) {
		t.Fatalf("expected ErrEphemeralCapacityExceeded on SetNX when full, got ok=%v err=%v", ok, err)
	}
	// Updating an existing key still succeeds at capacity.
	if err := store.Set(ctx, "k1", []byte("updated"), 5*time.Minute); err != nil {
		t.Fatalf("updating existing key at capacity failed: %v", err)
	}
	// Existing replay guard jti-1 MUST remain intact!
	if _, exists, err := store.Get(ctx, "jti-1"); err != nil || !exists {
		t.Fatalf("SECURITY VIOLATION: jti-1 evicted at capacity: exists=%v err=%v", exists, err)
	}

	// Advance clock by 2m01s -> k2 expires, freeing 1 slot while k1 and jti-1 stay alive.
	now = now.Add(2*time.Minute + time.Second)
	if _, ok, err := store.Get(ctx, "k2"); err != nil || ok {
		t.Fatalf("expected k2 expired, got ok=%v err=%v", ok, err)
	}
	if err := store.Set(ctx, "k3", []byte("v3"), time.Minute); err != nil {
		t.Fatalf("expected Set k3 allowed after k2 expired, got %v", err)
	}

	// GetDel returns value once and deletes atomically.
	val, ok, err := store.GetDel(ctx, "k3")
	if err != nil || !ok || string(val) != "v3" {
		t.Fatalf("GetDel k3: val=%q ok=%v err=%v", string(val), ok, err)
	}
	if _, ok, err := store.GetDel(ctx, "k3"); err != nil || ok {
		t.Fatalf("second GetDel k3 expected miss, got ok=%v err=%v", ok, err)
	}

	// Delete removes key.
	if err := store.Delete(ctx, "k1"); err != nil {
		t.Fatalf("Delete k1: %v", err)
	}
	if _, ok, err := store.Get(ctx, "k1"); err != nil || ok {
		t.Fatalf("expected k1 deleted, got ok=%v err=%v", ok, err)
	}
}

func TestRedisEphemeralStoreWithMiniredis(t *testing.T) {
	defer goleak.VerifyNone(t)

	ctx := context.Background()
	mr := miniredis.RunT(t)
	defer mr.Close()
	client, err := NewRedisClient("redis://" + mr.Addr() + "/0")
	if err != nil {
		t.Fatalf("NewRedisClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	store := NewRedisEphemeralStore(client.Universal())
	defer func() { _ = store.Close() }()

	// Verify Set, key prefix, and Get.
	payload := []byte{0x00, 0x01, 'o', 'k', 0xff}
	if err := store.Set(ctx, "webauthn:ch:u1:login:abc", payload, 5*time.Minute); err != nil {
		t.Fatalf("Set: %v", err)
	}
	if !mr.Exists(redisEphemeralKeyPrefix + "webauthn:ch:u1:login:abc") {
		t.Fatalf("expected key under prefix %q in Redis", redisEphemeralKeyPrefix)
	}
	got, ok, err := store.Get(ctx, "webauthn:ch:u1:login:abc")
	if err != nil || !ok || !bytes.Equal(got, payload) {
		t.Fatalf("Get: got=%x ok=%v err=%v", got, ok, err)
	}

	// Verify GetDel is atomic and preserves binary payloads even after SCRIPT FLUSH (NOSCRIPT fallback).
	if err := client.Universal().ScriptFlush(ctx).Err(); err != nil {
		t.Fatalf("ScriptFlush: %v", err)
	}
	gotDel, ok, err := store.GetDel(ctx, "webauthn:ch:u1:login:abc")
	if err != nil || !ok || !bytes.Equal(gotDel, payload) {
		t.Fatalf("GetDel: got=%x ok=%v err=%v", gotDel, ok, err)
	}
	if _, ok, err := store.GetDel(ctx, "webauthn:ch:u1:login:abc"); err != nil || ok {
		t.Fatalf("second GetDel expected miss, got ok=%v err=%v", ok, err)
	}

	// Verify SetNX single-use semantics and TTL expiry.
	acquired, err := store.SetNX(ctx, "mfa:jti:tok-1", []byte("1"), 2*time.Second)
	if err != nil || !acquired {
		t.Fatalf("first SetNX: acquired=%v err=%v", acquired, err)
	}
	acquired2, err := store.SetNX(ctx, "mfa:jti:tok-1", []byte("1"), 2*time.Second)
	if err != nil || acquired2 {
		t.Fatalf("replay SetNX expected false, got acquired=%v err=%v", acquired2, err)
	}
	mr.FastForward(3 * time.Second)
	if _, ok, err := store.Get(ctx, "mfa:jti:tok-1"); err != nil || ok {
		t.Fatalf("expected mfa:jti:tok-1 expired after FastForward, got ok=%v err=%v", ok, err)
	}

	// Verify Delete.
	if err := store.Set(ctx, "oidc:state:s1", []byte(`{"state":"s1"}`), time.Minute); err != nil {
		t.Fatalf("Set oidc: %v", err)
	}
	if err := store.Delete(ctx, "oidc:state:s1"); err != nil {
		t.Fatalf("Delete oidc: %v", err)
	}
	if _, ok, err := store.Get(ctx, "oidc:state:s1"); err != nil || ok {
		t.Fatalf("expected oidc:state:s1 deleted, got ok=%v err=%v", ok, err)
	}

	// Concurrency test: 16 goroutines racing on GetDel -> exactly 1 winner!
	if err := store.Set(ctx, "race:getdel", []byte("once"), time.Minute); err != nil {
		t.Fatalf("Set race:getdel: %v", err)
	}
	var (
		wg            sync.WaitGroup
		getDelWinners atomic.Int32
		setNXWinners  atomic.Int32
	)
	for i := 0; i < 16; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			if v, ok, err := store.GetDel(ctx, "race:getdel"); err == nil && ok && string(v) == "once" {
				getDelWinners.Add(1)
			}
		}()
		go func(id int) {
			defer wg.Done()
			if ok, err := store.SetNX(ctx, "race:setnx", []byte(fmt.Sprintf("w-%d", id)), time.Minute); err == nil && ok {
				setNXWinners.Add(1)
			}
		}(i)
	}
	wg.Wait()
	if got := getDelWinners.Load(); got != 1 {
		t.Fatalf("expected exactly 1 GetDel winner under contention, got %d", got)
	}
	if got := setNXWinners.Load(); got != 1 {
		t.Fatalf("expected exactly 1 SetNX winner under contention, got %d", got)
	}

	// When Redis goes down, operations return errors (fail closed for callers).
	mr.Close()
	if _, err := store.SetNX(ctx, "mfa:jti:down", []byte("1"), time.Minute); err == nil {
		t.Fatal("expected SetNX error when Redis is closed")
	}
	if _, _, err := store.Get(ctx, "mfa:jti:down"); err == nil {
		t.Fatal("expected Get error when Redis is closed")
	}
	if _, _, err := store.GetDel(ctx, "mfa:jti:down"); err == nil {
		t.Fatal("expected GetDel error when Redis is closed")
	}
}

func TestMemoryEphemeralStoreCompactsAfterSpikeExpiry(t *testing.T) {
	ctx := context.Background()

	t.Run("full expiry compacts empty map when peak >= 256", func(t *testing.T) {
		now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
		store := NewMemoryEphemeralStoreWithClock(2000, func() time.Time { return now })
		defer func() { _ = store.Close() }()

		for i := 0; i < 400; i++ {
			if err := store.Set(ctx, fmt.Sprintf("spike:%d", i), []byte("v"), time.Minute); err != nil {
				t.Fatalf("Set %d: %v", i, err)
			}
		}

		store.mu.Lock()
		defPart := store.partitions[ephemeralNamespaceDefault]
		ptrBefore := reflect.ValueOf(defPart.entries).Pointer()
		peakBefore := defPart.peakEntries
		store.mu.Unlock()
		if peakBefore != 400 {
			t.Fatalf("expected peakEntries=400, got %d", peakBefore)
		}

		now = now.Add(2 * time.Minute)
		if err := store.Set(ctx, "after-spike", []byte("fresh"), 5*time.Minute); err != nil {
			t.Fatalf("Set after-spike: %v", err)
		}

		store.mu.Lock()
		defPart = store.partitions[ephemeralNamespaceDefault]
		ptrAfter := reflect.ValueOf(defPart.entries).Pointer()
		lenAfter := len(defPart.entries)
		peakAfter := defPart.peakEntries
		store.mu.Unlock()

		if ptrAfter == ptrBefore || lenAfter != 1 || peakAfter != 1 {
			t.Fatalf("expected compacted map with 1 live entry, got ptrChanged=%v len=%d peak=%d",
				ptrAfter != ptrBefore, lenAfter, peakAfter)
		}
		got, ok, err := store.Get(ctx, "after-spike")
		if err != nil || !ok || string(got) != "fresh" {
			t.Fatalf("expected after-spike readable, got %q ok=%v err=%v", string(got), ok, err)
		}
	})

	t.Run("partial expiry compacts sparse map while preserving unexpired entries", func(t *testing.T) {
		now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
		store := NewMemoryEphemeralStoreWithClock(2000, func() time.Time { return now })
		defer func() { _ = store.Close() }()

		for i := 0; i < 1200; i++ {
			if err := store.Set(ctx, fmt.Sprintf("short:%d", i), []byte("tmp"), time.Minute); err != nil {
				t.Fatalf("Set short %d: %v", i, err)
			}
		}
		for i := 0; i < 50; i++ {
			if err := store.Set(ctx, fmt.Sprintf("live:%d", i), []byte(fmt.Sprintf("val-%d", i)), 10*time.Minute); err != nil {
				t.Fatalf("Set live %d: %v", i, err)
			}
		}

		store.mu.Lock()
		defPart := store.partitions[ephemeralNamespaceDefault]
		ptrBefore := reflect.ValueOf(defPart.entries).Pointer()
		peakBefore := defPart.peakEntries
		store.mu.Unlock()
		if peakBefore != 1250 {
			t.Fatalf("expected peakEntries=1250, got %d", peakBefore)
		}

		now = now.Add(2 * time.Minute)
		ok, err := store.SetNX(ctx, "live:new", []byte("new-val"), 10*time.Minute)
		if err != nil || !ok {
			t.Fatalf("SetNX live:new: ok=%v err=%v", ok, err)
		}

		store.mu.Lock()
		defPart = store.partitions[ephemeralNamespaceDefault]
		ptrAfter := reflect.ValueOf(defPart.entries).Pointer()
		lenAfter := len(defPart.entries)
		peakAfter := defPart.peakEntries
		store.mu.Unlock()

		if ptrAfter == ptrBefore || lenAfter != 51 || peakAfter != 51 {
			t.Fatalf("expected sparse map compacted to 51 entries, got ptrChanged=%v len=%d peak=%d",
				ptrAfter != ptrBefore, lenAfter, peakAfter)
		}

		for i := 0; i < 50; i++ {
			got, found, err := store.Get(ctx, fmt.Sprintf("live:%d", i))
			want := fmt.Sprintf("val-%d", i)
			if err != nil || !found || string(got) != want {
				t.Fatalf("live:%d lost after compaction: got=%q found=%v err=%v", i, string(got), found, err)
			}
		}
	})

	t.Run("GetDel drain compacts empty map", func(t *testing.T) {
		now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
		store := NewMemoryEphemeralStoreWithClock(1000, func() time.Time { return now })
		defer func() { _ = store.Close() }()

		for i := 0; i < 300; i++ {
			if err := store.Set(ctx, fmt.Sprintf("jti:%d", i), []byte("1"), 5*time.Minute); err != nil {
				t.Fatalf("Set %d: %v", i, err)
			}
		}
		store.mu.Lock()
		defPart := store.partitions[ephemeralNamespaceDefault]
		ptrBefore := reflect.ValueOf(defPart.entries).Pointer()
		store.mu.Unlock()

		for i := 0; i < 300; i++ {
			if _, ok, err := store.GetDel(ctx, fmt.Sprintf("jti:%d", i)); err != nil || !ok {
				t.Fatalf("GetDel %d: ok=%v err=%v", i, ok, err)
			}
		}

		store.mu.Lock()
		defPart = store.partitions[ephemeralNamespaceDefault]
		ptrAfter := reflect.ValueOf(defPart.entries).Pointer()
		lenAfter := len(defPart.entries)
		peakAfter := defPart.peakEntries
		store.mu.Unlock()

		if ptrAfter == ptrBefore || lenAfter != 0 || peakAfter != 0 {
			t.Fatalf("expected GetDel drain to compact map to 0, got ptrChanged=%v len=%d peak=%d",
				ptrAfter != ptrBefore, lenAfter, peakAfter)
		}
	})
}

func TestMemoryEphemeralStoreH1OIDCFloodCannotExhaustMFAJTINamespace(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	store := NewMemoryEphemeralStoreWithClock(defaultMaxEphemeralEntries, func() time.Time { return now })
	defer func() { _ = store.Close() }()

	// Flood scenario: 4,500 unauthenticated OIDC state writes saturate the oidc: namespace (cap 4096).
	var oidcSucceeded, oidcRejected int
	for i := 0; i < 4500; i++ {
		err := store.Set(ctx, fmt.Sprintf("oidc:state:flood-%d", i), []byte(`{"state":"x"}`), 10*time.Minute)
		switch {
		case err == nil:
			oidcSucceeded++
		case errors.Is(err, ErrEphemeralCapacityExceeded):
			oidcRejected++
		default:
			t.Fatalf("unexpected error during oidc flood at i=%d: %v", i, err)
		}
	}
	if oidcSucceeded != defaultMaxEphemeralEntries || oidcRejected != 4500-defaultMaxEphemeralEntries {
		t.Fatalf("expected oidc namespace capped at %d (rejected %d), got succeeded=%d rejected=%d",
			defaultMaxEphemeralEntries, 4500-defaultMaxEphemeralEntries, oidcSucceeded, oidcRejected)
	}

	// Owner MFA JTI SetNX MUST succeed cleanly in its isolated mfa: namespace!
	acquired, err := store.SetNX(ctx, "mfa:jti:owner-session-1", []byte("1"), 10*time.Minute)
	if err != nil || !acquired {
		t.Fatalf("SECURITY/DoS mfa:jti SetNX failed after oidc:state flood: acquired=%v err=%v", acquired, err)
	}
	// Replay of the same MFA JTI still fails cleanly.
	replayed, err := store.SetNX(ctx, "mfa:jti:owner-session-1", []byte("1"), 10*time.Minute)
	if err != nil || replayed {
		t.Fatalf("expected mfa:jti replay denied, got replayed=%v err=%v", replayed, err)
	}

	// Other namespaces (webauthn:, collab:, default) are likewise unaffected by oidc: saturation.
	if err := store.Set(ctx, "webauthn:ch:u1:login:abc", []byte("ch"), 5*time.Minute); err != nil {
		t.Fatalf("expected webauthn: namespace unaffected by oidc flood, got %v", err)
	}
	if err := store.Set(ctx, "collab:ticket:t1", []byte("tk"), time.Minute); err != nil {
		t.Fatalf("expected collab: namespace unaffected by oidc flood, got %v", err)
	}
	if err := store.Set(ctx, "misc:key:1", []byte("v"), time.Minute); err != nil {
		t.Fatalf("expected default namespace unaffected by oidc flood, got %v", err)
	}
}

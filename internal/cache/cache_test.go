package cache

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
	"go.uber.org/goleak"
)

func TestMemoryDeliveryCacheHitMissExpiryAndTagInvalidation(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	c := NewMemoryDeliveryCacheWithClock(2, func() time.Time { return now })
	ctx := context.Background()

	if _, ok := c.Get(ctx, "k1"); ok {
		t.Fatal("expected cache miss on empty cache")
	}

	c.Set(ctx, "k1", CachedResponse{
		Status:        200,
		ContentType:   "application/json",
		ETag:          `"e1"`,
		SurrogateKeys: []string{"site:default", "type:posts", "entry:1"},
		Body:          []byte(`{"id":"1"}`),
	}, time.Minute)
	c.Set(ctx, "k2", CachedResponse{
		Status:        200,
		ContentType:   "application/json",
		ETag:          `"e2"`,
		SurrogateKeys: []string{"site:default", "type:authors", "entry:2"},
		Body:          []byte(`{"id":"2"}`),
	}, time.Minute)

	got1, ok := c.Get(ctx, "k1")
	if !ok || string(got1.Body) != `{"id":"1"}` {
		t.Fatalf("expected hit for k1, got %+v ok=%v", got1, ok)
	}
	ro1, ok := c.GetReadOnly(ctx, "k1")
	if !ok || string(ro1.Body) != `{"id":"1"}` || ro1.ETag != `"e1"` {
		t.Fatalf("expected GetReadOnly hit for k1, got %+v ok=%v", ro1, ok)
	}
	if _, ok := c.GetReadOnly(ctx, "missing"); ok {
		t.Fatal("expected GetReadOnly miss for missing key")
	}

	// Tag invalidation removes only matching entries.
	if err := c.InvalidateTags(ctx, []string{"entry:1"}); err != nil {
		t.Fatalf("InvalidateTags: %v", err)
	}
	if _, ok := c.Get(ctx, "k1"); ok {
		t.Fatal("expected k1 invalidated by tag entry:1")
	}
	if _, ok := c.Get(ctx, "k2"); !ok {
		t.Fatal("expected k2 to remain cached after entry:1 invalidation")
	}

	// Capacity eviction when adding 2 more entries (maxEntries=2).
	now = now.Add(time.Second)
	c.Set(ctx, "k3", CachedResponse{Status: 200, Body: []byte(`{"id":"3"}`)}, time.Minute)
	now = now.Add(time.Second)
	c.Set(ctx, "k4", CachedResponse{Status: 200, Body: []byte(`{"id":"4"}`)}, time.Minute)
	if _, ok := c.Get(ctx, "k2"); ok {
		t.Fatal("expected oldest entry k2 evicted when capacity exceeded")
	}

	// Expiry check.
	now = now.Add(2 * time.Minute)
	if _, ok := c.Get(ctx, "k3"); ok {
		t.Fatal("expected k3 expired")
	}
}

func TestMemoryDeliveryCacheLRUByteCapAndVersionedSnapshot(t *testing.T) {
	ctx := context.Background()

	t.Run("O(1) LRU order and byte cap", func(t *testing.T) {
		now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
		c := NewMemoryDeliveryCacheWithLimits(10, 50, func() time.Time { return now })

		// Each entry ~22 bytes ("k1" + 20-byte body)
		body20 := []byte(strings.Repeat("a", 20))
		c.Set(ctx, "k1", CachedResponse{Status: 200, Body: body20}, time.Minute)
		c.Set(ctx, "k2", CachedResponse{Status: 200, Body: body20}, time.Minute)

		// Touch k1 so k2 becomes least-recently-used.
		if _, ok := c.Get(ctx, "k1"); !ok {
			t.Fatal("expected k1 hit")
		}

		// Adding k3 exceeds 50 bytes -> evicts k2 (LRU), keeps k1 (MRU).
		c.Set(ctx, "k3", CachedResponse{Status: 200, Body: body20}, time.Minute)
		if _, ok := c.Get(ctx, "k2"); ok {
			t.Fatal("expected LRU entry k2 evicted by byte cap")
		}
		if _, ok := c.Get(ctx, "k1"); !ok {
			t.Fatal("expected MRU entry k1 preserved")
		}

		// Single entry larger than maxBytes is not cached.
		c.Set(ctx, "huge", CachedResponse{Status: 200, Body: make([]byte, 100)}, time.Minute)
		if _, ok := c.Get(ctx, "huge"); ok {
			t.Fatal("expected oversized entry not cached")
		}
	})

	t.Run("SnapshotTagVersions blocks stale write after concurrent InvalidateTags", func(t *testing.T) {
		now := time.Date(2026, 11, 25, 12, 0, 0, 0, time.UTC)
		c := NewMemoryDeliveryCacheWithClock(100, func() time.Time { return now })
		var vc VersionedDeliveryCache = c

		tags := []string{"site:default", "type:posts", "entry:e1"}
		snap := vc.SnapshotTagVersions(ctx, tags)

		// Concurrent mutation invalidates entry:e1 while compute() is in flight.
		if err := c.InvalidateTags(ctx, []string{"entry:e1"}); err != nil {
			t.Fatalf("InvalidateTags: %v", err)
		}

		// Stale write using pre-invalidation snapshot must be dropped cleanly.
		if err := vc.SetWithTagVersions(ctx, "posts:e1", CachedResponse{
			Status:        200,
			SurrogateKeys: tags,
			Body:          []byte(`{"title":"stale"}`),
		}, time.Minute, snap); err != nil {
			t.Fatalf("SetWithTagVersions: %v", err)
		}
		if _, ok := c.Get(ctx, "posts:e1"); ok {
			t.Fatal("expected cache miss: stale SetWithTagVersions must not populate cache after InvalidateTags")
		}

		// Fresh snapshot + SetWithTagVersions without racing invalidation populates cache normally.
		freshSnap := vc.SnapshotTagVersions(ctx, tags)
		if err := vc.SetWithTagVersions(ctx, "posts:e1", CachedResponse{
			Status:        200,
			SurrogateKeys: tags,
			Body:          []byte(`{"title":"fresh"}`),
		}, time.Minute, freshSnap); err != nil {
			t.Fatalf("SetWithTagVersions fresh: %v", err)
		}
		got, ok := c.Get(ctx, "posts:e1")
		if !ok || string(got.Body) != `{"title":"fresh"}` {
			t.Fatalf("expected fresh cached hit, got %+v ok=%v", got, ok)
		}
	})
}

func TestRedisClientAndDeliveryCacheWithMiniredis(t *testing.T) {
	defer goleak.VerifyNone(t)

	mr := miniredis.RunT(t)
	defer mr.Close()
	mr.RequireAuth("testpass")

	rawURL := fmt.Sprintf("redis://:testpass@%s/2", mr.Addr())
	client, err := NewRedisClient(rawURL)
	if err != nil {
		t.Fatalf("NewRedisClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	ctx := context.Background()
	if err := client.Ping(ctx); err != nil {
		t.Fatalf("Ping failed: %v", err)
	}

	// Wrong password must fail AUTH cleanly.
	badClient, err := NewRedisClient(fmt.Sprintf("redis://:wrong@%s/2", mr.Addr()))
	if err != nil {
		t.Fatalf("NewRedisClient bad: %v", err)
	}
	if err := badClient.Ping(ctx); err == nil {
		_ = badClient.Close()
		t.Fatal("expected AUTH failure with wrong password")
	}
	_ = badClient.Close()

	// Test RedisDeliveryCache set/get/tag invalidation.
	rcache := NewRedisDeliveryCache(client)
	rcache.Set(ctx, "posts:list", CachedResponse{
		Status:        200,
		ContentType:   "application/json",
		ETag:          `"sha256:abc"`,
		SurrogateKeys: []string{"site:default", "type:posts", "entry:e1"},
		Body:          []byte(`{"items":[{"id":"e1"}]}`),
	}, 60*time.Second)

	got, ok := rcache.Get(ctx, "posts:list")
	if !ok || string(got.Body) != `{"items":[{"id":"e1"}]}` || got.ETag != `"sha256:abc"` {
		t.Fatalf("unexpected redis cache get: %+v ok=%v", got, ok)
	}

	if err := rcache.InvalidateTags(ctx, []string{"entry:e1"}); err != nil {
		t.Fatalf("InvalidateTags: %v", err)
	}
	if _, ok := rcache.Get(ctx, "posts:list"); ok {
		t.Fatal("expected posts:list invalidated by tag entry:e1")
	}

	// Verify O(1) tag generation counter and 86400s TTL in DB 2.
	mr.Select(2)
	tagVer, err := mr.Get(redisTagVerKeyPrefix + "entry:e1")
	if err != nil || tagVer != "1" {
		t.Fatalf("expected tag generation counter == 1 for entry:e1, got %q err=%v", tagVer, err)
	}
	if ttl := mr.TTL(redisTagVerKeyPrefix + "entry:e1"); ttl != 86400*time.Second {
		t.Fatalf("expected tagver TTL == 86400s, got %v", ttl)
	}

	// Verify EVALSHA NOSCRIPT fallback after SCRIPT FLUSH.
	if err := client.Universal().ScriptFlush(ctx).Err(); err != nil {
		t.Fatalf("ScriptFlush: %v", err)
	}
	if err := rcache.InvalidateTags(ctx, []string{"entry:e1"}); err != nil {
		t.Fatalf("InvalidateTags after ScriptFlush: %v", err)
	}
	tagVer2, err := mr.Get(redisTagVerKeyPrefix + "entry:e1")
	if err != nil || tagVer2 != "2" {
		t.Fatalf("expected tag generation counter == 2 after ScriptFlush fallback, got %q err=%v", tagVer2, err)
	}

	// Re-caching after invalidation picks up generation 2 and hits cleanly.
	rcache.Set(ctx, "posts:list", CachedResponse{
		Status:        200,
		ContentType:   "application/json",
		SurrogateKeys: []string{"site:default", "entry:e1"},
		Body:          []byte(`{"items":[{"id":"e1","v":2}]}`),
	}, 60*time.Second)
	got2, ok := rcache.Get(ctx, "posts:list")
	if !ok || string(got2.Body) != `{"items":[{"id":"e1","v":2}]}` {
		t.Fatalf("expected fresh cache hit after tag bump, got %+v ok=%v", got2, ok)
	}

	// Verify NewRedisClientFromUniversal wrapper works seamlessly.
	rawUniversal := redis.NewClient(&redis.Options{
		Addr:            mr.Addr(),
		Password:        "testpass",
		DB:              2,
		Protocol:        2,
		DisableIdentity: true,
	})
	wrapped := NewRedisClientFromUniversal(rawUniversal)
	defer func() { _ = wrapped.Close() }()
	if err := wrapped.Ping(ctx); err != nil {
		t.Fatalf("wrapped Ping: %v", err)
	}
	rc2 := NewRedisDeliveryCache(wrapped)
	got3, ok := rc2.Get(ctx, "posts:list")
	if !ok || string(got3.Body) != `{"items":[{"id":"e1","v":2}]}` {
		t.Fatalf("expected hit via wrapped UniversalClient, got %+v ok=%v", got3, ok)
	}
}

func TestMemoryDeliveryCacheCompactsAfterTagInvalidation(t *testing.T) {
	ctx := context.Background()

	t.Run("partial invalidation compacts sparse entries and tagIndex while preserving live entries", func(t *testing.T) {
		now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
		c := NewMemoryDeliveryCacheWithClock(2000, func() time.Time { return now })
		defer func() { _ = c.Close() }()

		for i := 0; i < 1200; i++ {
			c.Set(ctx, fmt.Sprintf("spike:%d", i), CachedResponse{
				Status:        200,
				SurrogateKeys: []string{"site:default", "batch:spike", fmt.Sprintf("entry:spike-%d", i)},
				Body:          []byte(`{"kind":"spike"}`),
			}, 5*time.Minute)
		}
		for i := 0; i < 20; i++ {
			c.Set(ctx, fmt.Sprintf("keep:%d", i), CachedResponse{
				Status:        200,
				SurrogateKeys: []string{"site:default", "batch:keep", fmt.Sprintf("entry:keep-%d", i)},
				Body:          []byte(fmt.Sprintf(`{"keep":%d}`, i)),
			}, 5*time.Minute)
		}

		c.mu.Lock()
		entriesPtrBefore := reflect.ValueOf(c.entries).Pointer()
		tagsPtrBefore := reflect.ValueOf(c.tagIndex).Pointer()
		if c.peakEntries != 1220 || c.peakTags != 1223 {
			t.Fatalf("unexpected peaks before invalidation: entries=%d tags=%d", c.peakEntries, c.peakTags)
		}
		c.mu.Unlock()

		if err := c.InvalidateTags(ctx, []string{"batch:spike"}); err != nil {
			t.Fatalf("InvalidateTags: %v", err)
		}

		c.mu.Lock()
		entriesPtrAfter := reflect.ValueOf(c.entries).Pointer()
		tagsPtrAfter := reflect.ValueOf(c.tagIndex).Pointer()
		entriesLen, peakEntries := len(c.entries), c.peakEntries
		tagsLen, peakTags := len(c.tagIndex), c.peakTags
		c.mu.Unlock()

		if entriesPtrAfter == entriesPtrBefore || entriesLen != 20 || peakEntries != 20 {
			t.Fatalf("expected entries compacted to 20, got ptrChanged=%v len=%d peak=%d",
				entriesPtrAfter != entriesPtrBefore, entriesLen, peakEntries)
		}
		if tagsPtrAfter == tagsPtrBefore || tagsLen != 22 || peakTags != 22 {
			t.Fatalf("expected tagIndex compacted to 22, got ptrChanged=%v len=%d peak=%d",
				tagsPtrAfter != tagsPtrBefore, tagsLen, peakTags)
		}

		// Live entries remain intact; invalidated entries are gone.
		if _, ok := c.Get(ctx, "spike:0"); ok {
			t.Fatal("expected spike:0 invalidated")
		}
		for i := 0; i < 20; i++ {
			got, ok := c.Get(ctx, fmt.Sprintf("keep:%d", i))
			want := fmt.Sprintf(`{"keep":%d}`, i)
			if !ok || string(got.Body) != want {
				t.Fatalf("expected keep:%d intact with body %q, got ok=%v body=%q", i, want, ok, string(got.Body))
			}
		}
	})

	t.Run("full invalidation compacts empty entries and tagIndex when peak >= 256", func(t *testing.T) {
		now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
		c := NewMemoryDeliveryCacheWithClock(1000, func() time.Time { return now })
		defer func() { _ = c.Close() }()

		for i := 0; i < 300; i++ {
			c.Set(ctx, fmt.Sprintf("full:%d", i), CachedResponse{
				Status:        200,
				SurrogateKeys: []string{"site:clear", fmt.Sprintf("entry:clear-%d", i)},
				Body:          []byte(`{"ok":true}`),
			}, 5*time.Minute)
		}

		c.mu.Lock()
		entriesPtrBefore := reflect.ValueOf(c.entries).Pointer()
		tagsPtrBefore := reflect.ValueOf(c.tagIndex).Pointer()
		c.mu.Unlock()

		if err := c.InvalidateTags(ctx, []string{"site:clear"}); err != nil {
			t.Fatalf("InvalidateTags: %v", err)
		}

		c.mu.Lock()
		entriesPtrAfter := reflect.ValueOf(c.entries).Pointer()
		tagsPtrAfter := reflect.ValueOf(c.tagIndex).Pointer()
		entriesLen, peakEntries := len(c.entries), c.peakEntries
		tagsLen, peakTags := len(c.tagIndex), c.peakTags
		c.mu.Unlock()

		if entriesPtrAfter == entriesPtrBefore || entriesLen != 0 || peakEntries != 0 {
			t.Fatalf("expected entries compacted to 0, got ptrChanged=%v len=%d peak=%d",
				entriesPtrAfter != entriesPtrBefore, entriesLen, peakEntries)
		}
		if tagsPtrAfter == tagsPtrBefore || tagsLen != 0 || peakTags != 0 {
			t.Fatalf("expected tagIndex compacted to 0, got ptrChanged=%v len=%d peak=%d",
				tagsPtrAfter != tagsPtrBefore, tagsLen, peakTags)
		}
	})
}

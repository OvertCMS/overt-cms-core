package cache

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"go.uber.org/goleak"
)

func TestRedisDeliveryCacheCASAndNilSnapshotSafety(t *testing.T) {
	defer goleak.VerifyNone(t)

	ctx := context.Background()
	mr := miniredis.RunT(t)
	defer mr.Close()
	client, err := NewRedisClient("redis://" + mr.Addr() + "/0")
	if err != nil {
		t.Fatalf("NewRedisClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	rc := NewRedisDeliveryCache(client)

	// 1. SetWithTagVersions with nil snapshot and non-empty surrogate keys MUST NOT cache
	// (prevents transient MGET errors from poisoning L2 with stale bodies stamped at new versions).
	if err := rc.SetWithTagVersions(ctx, "posts:nil-snap", CachedResponse{
		Status:        200,
		ContentType:   "application/json",
		SurrogateKeys: []string{"site:default", "entry:e1"},
		Body:          []byte(`{"title":"should-not-cache"}`),
	}, time.Minute, nil); err != nil {
		t.Fatalf("SetWithTagVersions nil snap returned error: %v", err)
	}
	if _, ok := rc.Get(ctx, "posts:nil-snap"); ok {
		t.Fatal("SECURITY/CACHE BUG: SetWithTagVersions cached response when snap == nil")
	}

	// 2. Atomic CAS Lua script MUST NOT overwrite a fresh cached entry with a stale slow reader's response.
	tags := []string{"site:default", "entry:e2"}
	staleSnap := rc.SnapshotTagVersions(ctx, tags) // version 0
	if err := rc.InvalidateTags(ctx, []string{"entry:e2"}); err != nil {
		t.Fatalf("InvalidateTags: %v", err)
	}

	freshSnap := rc.SnapshotTagVersions(ctx, tags) // version 1
	if err := rc.SetWithTagVersions(ctx, "posts:e2", CachedResponse{
		Status:        200,
		ContentType:   "application/json",
		SurrogateKeys: tags,
		Body:          []byte(`{"title":"fresh-v1"}`),
	}, time.Minute, freshSnap); err != nil {
		t.Fatalf("SetWithTagVersions fresh: %v", err)
	}

	// Slow stale reader arrives later with staleSnap (version 0) and tries to overwrite posts:e2.
	if err := rc.SetWithTagVersions(ctx, "posts:e2", CachedResponse{
		Status:        200,
		ContentType:   "application/json",
		SurrogateKeys: tags,
		Body:          []byte(`{"title":"stale-v0"}`),
	}, time.Minute, staleSnap); err != nil {
		t.Fatalf("SetWithTagVersions stale: %v", err)
	}

	// Fresh value MUST remain intact in Redis.
	got, ok := rc.Get(ctx, "posts:e2")
	if !ok || string(got.Body) != `{"title":"fresh-v1"}` {
		t.Fatalf("expected fresh-v1 preserved by CAS Lua script, got %+v ok=%v", got, ok)
	}

	// 3. InvalidateTags returns an error when Redis is unreachable.
	mr.Close()
	if err := rc.InvalidateTags(ctx, []string{"entry:e2"}); err == nil {
		t.Fatal("expected InvalidateTags to return error when Redis is closed")
	}
}

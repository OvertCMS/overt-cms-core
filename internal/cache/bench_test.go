package cache

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func BenchmarkMemoryDeliveryCache_Get_24KB(b *testing.B) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	c := NewMemoryDeliveryCacheWithClock(2048, func() time.Time { return now })
	ctx := context.Background()

	payload := bytes.Repeat([]byte(`{"id":"post_1","title":"Hello World","slug":"hello-world","body":"<p>Content</p>"},`), 280)
	c.Set(ctx, "default|/delivery/v1/collections/posts", CachedResponse{
		Status:        200,
		ContentType:   "application/json; charset=utf-8",
		ETag:          `"abc123def456"`,
		SurrogateKeys: []string{"site:default", "type:posts", "entry:e1", "entry:e2", "entry:e3"},
		CacheControl:  "public, max-age=60, stale-while-revalidate=300",
		Body:          payload,
	}, time.Minute)

	b.ReportAllocs()
	var got *CachedResponse
	for b.Loop() {
		got, _ = c.Get(ctx, "default|/delivery/v1/collections/posts")
	}
	_ = got
}

func BenchmarkMemoryDeliveryCache_GetReadOnly_24KB(b *testing.B) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	c := NewMemoryDeliveryCacheWithClock(2048, func() time.Time { return now })
	ctx := context.Background()

	payload := bytes.Repeat([]byte(`{"id":"post_1","title":"Hello World","slug":"hello-world","body":"<p>Content</p>"},`), 280)
	c.Set(ctx, "default|/delivery/v1/collections/posts", CachedResponse{
		Status:        200,
		ContentType:   "application/json; charset=utf-8",
		ETag:          `"abc123def456"`,
		SurrogateKeys: []string{"site:default", "type:posts", "entry:e1", "entry:e2", "entry:e3"},
		CacheControl:  "public, max-age=60, stale-while-revalidate=300",
		Body:          payload,
	}, time.Minute)

	b.ReportAllocs()
	var got *CachedResponse
	for b.Loop() {
		got, _ = c.GetReadOnly(ctx, "default|/delivery/v1/collections/posts")
	}
	_ = got
}

func BenchmarkMemoryDeliveryCache_SetWithTagVersions(b *testing.B) {
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	c := NewMemoryDeliveryCacheWithClock(2048, func() time.Time { return now })
	ctx := context.Background()

	tags := []string{"site:default", "type:posts", "entry:e1", "entry:e2"}
	snap := c.SnapshotTagVersions(ctx, tags)
	resp := CachedResponse{
		Status:        200,
		ContentType:   "application/json; charset=utf-8",
		ETag:          `"abc123def456"`,
		SurrogateKeys: tags,
		Body:          bytes.Repeat([]byte("x"), 4096),
	}

	b.ReportAllocs()
	for b.Loop() {
		_ = c.SetWithTagVersions(ctx, "default|/delivery/v1/collections/posts", resp, time.Minute, snap)
	}
}

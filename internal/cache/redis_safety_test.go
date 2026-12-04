package cache

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"go.uber.org/goleak"
)

func TestCacheDynamicSurrogateTagStaleReadPoisoningBlocked(t *testing.T) {
	ctx := context.Background()

	t.Run("MemoryDeliveryCache blocks stale write when unsnapshotted dynamic tag invalidated mid-compute", func(t *testing.T) {
		now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
		c := NewMemoryDeliveryCacheWithClock(100, func() time.Time { return now })

		// Baseline snapshot only knows site:default + type:posts (does NOT know expanded entry:author-1 yet).
		snap := c.SnapshotTagVersions(ctx, []string{"site:default", "type:posts"})

		// Concurrent invalidation hits ONLY entry:author-1 (not in baselineTags).
		if err := c.InvalidateTags(ctx, []string{"entry:author-1"}); err != nil {
			t.Fatalf("InvalidateTags: %v", err)
		}

		// Stale compute finishes with expanded SurrogateKeys including entry:author-1.
		_ = c.SetWithTagVersions(ctx, "post:hello?expand=author", CachedResponse{
			Status:        200,
			SurrogateKeys: []string{"site:default", "type:posts", "entry:hello", "entry:author-1"},
			Body:          []byte(`{"author":"stale"}`),
		}, time.Minute, snap)

		if _, hit := c.Get(ctx, "post:hello?expand=author"); hit {
			t.Fatal("stale write poisoned MemoryDeliveryCache for unsnapshotted dynamic tag entry:author-1")
		}

		// Nil snapshot on tagged response MUST also be rejected cleanly.
		_ = c.SetWithTagVersions(ctx, "post:nil-snap", CachedResponse{
			Status:        200,
			SurrogateKeys: []string{"site:default"},
			Body:          []byte(`{"x":1}`),
		}, time.Minute, nil)
		if _, hit := c.Get(ctx, "post:nil-snap"); hit {
			t.Fatal("expected nil tagVersions snapshot to skip caching tagged response")
		}
	})

	t.Run("RedisDeliveryCache blocks stale write on dynamic tag and uses cluster hash tags", func(t *testing.T) {
		defer goleak.VerifyNone(t)

		mr := miniredis.RunT(t)
		defer mr.Close()
		client, err := NewRedisClient("redis://" + mr.Addr() + "/0")
		if err != nil {
			t.Fatalf("NewRedisClient: %v", err)
		}
		defer func() { _ = client.Close() }()

		rc := NewRedisDeliveryCache(client)

		// Verify keys share cluster hash tag {cache}.
		if !strings.Contains(redisRespKeyPrefix, "{cache}") || !strings.Contains(redisTagVerKeyPrefix, "{cache}") || !strings.Contains(redisTagSeqKey, "{cache}") {
			t.Fatal("expected Redis cache keys to share {cache} hash tag for Redis Cluster compatibility")
		}

		snap := rc.SnapshotTagVersions(ctx, []string{"site:default", "type:posts"})

		// Concurrent invalidation bumps entry:author-1 (NOT in baseline snap).
		if err := rc.InvalidateTags(ctx, []string{"entry:author-1", "type:authors"}); err != nil {
			t.Fatalf("InvalidateTags: %v", err)
		}

		// Stale write containing dynamic tag entry:author-1 MUST be aborted.
		if err := rc.SetWithTagVersions(ctx, "post:hello?expand=author", CachedResponse{
			Status:        200,
			ContentType:   "application/json",
			SurrogateKeys: []string{"site:default", "type:posts", "entry:hello", "entry:author-1"},
			Body:          []byte(`{"author":"stale"}`),
		}, time.Minute, snap); err != nil {
			t.Fatalf("SetWithTagVersions: %v", err)
		}

		if _, hit := rc.Get(ctx, "post:hello?expand=author"); hit {
			t.Fatal("stale write poisoned RedisDeliveryCache for unsnapshotted dynamic tag entry:author-1")
		}
	})
}

func TestParseRedisURLValidationClusterAndTLS(t *testing.T) {
	t.Run("rejects malformed URLs, bad ports, bad db indices, and whitespace", func(t *testing.T) {
		for _, bad := range []string{
			"",
			"   ",
			"redis://localhost:6379/0 extra",
			"http://localhost:6379/0",
			"redis://:6379",
			"redis://localhost:6379/notadb",
			"redis://localhost:6379/-1",
			"redis://localhost:6379/0/extra",
			"redis://localhost:99999/0",
			"redis://localhost:0/0",
			"redis://node1:6379,",
			"redis://node1:6379,rediss://node2:6379",
			"redis://node1:6379,node2:99999",
		} {
			if _, err := ParseRedisURL(bad); err == nil {
				t.Fatalf("expected ParseRedisURL(%q) to fail", bad)
			}
		}
	})

	t.Run("parses single redis and rediss URLs with TLS 1.2+", func(t *testing.T) {
		opts, err := ParseRedisURL("redis://alice:secret@redis.internal:6380/3")
		if err != nil {
			t.Fatalf("ParseRedisURL single: %v", err)
		}
		if len(opts.Addrs) != 1 || opts.Addrs[0] != "redis.internal:6380" {
			t.Fatalf("unexpected addrs: %v", opts.Addrs)
		}
		if opts.Username != "alice" || opts.Password != "secret" || opts.DB != 3 {
			t.Fatalf("unexpected auth/db: user=%q pass=%q db=%d", opts.Username, opts.Password, opts.DB)
		}
		if opts.TLSConfig != nil {
			t.Fatal("expected nil TLSConfig for redis://")
		}

		tlsOpts, err := ParseRedisURL("rediss://:pw@cache.example.com:6379/0")
		if err != nil {
			t.Fatalf("ParseRedisURL rediss: %v", err)
		}
		if tlsOpts.TLSConfig == nil || tlsOpts.TLSConfig.MinVersion < tls.VersionTLS12 {
			t.Fatalf("expected TLS >= 1.2 for rediss://, got %+v", tlsOpts.TLSConfig)
		}
	})

	t.Run("parses comma-separated cluster addresses with bare hosts and full URLs", func(t *testing.T) {
		opts, err := ParseRedisURL("redis://user:pass@node1:6379,node2:6380,node3")
		if err != nil {
			t.Fatalf("ParseRedisURL cluster bare hosts: %v", err)
		}
		want := []string{"node1:6379", "node2:6380", "node3:6379"}
		if len(opts.Addrs) != len(want) {
			t.Fatalf("expected %v, got %v", want, opts.Addrs)
		}
		for i := range want {
			if opts.Addrs[i] != want[i] {
				t.Fatalf("addr[%d]: want %q, got %q", i, want[i], opts.Addrs[i])
			}
		}
		if opts.Username != "user" || opts.Password != "pass" || opts.DB != 0 {
			t.Fatalf("unexpected cluster creds/db: user=%q pass=%q db=%d", opts.Username, opts.Password, opts.DB)
		}

		tlsCluster, err := ParseRedisURL("rediss://node1:6379,rediss://node2:6380")
		if err != nil {
			t.Fatalf("ParseRedisURL rediss cluster: %v", err)
		}
		if len(tlsCluster.Addrs) != 2 || tlsCluster.TLSConfig == nil || tlsCluster.TLSConfig.MinVersion < tls.VersionTLS12 {
			t.Fatalf("unexpected rediss cluster opts: addrs=%v tls=%+v", tlsCluster.Addrs, tlsCluster.TLSConfig)
		}
		if tlsCluster.TLSConfig.ServerName != "" {
			t.Fatalf("expected empty ServerName in cluster TLS config, got %q", tlsCluster.TLSConfig.ServerName)
		}
	})
}

func TestRedisClientLifecycleCloseAndContextCancel(t *testing.T) {
	t.Run("Close is idempotent and prevents subsequent operations", func(t *testing.T) {
		defer goleak.VerifyNone(t)

		mr := miniredis.RunT(t)
		defer mr.Close()
		client, err := NewRedisClient("redis://" + mr.Addr() + "/0")
		if err != nil {
			t.Fatalf("NewRedisClient: %v", err)
		}
		if err := client.Ping(context.Background()); err != nil {
			t.Fatalf("Ping: %v", err)
		}
		if err := client.Close(); err != nil {
			t.Fatalf("first Close: %v", err)
		}
		if err := client.Close(); err != nil {
			t.Fatalf("second Close should be idempotent: %v", err)
		}
		if err := client.Ping(context.Background()); !errors.Is(err, ErrRedisClosed) {
			t.Fatalf("expected ErrRedisClosed after Close, got %v", err)
		}
	})

	t.Run("Context deadline interrupts blocked Ping promptly", func(t *testing.T) {
		defer goleak.VerifyNone(t)

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}

		var connMu sync.Mutex
		var heldConns []net.Conn
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				connMu.Lock()
				heldConns = append(heldConns, c)
				connMu.Unlock()
			}
		}()
		defer func() {
			_ = ln.Close()
			wg.Wait()
			connMu.Lock()
			for _, c := range heldConns {
				_ = c.Close()
			}
			connMu.Unlock()
		}()

		client, err := NewRedisClient("redis://" + ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = client.Close() }()

		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer cancel()

		start := time.Now()
		err = client.Ping(ctx)
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
		if elapsed > time.Second {
			t.Fatalf("context deadline took too long to unblock Ping: %v", elapsed)
		}
	})
}

package metrics_test

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	_ "modernc.org/sqlite"

	"github.com/OvertCMS/overt-cms-core/internal/metrics"
)

func TestMetricsExpositionContainsAllCollectors(t *testing.T) {
	t.Parallel()

	m := metrics.New()

	m.ObserveHTTP("delivery", "GET", http.StatusOK, 25*time.Millisecond)
	m.ObserveHTTP("delivery", "GET", http.StatusNotModified, 5*time.Millisecond)
	m.ObserveHTTP("agent", "POST", http.StatusCreated, 42*time.Millisecond)
	m.ObserveHTTP("admin", "DELETE", http.StatusNotFound, 10*time.Millisecond)
	m.ObserveHTTP("admin", "PATCH", http.StatusInternalServerError, 100*time.Millisecond)
	m.ObserveHTTP("delivery", "WEIRD_VERB", http.StatusSwitchingProtocols, -1*time.Second)

	m.IncCacheEvent("redis", "hit")
	m.IncCacheEvent("redis", "miss")
	m.IncCacheEvent("redis", "cas_abort")
	m.IncCacheEvent("memory", "invalidate")
	m.IncCacheEvent("redis", "error")

	m.IncRateLimitDecision("redis", "allow")
	m.IncRateLimitDecision("redis", "deny")
	m.IncRateLimitDecision("memory", "fallback")

	m.SetCollabGauge(3, 12)

	m.IncOutboxDelivery("success")
	m.IncOutboxDelivery("retry")
	m.IncOutboxDelivery("dlq")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	m.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 from metrics handler, got %d", rec.Code)
	}
	body := rec.Body.String()

	expectedSubstrings := []string{
		// Go runtime collector
		"go_goroutines",
		// HTTP requests counter
		`overtcms_http_requests_total{method="GET",plane="delivery",status_class="2xx"} 1`,
		`overtcms_http_requests_total{method="GET",plane="delivery",status_class="3xx"} 1`,
		`overtcms_http_requests_total{method="POST",plane="agent",status_class="2xx"} 1`,
		`overtcms_http_requests_total{method="DELETE",plane="admin",status_class="4xx"} 1`,
		`overtcms_http_requests_total{method="PATCH",plane="admin",status_class="5xx"} 1`,
		`overtcms_http_requests_total{method="OTHER",plane="delivery",status_class="1xx"} 1`,
		// HTTP duration histogram
		`overtcms_http_request_duration_seconds_count{method="GET",plane="delivery"} 2`,
		`overtcms_http_request_duration_seconds_count{method="POST",plane="agent"} 1`,
		// Cache events
		`overtcms_delivery_cache_events_total{backend="redis",event="hit"} 1`,
		`overtcms_delivery_cache_events_total{backend="redis",event="miss"} 1`,
		`overtcms_delivery_cache_events_total{backend="redis",event="cas_abort"} 1`,
		`overtcms_delivery_cache_events_total{backend="memory",event="invalidate"} 1`,
		`overtcms_delivery_cache_events_total{backend="redis",event="error"} 1`,
		// Rate limit decisions
		`overtcms_ratelimit_decisions_total{backend="redis",decision="allow"} 1`,
		`overtcms_ratelimit_decisions_total{backend="redis",decision="deny"} 1`,
		`overtcms_ratelimit_decisions_total{backend="memory",decision="fallback"} 1`,
		// Collab gauges
		`overtcms_collab_active_rooms 3`,
		`overtcms_collab_active_peers 12`,
		// Outbox deliveries
		`overtcms_outbox_deliveries_total{status="success"} 1`,
		`overtcms_outbox_deliveries_total{status="retry"} 1`,
		`overtcms_outbox_deliveries_total{status="dlq"} 1`,
	}

	for _, want := range expectedSubstrings {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output missing expected line %q\n--- full output ---\n%s", want, body)
		}
	}
}

func TestMetricsIsolationAndParallelConstruction(t *testing.T) {
	t.Parallel()

	const workers = 16
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			m := metrics.New()
			m.ObserveHTTP("delivery", http.MethodGet, http.StatusOK, time.Millisecond)
			m.SetCollabGauge(1, 2)
			if m.Registry() == nil {
				t.Error("expected non-nil registry")
			}
		}()
	}
	wg.Wait()

	// Ensure isolated Metrics.New() never registers into prometheus.DefaultGatherer.
	mfs, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatalf("gather default registry: %v", err)
	}
	for _, mf := range mfs {
		if strings.HasPrefix(mf.GetName(), "overtcms_") {
			t.Fatalf("expected prometheus.DefaultGatherer to remain clean, found %q", mf.GetName())
		}
	}

	// Two separate instances must not share counter state.
	a := metrics.New()
	b := metrics.New()
	a.IncOutboxDelivery("success")

	recB := httptest.NewRecorder()
	b.Handler().ServeHTTP(recB, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if strings.Contains(recB.Body.String(), `overtcms_outbox_deliveries_total{status="success"}`) {
		t.Fatalf("expected isolated registries not to leak counters across instances")
	}
}

func TestMetricsDefaultSingletonAndNilSafety(t *testing.T) {
	t.Parallel()

	d1 := metrics.Default()
	d2 := metrics.Default()
	if d1 == nil || d1 != d2 {
		t.Fatalf("expected Default() to return stable singleton instance, got %p and %p", d1, d2)
	}

	// Negative gauges clamp to zero.
	m := metrics.New()
	m.SetCollabGauge(-5, -10)
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec.Body.String(), "overtcms_collab_active_rooms 0") ||
		!strings.Contains(rec.Body.String(), "overtcms_collab_active_peers 0") {
		t.Fatalf("expected negative collab gauges clamped to 0, got:\n%s", rec.Body.String())
	}

	// Nil receiver calls must be no-ops and never panic.
	var nilMetrics *metrics.Metrics
	nilMetrics.ObserveHTTP("delivery", "GET", 200, time.Second)
	nilMetrics.IncCacheEvent("memory", "hit")
	nilMetrics.IncRateLimitDecision("memory", "allow")
	nilMetrics.SetCollabGauge(1, 1)
	nilMetrics.IncOutboxDelivery("success")
	nilMetrics.RegisterSQLDBStats(nil, "sqlite_write")
	nilMetrics.RegisterCollabGauges(func() int { return 1 }, func() int { return 2 })
	nilMetrics.RegisterPostgresPoolStats(func() metrics.PoolStats { return metrics.PoolStats{} })
	if nilMetrics.Registry() != nil {
		t.Fatal("expected nil Registry() for nil Metrics")
	}
	nilRec := httptest.NewRecorder()
	nilMetrics.Handler().ServeHTTP(nilRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if nilRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 from nil Metrics.Handler(), got %d", nilRec.Code)
	}
}

func TestRegisterSQLDBStatsCollabAndPostgresPoolMetrics(t *testing.T) {
	t.Parallel()

	m := metrics.New()

	// 1. RegisterSQLDBStats with a real in-memory SQLite *sql.DB (and verify idempotent re-registration).
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	db.SetMaxOpenConns(3)
	if err := db.Ping(); err != nil {
		t.Fatalf("ping sqlite: %v", err)
	}
	m.RegisterSQLDBStats(db, "sqlite_write")
	m.RegisterSQLDBStats(db, "sqlite_write") // re-registering same dbName must not panic
	m.RegisterSQLDBStats(nil, "ignored")

	// 2. RegisterCollabGauges with dynamic atomic counters (replacing static push gauges).
	var rooms atomic.Int64
	var peers atomic.Int64
	rooms.Store(4)
	peers.Store(9)
	m.RegisterCollabGauges(func() int { return int(rooms.Load()) }, nil)
	m.RegisterCollabGauges(func() int { return int(rooms.Load()) }, func() int { return int(peers.Load()) })

	// 3. RegisterPostgresPoolStats with dynamic PoolStats snapshot.
	var emptyAcquires atomic.Int64
	emptyAcquires.Store(7)
	m.RegisterPostgresPoolStats(func() metrics.PoolStats {
		return metrics.PoolStats{
			MaxConns:          20,
			TotalConns:        12,
			AcquiredConns:     5,
			IdleConns:         7,
			EmptyAcquireCount: emptyAcquires.Load(),
		}
	})
	m.RegisterPostgresPoolStats(nil) // no-op

	scrape := func() string {
		rec := httptest.NewRecorder()
		m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 from /metrics, got %d", rec.Code)
		}
		return rec.Body.String()
	}

	body := scrape()
	for _, want := range []string{
		`go_sql_open_connections{db_name="sqlite_write"}`,
		`go_sql_max_open_connections{db_name="sqlite_write"} 3`,
		`go_sql_in_use_connections{db_name="sqlite_write"}`,
		`go_sql_idle_connections{db_name="sqlite_write"}`,
		`go_sql_wait_count_total{db_name="sqlite_write"}`,
		`overtcms_collab_active_rooms 4`,
		`overtcms_collab_active_peers 9`,
		`overtcms_postgres_pool_max_conns 20`,
		`overtcms_postgres_pool_total_conns 12`,
		`overtcms_postgres_pool_acquired_conns 5`,
		`overtcms_postgres_pool_idle_conns 7`,
		`overtcms_postgres_pool_empty_acquire_total 7`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics output missing %q\n--- output ---\n%s", want, body)
		}
	}

	// Verify live updates and negative clamping on subsequent scrape.
	rooms.Store(-2)
	peers.Store(15)
	emptyAcquires.Store(11)
	body2 := scrape()
	for _, want := range []string{
		`overtcms_collab_active_rooms 0`,
		`overtcms_collab_active_peers 15`,
		`overtcms_postgres_pool_empty_acquire_total 11`,
	} {
		if !strings.Contains(body2, want) {
			t.Errorf("updated metrics output missing %q\n--- output ---\n%s", want, body2)
		}
	}
}

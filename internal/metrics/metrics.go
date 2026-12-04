package metrics

import (
	"database/sql"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// PoolStats is a backend-agnostic snapshot of PostgreSQL connection pool statistics.
type PoolStats struct {
	MaxConns          int32
	TotalConns        int32
	AcquiredConns     int32
	IdleConns         int32
	EmptyAcquireCount int64
}

var (
	defaultOnce     sync.Once
	defaultInstance *Metrics
)

// Metrics owns an isolated Prometheus registry and all OvertCMS Core
// observability collectors without mutating prometheus.DefaultRegisterer.
type Metrics struct {
	registry *prometheus.Registry

	mu               sync.Mutex
	sqlDBCollectors  map[string]prometheus.Collector
	pgPoolCollectors []prometheus.Collector
	roomsCollector   prometheus.Collector
	peersCollector   prometheus.Collector

	httpRequestsTotal   *prometheus.CounterVec
	httpRequestDuration *prometheus.HistogramVec
	cacheEventsTotal    *prometheus.CounterVec
	rateLimitDecisions  *prometheus.CounterVec
	collabActiveRooms   prometheus.Gauge
	collabActivePeers   prometheus.Gauge
	outboxDeliveries    *prometheus.CounterVec
}

// Default returns the process-wide singleton Metrics instance.
func Default() *Metrics {
	defaultOnce.Do(func() {
		defaultInstance = New()
	})
	return defaultInstance
}

// New constructs a new isolated Metrics instance backed by its own
// *prometheus.Registry, safe for parallel tests and multi-server setups.
func New() *Metrics {
	reg := prometheus.NewRegistry()

	m := &Metrics{
		registry:        reg,
		sqlDBCollectors: make(map[string]prometheus.Collector),
		httpRequestsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "overtcms_http_requests_total",
			Help: "Total number of HTTP requests handled by OvertCMS planes.",
		}, []string{"plane", "method", "status_class"}),
		httpRequestDuration: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "overtcms_http_request_duration_seconds",
			Help:    "HTTP request latency distribution in seconds by plane and method.",
			Buckets: prometheus.DefBuckets,
		}, []string{"plane", "method"}),
		cacheEventsTotal: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "overtcms_delivery_cache_events_total",
			Help: "Total number of delivery cache events by backend and event type.",
		}, []string{"backend", "event"}),
		rateLimitDecisions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "overtcms_ratelimit_decisions_total",
			Help: "Total number of rate limiter decisions by backend and decision.",
		}, []string{"backend", "decision"}),
		collabActiveRooms: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "overtcms_collab_active_rooms",
			Help: "Current number of active collaboration rooms.",
		}),
		collabActivePeers: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "overtcms_collab_active_peers",
			Help: "Current number of connected collaboration peers.",
		}),
		outboxDeliveries: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "overtcms_outbox_deliveries_total",
			Help: "Total number of outbox/webhook delivery outcomes by status.",
		}, []string{"status"}),
	}

	m.roomsCollector = m.collabActiveRooms
	m.peersCollector = m.collabActivePeers

	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		m.httpRequestsTotal,
		m.httpRequestDuration,
		m.cacheEventsTotal,
		m.rateLimitDecisions,
		m.collabActiveRooms,
		m.collabActivePeers,
		m.outboxDeliveries,
	)

	return m
}

// RegisterSQLDBStats registers a standard database/sql pool stats collector
// (go_sql_*) tagged with db_name on this isolated registry.
func (m *Metrics) RegisterSQLDBStats(db *sql.DB, dbName string) {
	if m == nil || db == nil {
		return
	}
	name := normalizeLabel(dbName)
	collector := collectors.NewDBStatsCollector(db, name)

	m.mu.Lock()
	defer m.mu.Unlock()
	if prev, ok := m.sqlDBCollectors[name]; ok {
		m.registry.Unregister(prev)
	}
	m.registry.MustRegister(collector)
	m.sqlDBCollectors[name] = collector
}

// RegisterCollabGauges binds live pull-based GaugeFuncs for collaboration room
// and (optionally) peer counts, replacing the static push gauges so scrapes read
// live counts with zero hot-path overhead. Nil callbacks leave the corresponding
// gauge unchanged.
func (m *Metrics) RegisterCollabGauges(roomsFn, peersFn func() int) {
	if m == nil {
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if roomsFn != nil {
		if m.roomsCollector != nil {
			m.registry.Unregister(m.roomsCollector)
		}
		gf := prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "overtcms_collab_active_rooms",
			Help: "Current number of active collaboration rooms.",
		}, func() float64 {
			v := roomsFn()
			if v < 0 {
				return 0
			}
			return float64(v)
		})
		m.registry.MustRegister(gf)
		m.roomsCollector = gf
	}

	if peersFn != nil {
		if m.peersCollector != nil {
			m.registry.Unregister(m.peersCollector)
		}
		gf := prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "overtcms_collab_active_peers",
			Help: "Current number of connected collaboration peers.",
		}, func() float64 {
			v := peersFn()
			if v < 0 {
				return 0
			}
			return float64(v)
		})
		m.registry.MustRegister(gf)
		m.peersCollector = gf
	}
}

// RegisterPostgresPoolStats registers pull-based Prometheus gauges and counters
// exposing PostgreSQL connection pool health from statFn.
func (m *Metrics) RegisterPostgresPoolStats(statFn func() PoolStats) {
	if m == nil || statFn == nil {
		return
	}
	clampNonNegative := func(v float64) float64 {
		if v < 0 {
			return 0
		}
		return v
	}
	poolCollectors := []prometheus.Collector{
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "overtcms_postgres_pool_max_conns",
			Help: "Maximum configured size of the PostgreSQL connection pool.",
		}, func() float64 { return clampNonNegative(float64(statFn().MaxConns)) }),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "overtcms_postgres_pool_total_conns",
			Help: "Total number of connections currently in the PostgreSQL pool.",
		}, func() float64 { return clampNonNegative(float64(statFn().TotalConns)) }),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "overtcms_postgres_pool_acquired_conns",
			Help: "Number of currently acquired connections in the PostgreSQL pool.",
		}, func() float64 { return clampNonNegative(float64(statFn().AcquiredConns)) }),
		prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name: "overtcms_postgres_pool_idle_conns",
			Help: "Number of currently idle connections in the PostgreSQL pool.",
		}, func() float64 { return clampNonNegative(float64(statFn().IdleConns)) }),
		prometheus.NewCounterFunc(prometheus.CounterOpts{
			Name: "overtcms_postgres_pool_empty_acquire_total",
			Help: "Cumulative count of PostgreSQL pool acquires that waited for an idle connection.",
		}, func() float64 { return clampNonNegative(float64(statFn().EmptyAcquireCount)) }),
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	for _, prev := range m.pgPoolCollectors {
		m.registry.Unregister(prev)
	}
	m.registry.MustRegister(poolCollectors...)
	m.pgPoolCollectors = poolCollectors
}

// Registry returns the underlying isolated Prometheus registry.
func (m *Metrics) Registry() *prometheus.Registry {
	if m == nil {
		return nil
	}
	return m.registry
}

// Handler returns an HTTP handler exposing this Metrics registry in
// Prometheus exposition format.
func (m *Metrics) Handler() http.Handler {
	if m == nil {
		return http.NotFoundHandler()
	}
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}

// ObserveHTTP records request count and duration for an HTTP plane request.
func (m *Metrics) ObserveHTTP(plane, method string, status int, duration time.Duration) {
	if m == nil {
		return
	}
	p := normalizeLabel(plane)
	meth := normalizeHTTPMethod(method)
	statusClass := formatStatusClass(status)
	if duration < 0 {
		duration = 0
	}
	m.httpRequestsTotal.WithLabelValues(p, meth, statusClass).Inc()
	m.httpRequestDuration.WithLabelValues(p, meth).Observe(duration.Seconds())
}

// IncCacheEvent increments the delivery cache event counter.
// Expected events include: hit, miss, cas_abort, invalidate, error.
func (m *Metrics) IncCacheEvent(backend, event string) {
	if m == nil {
		return
	}
	m.cacheEventsTotal.WithLabelValues(normalizeLabel(backend), normalizeLabel(event)).Inc()
}

// IncRateLimitDecision increments the rate limit decision counter.
// Expected decisions include: allow, deny, fallback.
func (m *Metrics) IncRateLimitDecision(backend, decision string) {
	if m == nil {
		return
	}
	m.rateLimitDecisions.WithLabelValues(normalizeLabel(backend), normalizeLabel(decision)).Inc()
}

// SetCollabGauge sets the current active collaboration room and peer gauges.
func (m *Metrics) SetCollabGauge(rooms, peers int) {
	if m == nil {
		return
	}
	if rooms < 0 {
		rooms = 0
	}
	if peers < 0 {
		peers = 0
	}
	m.collabActiveRooms.Set(float64(rooms))
	m.collabActivePeers.Set(float64(peers))
}

// IncOutboxDelivery increments the outbox delivery outcome counter.
// Expected statuses include: success, retry, dlq.
func (m *Metrics) IncOutboxDelivery(status string) {
	if m == nil {
		return
	}
	m.outboxDeliveries.WithLabelValues(normalizeLabel(status)).Inc()
}

func normalizeLabel(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return "unknown"
	}
	return v
}

func normalizeHTTPMethod(method string) string {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet,
		http.MethodHead,
		http.MethodPost,
		http.MethodPut,
		http.MethodPatch,
		http.MethodDelete,
		http.MethodOptions,
		http.MethodConnect,
		http.MethodTrace:
		return strings.ToUpper(strings.TrimSpace(method))
	default:
		return "OTHER"
	}
}

func formatStatusClass(status int) string {
	switch {
	case status >= 100 && status < 200:
		return "1xx"
	case status >= 200 && status < 300:
		return "2xx"
	case status >= 300 && status < 400:
		return "3xx"
	case status >= 400 && status < 500:
		return "4xx"
	case status >= 500 && status < 600:
		return "5xx"
	default:
		return "other"
	}
}

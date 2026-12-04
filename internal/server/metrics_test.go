package server_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"runtime/pprof"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/server"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func TestMetricsListenerIsolationAndHTTPMetrics(t *testing.T) {
	t.Run("split listeners with dedicated metrics bind", func(t *testing.T) {
		srv, _ := newBareTestServer(t, func(cfg *config.Config) {
			cfg.Planes = []string{config.PlaneDelivery, config.PlaneAgent, config.PlaneAdmin}
			cfg.DeliveryBind = "127.0.0.1:0"
			cfg.AgentBind = "127.0.0.1:0"
			cfg.AdminBind = "127.0.0.1:0"
			cfg.MetricsBind = "127.0.0.1:0"
		})

		if srv.Metrics() == nil {
			t.Fatal("expected non-nil Server.Metrics()")
		}
		if err := srv.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		t.Cleanup(func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutCtx)
		})

		metricsAddr := srv.Addr("metrics")
		if metricsAddr == "" {
			t.Fatal("expected dedicated metrics listener to be bound")
		}
		deliveryBase := "http://" + srv.Addr(config.PlaneDelivery)
		agentBase := "http://" + srv.Addr(config.PlaneAgent)
		adminBase := "http://" + srv.Addr(config.PlaneAdmin)
		metricsBase := "http://" + metricsAddr

		client := &http.Client{
			Timeout:   5 * time.Second,
			Transport: &http.Transport{DisableKeepAlives: true},
		}
		defer client.CloseIdleConnections()

		// Hit each plane to populate overtcms_http_requests_total & duration histograms.
		for _, url := range []string{
			deliveryBase + "/healthz",
			agentBase + "/llms.txt",
			adminBase + "/admin-api/v1/sites",
		} {
			resp, err := client.Get(url)
			if err != nil {
				t.Fatalf("GET %s: %v", url, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET %s: expected 200, got %d", url, resp.StatusCode)
			}
		}

		// Public plane listeners must NEVER expose /metrics.
		for _, url := range []string{
			deliveryBase + "/metrics",
			agentBase + "/metrics",
			adminBase + "/metrics",
		} {
			resp, err := client.Get(url)
			if err != nil {
				t.Fatalf("GET %s: %v", url, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("expected 404 for %s on plane listener, got %d", url, resp.StatusCode)
			}
		}

		// Metrics listener must strictly isolate to GET /metrics (404 on admin/delivery/health, 405 on POST /metrics).
		for _, path := range []string{
			"/admin-api/v1/sites",
			"/delivery/v1/sites/default/schema",
			"/healthz",
			"/",
		} {
			resp, err := client.Get(metricsBase + path)
			if err != nil {
				t.Fatalf("GET metrics%s: %v", path, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("expected 404 on metrics listener for %s, got %d", path, resp.StatusCode)
			}
		}

		postResp, err := client.Post(metricsBase+"/metrics", "text/plain", nil)
		if err != nil {
			t.Fatalf("POST /metrics: %v", err)
		}
		_, _ = io.Copy(io.Discard, postResp.Body)
		_ = postResp.Body.Close()
		if postResp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405 on POST /metrics, got %d", postResp.StatusCode)
		}

		// Scrape GET /metrics and verify HTTP metrics from all three planes.
		mResp, err := client.Get(metricsBase + "/metrics")
		if err != nil {
			t.Fatalf("GET /metrics: %v", err)
		}
		mBody, err := io.ReadAll(mResp.Body)
		_ = mResp.Body.Close()
		if err != nil {
			t.Fatalf("read /metrics body: %v", err)
		}
		if mResp.StatusCode != http.StatusOK {
			t.Fatalf("GET /metrics: expected 200, got %d", mResp.StatusCode)
		}
		text := string(mBody)
		for _, want := range []string{
			"go_goroutines",
			`overtcms_http_requests_total{method="GET",plane="delivery",status_class="2xx"}`,
			`overtcms_http_requests_total{method="GET",plane="agent",status_class="2xx"}`,
			`overtcms_http_requests_total{method="GET",plane="admin",status_class="2xx"}`,
			`overtcms_http_request_duration_seconds_count{method="GET",plane="delivery"}`,
			`overtcms_http_request_duration_seconds_count{method="GET",plane="agent"}`,
			`overtcms_http_request_duration_seconds_count{method="GET",plane="admin"}`,
		} {
			if !strings.Contains(text, want) {
				t.Errorf("metrics output missing %q\n--- body ---\n%s", want, text)
			}
		}
	})

	t.Run("combined listener never exposes /metrics and records plane metrics", func(t *testing.T) {
		srv, _ := newBareTestServer(t, func(cfg *config.Config) {
			cfg.Planes = []string{config.PlaneDelivery, config.PlaneAgent, config.PlaneAdmin}
			cfg.Bind = "127.0.0.1:0"
			cfg.MetricsBind = "127.0.0.1:0"
		})
		if err := srv.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		t.Cleanup(func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutCtx)
		})

		combinedBase := "http://" + srv.Addr("combined")
		metricsBase := "http://" + srv.Addr("metrics")

		client := &http.Client{
			Timeout:   5 * time.Second,
			Transport: &http.Transport{DisableKeepAlives: true},
		}
		defer client.CloseIdleConnections()

		// /metrics must NOT be exposed on combined listener.
		resp, err := client.Get(combinedBase + "/metrics")
		if err != nil {
			t.Fatalf("GET combined /metrics: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("expected 404 for /metrics on combined listener, got %d", resp.StatusCode)
		}

		// Hit combined plane routes and verify scrape records them.
		resp, err = client.Get(combinedBase + "/admin-api/v1/sites")
		if err != nil {
			t.Fatalf("GET combined admin: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()

		mResp, err := client.Get(metricsBase + "/metrics")
		if err != nil {
			t.Fatalf("GET /metrics: %v", err)
		}
		mBody, _ := io.ReadAll(mResp.Body)
		_ = mResp.Body.Close()
		if !strings.Contains(string(mBody), `overtcms_http_requests_total{method="GET",plane="admin",status_class="2xx"}`) {
			t.Fatalf("expected combined admin request recorded in /metrics, got:\n%s", string(mBody))
		}
	})
}

func TestShutdownPreDrainDelay(t *testing.T) {
	t.Run("delays listener shutdown and marks server draining", func(t *testing.T) {
		const delay = 150 * time.Millisecond
		srv, _ := newBareTestServer(t, func(cfg *config.Config) {
			cfg.Planes = []string{config.PlaneDelivery}
			cfg.Bind = "127.0.0.1:0"
			cfg.ShutdownPreDrainDelay = delay
		})

		if srv.IsDraining() {
			t.Fatal("expected IsDraining() == false before Start")
		}
		if err := srv.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}

		base := "http://" + srv.Addr("combined")
		client := &http.Client{
			Timeout:   2 * time.Second,
			Transport: &http.Transport{DisableKeepAlives: true},
		}
		defer client.CloseIdleConnections()

		// Before Shutdown, /readyz returns 200 OK.
		resp, err := client.Get(base + "/readyz")
		if err != nil {
			t.Fatalf("GET /readyz before shutdown: %v", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on /readyz before shutdown, got %d", resp.StatusCode)
		}

		start := time.Now()
		shutDone := make(chan error, 1)
		go func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			shutDone <- srv.Shutdown(shutCtx)
		}()

		// Wait until Shutdown flips draining=true during the pre-drain window.
		deadline := time.Now().Add(delay)
		for !srv.IsDraining() && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if !srv.IsDraining() {
			t.Fatal("expected IsDraining() == true during pre-drain delay")
		}

		// During pre-drain delay, /readyz returns 503 while /healthz still serves 200 on the open listener.
		rResp, err := client.Get(base + "/readyz")
		if err != nil {
			t.Fatalf("GET /readyz during pre-drain: %v", err)
		}
		_, _ = io.Copy(io.Discard, rResp.Body)
		_ = rResp.Body.Close()
		if rResp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 on /readyz while draining, got %d", rResp.StatusCode)
		}

		hResp, err := client.Get(base + "/healthz")
		if err != nil {
			t.Fatalf("GET /healthz during pre-drain: %v", err)
		}
		_, _ = io.Copy(io.Discard, hResp.Body)
		_ = hResp.Body.Close()
		if hResp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on /healthz during pre-drain window, got %d", hResp.StatusCode)
		}

		if err := <-shutDone; err != nil {
			t.Fatalf("Shutdown returned error: %v", err)
		}
		elapsed := time.Since(start)
		if elapsed < delay-20*time.Millisecond {
			t.Fatalf("expected Shutdown to wait at least ~%v, returned in %v", delay, elapsed)
		}
	})

	t.Run("respects context cancellation during pre-drain delay", func(t *testing.T) {
		srv, _ := newBareTestServer(t, func(cfg *config.Config) {
			cfg.Planes = []string{config.PlaneDelivery}
			cfg.Bind = "127.0.0.1:0"
			cfg.ShutdownPreDrainDelay = 5 * time.Second
		})

		if err := srv.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}

		start := time.Now()
		shutCtx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer cancel()

		err := srv.Shutdown(shutCtx)
		elapsed := time.Since(start)

		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded from canceled pre-drain Shutdown, got %v", err)
		}
		if elapsed >= 2*time.Second {
			t.Fatalf("expected canceled pre-drain Shutdown to abort promptly, took %v", elapsed)
		}
	})
}

func TestServerNoGoroutineLeak(t *testing.T) {
	baseline := goleak.IgnoreCurrent()

	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "goleak.db")

	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := st.Migrate(ctx); err != nil {
		_ = st.Close()
		t.Fatalf("migrate: %v", err)
	}

	cfg := config.Default()
	cfg.DBDSN = dbPath
	cfg.MediaLocalDir = filepath.Join(tmp, "media")
	cfg.AuthRequired = false
	cfg.Planes = []string{config.PlaneDelivery, config.PlaneAgent, config.PlaneAdmin, config.PlaneWorker}
	cfg.Bind = "127.0.0.1:0"
	cfg.MetricsBind = "127.0.0.1:0"
	cfg.WorkerPollInterval = 100 * time.Millisecond

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	eng := core.NewEngine(st, cfg, logger)
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		_ = eng.Close()
		_ = st.Close()
		t.Fatalf("bootstrap: %v", err)
	}

	srv, err := server.New(eng, cfg, logger)
	if err != nil {
		_ = eng.Close()
		_ = st.Close()
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		_ = eng.Close()
		_ = st.Close()
		t.Fatalf("Start: %v", err)
	}

	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	for _, url := range []string{
		"http://" + srv.Addr("combined") + "/healthz",
		"http://" + srv.Addr("combined") + "/llms.txt",
		"http://" + srv.Addr("combined") + "/admin-api/v1/sites",
		"http://" + srv.Addr("metrics") + "/metrics",
	} {
		resp, reqErr := client.Get(url)
		if reqErr != nil {
			t.Fatalf("GET %s: %v", url, reqErr)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: expected 200, got %d", url, resp.StatusCode)
		}
	}
	client.CloseIdleConnections()

	shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if err := eng.Close(); err != nil {
		t.Fatalf("eng.Close: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("st.Close: %v", err)
	}

	goleak.VerifyNone(t, baseline)
	if prof := pprof.Lookup("goroutineleak"); prof != nil && prof.Count() != 0 {
		t.Fatalf("expected 0 leaked goroutines in runtime/pprof goroutineleak profile, got %d", prof.Count())
	}
}

func TestMetricsExposesDBPoolStatsAndCollabRooms(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "metrics-db-pool.db")

	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	cfg := config.Default()
	cfg.DBDSN = dbPath
	cfg.MediaLocalDir = filepath.Join(tmp, "media")
	cfg.AuthRequired = false
	cfg.Planes = []string{config.PlaneDelivery, config.PlaneAgent, config.PlaneAdmin}
	cfg.Bind = "127.0.0.1:0"
	cfg.MetricsBind = "127.0.0.1:0"

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	eng := core.NewEngine(st, cfg, logger)
	t.Cleanup(func() { _ = eng.Close() })
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	srv, err := server.New(eng, cfg, logger)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	})

	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	defer client.CloseIdleConnections()

	resp, err := client.Get("http://" + srv.Addr("metrics") + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	bodyBytes, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read /metrics: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /metrics: expected 200, got %d", resp.StatusCode)
	}

	body := string(bodyBytes)
	for _, want := range []string{
		`go_sql_open_connections{db_name="sqlite_write"}`,
		`go_sql_in_use_connections{db_name="sqlite_write"}`,
		`go_sql_idle_connections{db_name="sqlite_write"}`,
		`go_sql_max_open_connections{db_name="sqlite_write"}`,
		`go_sql_wait_count_total{db_name="sqlite_write"}`,
		`go_sql_open_connections{db_name="sqlite_read"}`,
		`overtcms_collab_active_rooms 0`,
		`overtcms_collab_active_peers 0`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/metrics missing expected metric %q\n--- body ---\n%s", want, body)
		}
	}
}

func TestMetricsRecordsCacheRateLimitAndOutboxDeliveries(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "metrics-wired.db")

	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	cfg := config.Default()
	cfg.DBDSN = dbPath
	cfg.MediaLocalDir = filepath.Join(tmp, "media")
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"
	cfg.AuthRequired = false
	cfg.WebhookAllowPrivateIPs = true
	cfg.Planes = []string{config.PlaneDelivery, config.PlaneAgent, config.PlaneAdmin, config.PlaneWorker}
	cfg.Bind = "127.0.0.1:0"
	cfg.MetricsBind = "127.0.0.1:0"
	cfg.WorkerPollInterval = time.Hour // Drive worker deterministically via RunOnce.

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	eng := core.NewEngine(st, cfg, logger)
	t.Cleanup(func() { _ = eng.Close() })
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	srv, err := server.New(eng, cfg, logger)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	})

	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	defer client.CloseIdleConnections()

	combinedBase := "http://" + srv.Addr("combined")
	metricsBase := "http://" + srv.Addr("metrics")

	// 1. Trigger Delivery Cache MISS + SET, then HIT, then INVALIDATE.
	for i := 0; i < 2; i++ {
		resp, err := client.Get(combinedBase + "/delivery/v1/site")
		if err != nil {
			t.Fatalf("GET /delivery/v1/site (%d): %v", i, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /delivery/v1/site (%d): status=%d", i, resp.StatusCode)
		}
	}
	eng.InvalidateDeliveryCache(ctx, "site:default")

	// 2. Trigger Rate Limit ALLOW and DENY decisions.
	owner := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}
	keyRes, err := eng.CreateAPIKey(ctx, "default", owner, core.CreateAPIKeyInput{
		Name:         "Metrics RL Key",
		Preset:       auth.PresetPublicRead,
		RateLimitRPM: 1,
	})
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}
	if _, err := eng.CheckAPIKeyRateLimit(ctx, keyRes.APIKey); err != nil {
		t.Fatalf("expected first rate limit check to allow, got %v", err)
	}
	if _, err := eng.CheckAPIKeyRateLimit(ctx, keyRes.APIKey); err == nil {
		t.Fatal("expected second rate limit check to deny")
	}

	// 3. Trigger Worker outbox processing (success) and webhook delivery failure (retry).
	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "posts",
		SingularName: "Post",
		PluralName:   "Posts",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
		},
	}); err != nil {
		t.Fatalf("CreatePostType: %v", err)
	}
	if _, err := eng.CreateWebhook(ctx, "default", owner, core.CreateWebhookInput{
		Name:   "Failing Metrics Hook",
		URL:    "http://127.0.0.1:1/unreachable",
		Events: []string{domain.EventEntryPublished},
	}); err != nil {
		t.Fatalf("CreateWebhook: %v", err)
	}
	if _, err := eng.CreateEntry(ctx, "default", "posts", owner, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"title": "Metrics Event", "slug": "metrics-event"},
	}); err != nil {
		t.Fatalf("CreateEntry: %v", err)
	}
	srv.Worker().RunOnce(ctx)

	// 4. Scrape /metrics and assert all newly wired counters incremented!
	mResp, err := client.Get(metricsBase + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	bodyBytes, err := io.ReadAll(mResp.Body)
	_ = mResp.Body.Close()
	if err != nil {
		t.Fatalf("read /metrics: %v", err)
	}
	text := string(bodyBytes)
	for _, want := range []string{
		`overtcms_delivery_cache_events_total{backend="memory",event="miss"}`,
		`overtcms_delivery_cache_events_total{backend="memory",event="set"}`,
		`overtcms_delivery_cache_events_total{backend="memory",event="hit"}`,
		`overtcms_delivery_cache_events_total{backend="memory",event="invalidate"}`,
		`overtcms_ratelimit_decisions_total{backend="memory",decision="allow"}`,
		`overtcms_ratelimit_decisions_total{backend="memory",decision="deny"}`,
		`overtcms_outbox_deliveries_total{status="success"}`,
		`overtcms_outbox_deliveries_total{status="retry"}`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("/metrics missing expected counter %q\n--- body ---\n%s", want, text)
		}
	}
}

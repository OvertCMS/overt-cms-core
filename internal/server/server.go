package server

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/metrics"
	"github.com/OvertCMS/overt-cms-core/internal/plane/admin"
	"github.com/OvertCMS/overt-cms-core/internal/plane/agent"
	"github.com/OvertCMS/overt-cms-core/internal/plane/delivery"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
	"github.com/OvertCMS/overt-cms-core/internal/store/postgres"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
	"github.com/OvertCMS/overt-cms-core/internal/worker"
)

const defaultShutdownTimeout = 15 * time.Second

var (
	// ErrAlreadyStarted is returned when Start is called on a Server that is already starting or serving.
	ErrAlreadyStarted = errors.New("server: already started")
	// ErrServerClosed is returned when Start is called on a Server that is draining or stopped.
	ErrServerClosed = errors.New("server: already shut down")
)

type serverState uint8

const (
	serverInit serverState = iota
	serverStarting
	serverServing
	serverDraining
	serverStopped
)

type listenerSpec struct {
	name    string
	addr    string
	handler http.Handler
}

type runningListener struct {
	name   string
	server *http.Server
	ln     net.Listener
	addr   string
}

// Server manages one combined HTTP listener or up to three isolated plane listeners,
// an optional dedicated internal Prometheus metrics listener, and an optional worker plane,
// with coordinated graceful shutdown.
// Explicit lifecycle under Server.mu: serverInit -> serverStarting -> serverServing -> serverDraining -> serverStopped.
type Server struct {
	cfg        config.Config
	engine     *core.Engine
	logger     *slog.Logger
	metrics    *metrics.Metrics
	specs      []listenerSpec
	worker     *worker.Worker
	draining   atomic.Bool
	mu         sync.RWMutex
	state      serverState
	drainDone  chan struct{}
	listeners  []*runningListener
	baseCancel context.CancelFunc
	wg         sync.WaitGroup
	errCh      chan error
}

// New constructs a Server configured for either single-port combined mode or
// split-listener plane isolation mode based on cfg.
func New(engine *core.Engine, cfg config.Config, logger *slog.Logger) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}

	s := &Server{
		cfg:     cfg,
		engine:  engine,
		logger:  logger,
		metrics: metrics.New(),
		state:   serverInit,
	}
	s.registerRuntimeMetrics()
	if s.engine != nil && s.metrics != nil {
		s.engine.SetMetricsRecorder(s.metrics)
	}

	specs := make([]listenerSpec, 0, 4)
	combinedPlanes := make([]string, 0, 3)

	httpPlanes := []string{config.PlaneDelivery, config.PlaneAgent, config.PlaneAdmin}
	for _, plane := range httpPlanes {
		if !cfg.HasPlane(plane) {
			continue
		}
		bindAddr := cfg.PlaneBind(plane)
		if bindAddr != "" {
			specs = append(specs, listenerSpec{
				name:    plane,
				addr:    bindAddr,
				handler: s.wrapPlaneHandler(plane, buildPlaneHandler(plane, engine, logger)),
			})
		} else {
			combinedPlanes = append(combinedPlanes, plane)
		}
	}

	if len(combinedPlanes) > 0 {
		r := httpx.NewBaseRouterWithConfig("combined", cfg, logger)
		httpx.RegisterHealthRoutes(r, engine)
		for _, plane := range combinedPlanes {
			switch plane {
			case config.PlaneDelivery:
				delivery.RegisterRoutes(r, engine)
			case config.PlaneAgent:
				agent.RegisterRoutes(r, engine)
			case config.PlaneAdmin:
				admin.RegisterRoutes(r, engine)
			}
		}
		specs = append(specs, listenerSpec{
			name:    "combined",
			addr:    cfg.Bind,
			handler: s.wrapPlaneHandler("combined", r),
		})
	}

	if metricsBind := strings.TrimSpace(cfg.MetricsBind); metricsBind != "" {
		specs = append(specs, listenerSpec{
			name:    "metrics",
			addr:    metricsBind,
			handler: buildMetricsHandler(s.metrics),
		})
	}

	var w *worker.Worker
	if cfg.HasPlane(config.PlaneWorker) {
		w = worker.New(engine, cfg, logger)
		if s.metrics != nil {
			w.SetMetricsRecorder(s.metrics)
		}
	}

	s.specs = specs
	s.worker = w
	s.errCh = make(chan error, len(specs)+1)
	return s, nil
}

// Worker returns the configured async Worker plane instance, or nil if the worker plane is disabled.
func (s *Server) Worker() *worker.Worker {
	return s.worker
}

// Metrics returns the Server's isolated Prometheus metrics instance.
func (s *Server) Metrics() *metrics.Metrics {
	return s.metrics
}

func (s *Server) registerRuntimeMetrics() {
	if s.engine == nil || s.metrics == nil {
		return
	}
	if st := s.engine.Store(); st != nil {
		switch typed := st.(type) {
		case *sqlite.Store:
			writeDB := typed.WriteDB()
			if writeDB != nil {
				s.metrics.RegisterSQLDBStats(writeDB, "sqlite_write")
			}
			if readDB := typed.ReadDB(); readDB != nil && readDB != writeDB {
				s.metrics.RegisterSQLDBStats(readDB, "sqlite_read")
			}
		case *postgres.Store:
			s.metrics.RegisterPostgresPoolStats(func() metrics.PoolStats {
				stat := typed.PoolStat()
				if stat == nil {
					return metrics.PoolStats{}
				}
				return metrics.PoolStats{
					MaxConns:          stat.MaxConns(),
					TotalConns:        stat.TotalConns(),
					AcquiredConns:     stat.AcquiredConns(),
					IdleConns:         stat.IdleConns(),
					EmptyAcquireCount: stat.EmptyAcquireCount(),
				}
			})
		}
	}
	if hub := s.engine.CollabHub(); hub != nil {
		s.metrics.RegisterCollabGauges(hub.RoomCount, hub.PeerCount)
	}
}

// IsDraining reports whether the Server has entered graceful shutdown draining.
func (s *Server) IsDraining() bool {
	return s.draining.Load()
}

func buildPlaneHandler(plane string, engine *core.Engine, logger *slog.Logger) http.Handler {
	switch plane {
	case config.PlaneDelivery:
		return delivery.NewRouter(engine, logger)
	case config.PlaneAgent:
		return agent.NewRouter(engine, logger)
	case config.PlaneAdmin:
		return admin.NewRouter(engine, logger)
	default:
		panic("unsupported http plane: " + plane)
	}
}

func buildMetricsHandler(m *metrics.Metrics) http.Handler {
	promHandler := m.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		promHandler.ServeHTTP(w, r)
	})
}

func (s *Server) wrapPlaneHandler(listenerName string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		mw := &metricsResponseWriter{
			ResponseWriter: w,
			status:         http.StatusOK,
		}
		plane := resolveMetricsPlane(listenerName, r.URL.Path)
		defer func() {
			s.metrics.ObserveHTTP(plane, r.Method, mw.status, time.Since(start))
		}()

		if s.IsDraining() && r.URL.Path == "/readyz" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			mw.Header().Set("Cache-Control", "no-store")
			httpx.WriteJSON(mw, http.StatusServiceUnavailable, domain.ErrorEnvelope{
				Error: domain.ErrServiceUnavailableCode("draining", "server is shutting down"),
			})
			return
		}

		next.ServeHTTP(mw, r)
	})
}

func resolveMetricsPlane(listenerName, path string) string {
	if listenerName != "combined" {
		return listenerName
	}
	switch {
	case path == "/delivery" || strings.HasPrefix(path, "/delivery/"):
		return config.PlaneDelivery
	case path == "/agent" || strings.HasPrefix(path, "/agent/") ||
		path == "/mcp" || strings.HasPrefix(path, "/mcp/") ||
		path == "/.well-known/agent-cms.json" || path == "/llms.txt":
		return config.PlaneAgent
	case path == "/admin-api" || strings.HasPrefix(path, "/admin-api/"):
		return config.PlaneAdmin
	default:
		return "combined"
	}
}

type metricsResponseWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (mw *metricsResponseWriter) WriteHeader(code int) {
	if code >= 100 && code <= 199 && code != http.StatusSwitchingProtocols {
		mw.ResponseWriter.WriteHeader(code)
		return
	}
	if !mw.wroteHeader {
		mw.status = code
		mw.wroteHeader = true
		mw.ResponseWriter.WriteHeader(code)
	}
}

func (mw *metricsResponseWriter) Write(b []byte) (int, error) {
	if !mw.wroteHeader {
		mw.status = http.StatusOK
		mw.wroteHeader = true
	}
	return mw.ResponseWriter.Write(b)
}

func (mw *metricsResponseWriter) Unwrap() http.ResponseWriter {
	return mw.ResponseWriter
}

func (mw *metricsResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := mw.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("response writer does not implement http.Hijacker")
	}
	if !mw.wroteHeader {
		mw.status = http.StatusSwitchingProtocols
		mw.wroteHeader = true
	}
	return h.Hijack()
}

func (mw *metricsResponseWriter) Flush() {
	if f, ok := mw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Start binds all configured TCP listeners synchronously, starts the async worker plane
// if enabled, and begins serving. Bound addresses (including ephemeral :0 ports) are immediately available via Addr/Addrs.
func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	switch s.state {
	case serverInit:
		s.state = serverStarting
	case serverStarting, serverServing:
		return ErrAlreadyStarted
	case serverDraining, serverStopped:
		return ErrServerClosed
	}

	if ctx.Err() != nil {
		s.state = serverInit
		return ctx.Err()
	}

	baseCtx, baseCancel := context.WithCancel(context.WithoutCancel(ctx))

	var lc net.ListenConfig
	started := make([]*runningListener, 0, len(s.specs))
	for _, spec := range s.specs {
		ln, err := lc.Listen(ctx, "tcp", spec.addr)
		if err != nil {
			baseCancel()
			for _, prev := range started {
				_ = prev.ln.Close()
			}
			s.state = serverInit
			return fmt.Errorf("server: listen %s on %q: %w", spec.name, spec.addr, err)
		}

		srv := &http.Server{
			Handler:           spec.handler,
			ReadHeaderTimeout: 10 * time.Second,
			ReadTimeout:       30 * time.Second,
			IdleTimeout:       120 * time.Second,
			MaxHeaderBytes:    64 << 10,
			BaseContext: func(net.Listener) context.Context {
				return baseCtx
			},
		}

		started = append(started, &runningListener{
			name:   spec.name,
			server: srv,
			ln:     ln,
			addr:   ln.Addr().String(),
		})
	}

	s.listeners = started
	s.baseCancel = baseCancel
	// Register all listener goroutines in s.wg strictly in serverStarting before transitioning
	// to serverServing so Shutdown can never race s.wg.Wait() against s.wg.Add().
	s.wg.Add(len(started))
	s.state = serverServing

	for _, rl := range started {
		s.logger.Info("http_listener_started",
			slog.String("listener", rl.name),
			slog.String("addr", rl.addr),
		)
		go func(rl *runningListener) {
			defer s.wg.Done()
			if err := rl.server.Serve(rl.ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.errCh <- fmt.Errorf("listener %s (%s): %w", rl.name, rl.addr, err)
			}
		}(rl)
	}

	s.warnIfAuthDisabled()

	if s.worker != nil {
		// Bind worker lifetime to baseCtx (owned by Server lifecycle) rather than the caller's
		// startup ctx so canceling a startup deadline never silently kills the worker loop.
		s.worker.Start(baseCtx)
		s.logger.Info("worker_plane_started", slog.String("holder_id", s.worker.HolderID()))
	}

	return nil
}

// warnIfAuthDisabled logs a prominent ERROR-level warning for every Admin/Agent listener when
// OVERTCMS_AUTH_REQUIRED=false, because those planes then accept unauthenticated requests with
// full privileges. Logged at ERROR (not WARN) so it survives typical production log filters.
func (s *Server) warnIfAuthDisabled() {
	if s.cfg.AuthRequired {
		return
	}
	exposed := make([]string, 0, 2)
	for _, plane := range []string{config.PlaneAdmin, config.PlaneAgent} {
		if s.cfg.HasPlane(plane) {
			exposed = append(exposed, plane)
		}
	}
	if len(exposed) == 0 {
		return
	}
	for _, rl := range s.listeners {
		if rl.name != "combined" && rl.name != config.PlaneAdmin && rl.name != config.PlaneAgent {
			continue
		}
		s.logger.Error("AUTHENTICATION_DISABLED",
			slog.String("warning", "OVERTCMS_AUTH_REQUIRED=false: Admin and Agent APIs accept UNAUTHENTICATED requests with FULL privileges (schema, users, API keys, content). Use only for local development; never expose this listener to a network."),
			slog.String("listener", rl.name),
			slog.String("addr", rl.addr),
			slog.Any("exposed_planes", exposed),
		)
	}
}

// Addr returns the bound TCP address (host:port) for the named listener
// ("delivery", "agent", "admin", "combined", or "metrics"), or "" if not present.
func (s *Server) Addr(name string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, rl := range s.listeners {
		if rl.name == name {
			return rl.addr
		}
	}
	return ""
}

// Addrs returns a snapshot map of all bound listener names to their addresses.
func (s *Server) Addrs() map[string]string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make(map[string]string, len(s.listeners))
	for _, rl := range s.listeners {
		out[rl.name] = rl.addr
	}
	return out
}

// Err returns a channel that receives fatal asynchronous serve errors.
func (s *Server) Err() <-chan error {
	return s.errCh
}

// Shutdown gracefully drains all active HTTP listeners, closes the collaboration hub,
// and stops the async worker plane. Concurrent callers wait for the single active drain
// to finish (or for their ctx to expire). Once shut down, the Server enters serverStopped.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	switch s.state {
	case serverInit:
		done := make(chan struct{})
		close(done)
		s.drainDone = done
		s.state = serverStopped
		s.mu.Unlock()
		return nil
	case serverStopped:
		s.mu.Unlock()
		return nil
	case serverDraining:
		done := s.drainDone
		s.mu.Unlock()
		select {
		case <-done:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	case serverServing:
		s.state = serverDraining
		s.draining.Store(true)
		done := make(chan struct{})
		s.drainDone = done
		active := s.listeners
		baseCancel := s.baseCancel
		s.listeners = nil
		s.baseCancel = nil
		s.mu.Unlock()

		return s.drain(ctx, active, baseCancel, done)
	default:
		// serverStarting is only held under s.mu; unreachable here.
		s.mu.Unlock()
		return nil
	}
}

func (s *Server) drain(ctx context.Context, active []*runningListener, baseCancel context.CancelFunc, done chan struct{}) error {
	defer func() {
		if baseCancel != nil {
			baseCancel()
		}
		s.mu.Lock()
		s.state = serverStopped
		s.mu.Unlock()
		close(done)
	}()

	// Cancel baseCtx automatically if shutdown grace period expires so long-lived handlers
	// observing r.Context().Done() unwind instead of hanging past the deadline.
	var stopCancelWatch func() bool
	if baseCancel != nil && ctx.Done() != nil {
		stopCancelWatch = context.AfterFunc(ctx, baseCancel)
		defer stopCancelWatch()
	}

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)

	recordErr := func(err error) {
		mu.Lock()
		errs = append(errs, err)
		mu.Unlock()
	}

	// Optional pre-drain delay: keeps TCP listeners accepting in-flight/already-routed traffic
	// while readiness probes observe draining=true (503 /readyz) so Kubernetes/load balancers
	// stop sending new traffic before listeners close.
	if s.cfg.ShutdownPreDrainDelay > 0 {
		s.logger.Info("server_shutdown_pre_drain",
			slog.Duration("delay", s.cfg.ShutdownPreDrainDelay),
		)
		timer := time.NewTimer(s.cfg.ShutdownPreDrainDelay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			recordErr(fmt.Errorf("shutdown pre-drain delay: %w", ctx.Err()))
		}
	}

	// Drain HTTP listeners, collaboration WebSocket hub, and async worker concurrently
	// so listeners stop accepting new traffic immediately and no single component can starve another.
	for _, rl := range active {
		wg.Add(1)
		go func(rl *runningListener) {
			defer wg.Done()
			if err := rl.server.Shutdown(ctx); err != nil {
				recordErr(fmt.Errorf("shutdown %s: %w", rl.name, err))
				if baseCancel != nil {
					baseCancel()
				}
				_ = rl.server.Close()
			}
		}(rl)
	}

	if s.engine != nil && s.engine.CollabHub() != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.engine.CollabHub().CloseWithContext(ctx); err != nil {
				recordErr(fmt.Errorf("close collab hub: %w", err))
			}
		}()
	}

	if s.worker != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.worker.Stop(ctx); err != nil {
				recordErr(fmt.Errorf("stop worker: %w", err))
			}
		}()
	}

	wg.Wait()
	if baseCancel != nil {
		baseCancel()
	}
	s.wg.Wait()

	return errors.Join(errs...)
}

// Run starts all listeners, blocks until ctx is canceled or a fatal serve error
// occurs, and gracefully drains all listeners before returning.
func (s *Server) Run(ctx context.Context) error {
	if err := s.Start(ctx); err != nil {
		return err
	}

	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-s.errCh:
	}

	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultShutdownTimeout+s.cfg.ShutdownPreDrainDelay)
	defer cancel()
	shutdownErr := s.Shutdown(shutdownCtx)

	return errors.Join(serveErr, shutdownErr)
}

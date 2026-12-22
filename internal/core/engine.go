package core

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/cache"
	"github.com/OvertCMS/overt-cms-core/internal/collab"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/mailer"
	"github.com/OvertCMS/overt-cms-core/internal/media"
	"github.com/OvertCMS/overt-cms-core/internal/ratelimit"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

const (
	// DefaultOrgSlug is the canonical default organization slug for single-node bootstrap.
	DefaultOrgSlug = "default"
	// DefaultOrgName is the canonical default organization display name.
	DefaultOrgName = "Default Organization"
	// DefaultLocale is the initial locale assigned to bootstrapped sites.
	DefaultLocale = "en"
	// MaxSiteInstructionRunes is the maximum allowed rune length for a site instruction.
	MaxSiteInstructionRunes = 8000
	// MaxSiteNameRunes is the maximum allowed rune length for a site name.
	MaxSiteNameRunes = 200
	// ProtocolVersion is the Agent CMS protocol version advertised in discovery.
	ProtocolVersion = "1.0"
)

// Version is the build version of OvertCMS Core (overridable via -ldflags).
var Version = "0.1.0-dev"

// EntryCounter reports how many content entries exist for a post type.
// zeroEntryCounter is the fallback counter used when no store-backed counter is wired.
type EntryCounter interface {
	CountByPostType(ctx context.Context, siteID, postTypeSlug string) (int64, error)
}

type zeroEntryCounter struct{}

func (zeroEntryCounter) CountByPostType(context.Context, string, string) (int64, error) {
	return 0, nil
}

// MetricsRecorder is an optional observability hook for delivery cache, rate-limit,
// and outbox/webhook delivery counters.
type MetricsRecorder interface {
	IncCacheEvent(backend, event string)
	IncRateLimitDecision(backend, decision string)
	IncOutboxDelivery(status string)
}

// Engine is the authoritative core domain service shared by all 3 planes.
type Engine struct {
	store                 store.Store
	cfg                   config.Config
	logger                *slog.Logger
	version               string
	entryCounter          EntryCounter
	mediaStorage          media.StorageDriver
	mediaInitErr          error
	mediaFetcher          *media.SafeFetcher
	uploadSignKey         []byte
	previousUploadSignKey []byte
	secretKey             []byte
	previousSecretKey     []byte
	rateLimiter           ratelimit.Limiter
	deliveryCache         cache.DeliveryCache
	ephemeralStore        cache.EphemeralStore
	redisClient           *cache.RedisClient
	redisInitErr          error
	oidcClient            *auth.OIDCClient
	mailer                *mailer.Mailer
	collabHub             *collab.Hub
	collabBroadcaster     collab.Broadcaster
	collabTickets         *collab.TicketStore
	nowFn                 func() time.Time
	opLeaseTTL            time.Duration
	opLeaseRenewInterval  time.Duration
	notifications         *NotificationDispatcher
	metricsMu             sync.RWMutex
	metrics               MetricsRecorder
	mediaQuotaMu          sync.Mutex
	mediaQuotaTrack       map[string]mediaQuotaDayEntry
	mediaQuotaPeak        int
	mediaQuotaDay         string
	siteSlugMu            sync.RWMutex
	resolvedSiteSlug      string
	driftCacheMu          sync.RWMutex
	driftCache            map[string]schemaDriftCacheEntry
	driftCacheOrder       []string
	siteFPCacheMu         sync.RWMutex
	siteFPCache           map[siteFPCacheKey]string
	formCaptchaMu         sync.RWMutex
	formCaptchaClient     *http.Client
	formCaptchaVerifyURLs map[string]string
}

type siteFPCacheKey struct {
	siteID            string
	schemaVersion     int
	storedFingerprint string
}

type schemaDriftCacheEntry struct {
	warnings []SchemaWarning
	err      error
}

const (
	mapCompactEmptyMinPeak  = 256
	mapCompactSparseMinPeak = 1024
)

func shouldCompactMap(peak, current int) bool {
	return (peak >= mapCompactEmptyMinPeak && current == 0) ||
		(peak >= mapCompactSparseMinPeak && current <= peak/4)
}

func compactMapIfSparse[K comparable, V any](m map[K]V, peak *int) map[K]V {
	if m == nil || !shouldCompactMap(*peak, len(m)) {
		return m
	}
	rebuilt := make(map[K]V, len(m))
	for k, v := range m {
		rebuilt[k] = v
	}
	*peak = len(rebuilt)
	return rebuilt
}

// NewEngineWithError constructs a new Core Engine and fails closed if configured
// media storage (such as S3) or Redis/Valkey cannot be initialized.
func NewEngineWithError(st store.Store, cfg config.Config, logger *slog.Logger) (*Engine, error) {
	e := newEngine(st, cfg, logger)
	if e.mediaInitErr != nil {
		_ = e.Close()
		return nil, e.mediaInitErr
	}
	if e.redisInitErr != nil {
		_ = e.Close()
		return nil, e.redisInitErr
	}
	return e, nil
}

// NewEngine constructs a new Core Engine.
// When cfg.MediaDriver is "s3" and S3 initialization fails, NewEngine refuses to
// silently fall back to LocalStorage (leaving MediaStorage nil and recording MediaInitError).
func NewEngine(st store.Store, cfg config.Config, logger *slog.Logger) *Engine {
	return newEngine(st, cfg, logger)
}

func newEngine(st store.Store, cfg config.Config, logger *slog.Logger) *Engine {
	if logger == nil {
		logger = slog.Default()
	}
	var counter EntryCounter = zeroEntryCounter{}
	if st != nil && st.Entries() != nil {
		counter = st.Entries()
	}

	var (
		storageDriver media.StorageDriver
		mediaInitErr  error
	)
	mediaDriver := strings.ToLower(strings.TrimSpace(cfg.MediaDriver))
	switch mediaDriver {
	case config.MediaDriverS3:
		s3d, err := media.NewS3Storage(media.S3Config{
			Endpoint:        cfg.S3Endpoint,
			Region:          cfg.S3Region,
			Bucket:          cfg.S3Bucket,
			AccessKeyID:     cfg.S3AccessKeyID,
			SecretAccessKey: cfg.S3SecretAccessKey,
			ForcePathStyle:  cfg.S3ForcePathStyle,
		})
		if err != nil {
			mediaInitErr = fmt.Errorf("initialize s3 media driver: %w", err)
			logger.Error("failed to initialize s3 media driver; refusing fallback to local storage", slog.Any("error", err))
		} else {
			storageDriver = s3d
		}
	case "", config.MediaDriverLocal:
		localDir := cfg.MediaLocalDir
		if strings.TrimSpace(localDir) == "" {
			localDir = config.DefaultMediaLocalDir
		}
		if ld, err := media.NewLocalStorage(localDir); err == nil {
			storageDriver = ld
		} else {
			mediaInitErr = fmt.Errorf("initialize local media driver: %w", err)
			logger.Warn("failed to initialize local media driver", slog.Any("error", err))
		}
	default:
		mediaInitErr = fmt.Errorf("unsupported media driver %q", cfg.MediaDriver)
		logger.Error("unsupported media driver", slog.String("media_driver", cfg.MediaDriver))
	}

	var secretKey []byte
	if cfg.SecretKey != "" {
		secretKey = []byte(cfg.SecretKey)
	} else {
		secretKey = make([]byte, 32)
		if _, err := rand.Read(secretKey); err != nil {
			panic(fmt.Sprintf("overtcms: failed to generate ephemeral secret key: %v", err))
		}
		logger.Warn("OVERTCMS_SECRET_KEY is not configured; generated ephemeral 32-byte key for this process")
	}

	var previousSecretKey []byte
	if cfg.PreviousSecretKey != "" {
		previousSecretKey = []byte(cfg.PreviousSecretKey)
	}

	// Derive uploadSignKey deterministically from secretKey via domain-separated HMAC-SHA-256
	// so presigned local upload tokens validate consistently across replicas and rolling restarts.
	signMAC := hmac.New(sha256.New, secretKey)
	_, _ = signMAC.Write([]byte("overtcms-upload-sign-v1"))
	signKey := signMAC.Sum(nil)

	var previousSignKey []byte
	if len(previousSecretKey) > 0 {
		prevSignMAC := hmac.New(sha256.New, previousSecretKey)
		_, _ = prevSignMAC.Write([]byte("overtcms-upload-sign-v1"))
		previousSignKey = prevSignMAC.Sum(nil)
	}

	var oidcClient *auth.OIDCClient
	if cfg.OIDCIssuer != "" && cfg.OIDCClientID != "" && cfg.OIDCRedirectURL != "" {
		if c, err := auth.NewOIDCClient(auth.OIDCConfig{
			Issuer:       cfg.OIDCIssuer,
			ClientID:     cfg.OIDCClientID,
			ClientSecret: cfg.OIDCClientSecret,
			RedirectURL:  cfg.OIDCRedirectURL,
		}); err == nil {
			oidcClient = c
		} else {
			logger.Warn("failed to initialize oidc client", slog.Any("error", err))
		}
	}

	smtpMailer := mailer.New(mailer.Config{
		Host:     cfg.SMTPHost,
		Port:     cfg.SMTPPort,
		Username: cfg.SMTPUsername,
		Password: cfg.SMTPPassword,
		From:     cfg.SMTPFrom,
		TLSMode:  cfg.SMTPTLSMode,
	})

	e := &Engine{
		store:                 st,
		cfg:                   cfg,
		logger:                logger,
		version:               Version,
		entryCounter:          counter,
		mediaStorage:          storageDriver,
		mediaInitErr:          mediaInitErr,
		mediaFetcher:          media.NewSafeFetcher(),
		uploadSignKey:         signKey,
		previousUploadSignKey: previousSignKey,
		secretKey:             secretKey,
		previousSecretKey:     previousSecretKey,
		oidcClient:            oidcClient,
		mailer:                smtpMailer,
		notifications:         NewNotificationDispatcher(smtpMailer, logger),
	}

	if strings.TrimSpace(cfg.RedisURL) != "" {
		rc, err := cache.NewRedisClient(cfg.RedisURL)
		if err != nil {
			e.redisInitErr = fmt.Errorf("invalid redis url: %w", err)
			logger.Warn("invalid redis url; falling back to in-memory cache, rate limiter, and ephemeral store", slog.Any("error", err))
		} else {
			backoffs := []time.Duration{0, 100 * time.Millisecond, 250 * time.Millisecond}
			var pingErr error
			for attempt, wait := range backoffs {
				if wait > 0 {
					time.Sleep(wait)
				}
				pingCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				pingErr = rc.Ping(pingCtx)
				cancel()
				if pingErr == nil {
					break
				}
				logger.Warn("redis ping attempt failed",
					slog.Int("attempt", attempt+1),
					slog.Int("max_attempts", len(backoffs)),
					slog.Any("error", pingErr),
				)
			}
			if pingErr == nil {
				e.redisClient = rc
				e.deliveryCache = cache.NewRedisDeliveryCache(rc)
				e.rateLimiter = ratelimit.NewFallbackLimiter(
					ratelimit.NewRedisLimiterWithClock(rc.Universal(), e.now),
					ratelimit.NewMemoryLimiterWithClock(e.now),
					logger,
				)
				e.ephemeralStore = cache.NewRedisEphemeralStore(rc.Universal())
				logger.Info("redis_cache_connected")
			} else {
				_ = rc.Close()
				e.redisInitErr = fmt.Errorf("connect redis: %w", pingErr)
				logger.Warn("redis unreachable; falling back to in-memory cache, rate limiter, and ephemeral store", slog.Any("error", pingErr))
			}
		}
	}
	if e.deliveryCache == nil {
		e.deliveryCache = cache.NewMemoryDeliveryCache(0)
	}
	if e.rateLimiter == nil {
		e.rateLimiter = ratelimit.NewMemoryLimiterWithClock(e.now)
	}
	if e.ephemeralStore == nil {
		e.ephemeralStore = cache.NewMemoryEphemeralStoreWithClock(maxEphemeralAuthEntries, e.now)
	}

	if e.redisClient != nil {
		e.collabBroadcaster = collab.NewRedisBroadcaster(e.redisClient.Universal())
		e.collabHub = collab.NewHubWithBroadcaster(e.nowMonotonic, e.collabBroadcaster)
		e.collabTickets = collab.NewTicketStoreWithStore(e.ephemeralStore, e.now)
	} else {
		e.collabHub = collab.NewHubWithClock(e.nowMonotonic)
		e.collabTickets = collab.NewTicketStoreWithClock(e.now)
	}
	return e
}

// MediaInitError returns any initialization error encountered while configuring
// the engine's media storage driver (for example, invalid S3 configuration).
func (e *Engine) MediaInitError() error {
	return e.mediaInitErr
}

// RedisInitError returns any initialization error encountered while configuring
// or connecting to the engine's Redis/Valkey backend.
func (e *Engine) RedisInitError() error {
	return e.redisInitErr
}

// SetMetricsRecorder registers an optional MetricsRecorder for cache, rate-limit,
// and outbox/webhook observability counters.
func (e *Engine) SetMetricsRecorder(recorder MetricsRecorder) {
	if e == nil {
		return
	}
	e.metricsMu.Lock()
	e.metrics = recorder
	e.metricsMu.Unlock()
}

// MetricsRecorder returns the currently registered MetricsRecorder, if any.
func (e *Engine) MetricsRecorder() MetricsRecorder {
	if e == nil {
		return nil
	}
	e.metricsMu.RLock()
	mr := e.metrics
	e.metricsMu.RUnlock()
	return mr
}

// CacheBackendName reports the active delivery cache backend label ("redis" or "memory").
func (e *Engine) CacheBackendName() string {
	if e != nil {
		if _, ok := e.deliveryCache.(*cache.RedisDeliveryCache); ok {
			return "redis"
		}
	}
	return "memory"
}

// RateLimitBackendName reports the active rate limiter backend label ("redis" or "memory").
func (e *Engine) RateLimitBackendName() string {
	if e != nil {
		if _, ok := e.rateLimiter.(*ratelimit.FallbackLimiter); ok {
			return "redis"
		}
	}
	return "memory"
}

// RecordCacheEvent increments the delivery cache event metric if a MetricsRecorder is configured.
func (e *Engine) RecordCacheEvent(event string) {
	if mr := e.MetricsRecorder(); mr != nil {
		mr.IncCacheEvent(e.CacheBackendName(), event)
	}
}

// RecordRateLimitDecision increments the rate limiter decision metric if a MetricsRecorder is configured.
func (e *Engine) RecordRateLimitDecision(decision string) {
	if mr := e.MetricsRecorder(); mr != nil {
		mr.IncRateLimitDecision(e.RateLimitBackendName(), decision)
	}
}

// RecordOutboxDelivery increments the outbox/webhook delivery outcome metric if a MetricsRecorder is configured.
func (e *Engine) RecordOutboxDelivery(status string) {
	if mr := e.MetricsRecorder(); mr != nil {
		mr.IncOutboxDelivery(status)
	}
}

// Close releases engine background resources such as collaboration hubs, async notifications, and Redis connections.
func (e *Engine) Close() error {
	if e.notifications != nil {
		e.notifications.Close()
	}
	e.mediaQuotaMu.Lock()
	e.mediaQuotaTrack = nil
	e.mediaQuotaPeak = 0
	e.mediaQuotaDay = ""
	e.mediaQuotaMu.Unlock()
	if e.collabHub != nil {
		e.collabHub.Close()
	}
	var errs []error
	if e.collabBroadcaster != nil {
		if err := e.collabBroadcaster.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if e.ephemeralStore != nil {
		if err := e.ephemeralStore.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if e.deliveryCache != nil {
		if err := e.deliveryCache.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if e.redisClient != nil {
		if err := e.redisClient.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	if e.mediaFetcher != nil {
		e.mediaFetcher.CloseIdleConnections()
	}
	if e.oidcClient != nil {
		e.oidcClient.CloseIdleConnections()
	}
	if ic, ok := e.mediaStorage.(interface{ CloseIdleConnections() }); ok {
		ic.CloseIdleConnections()
	}
	return errors.Join(errs...)
}

// SMTPStatus returns the strictly non-secret SMTP configuration and live verification status.
func (e *Engine) SMTPStatus() mailer.Status {
	if e.mailer == nil {
		return mailer.Status{}
	}
	return e.mailer.Status()
}

// VerifySMTP performs live SMTP verification (and optional plain-text test email delivery),
// recording an immutable audit log entry on success.
func (e *Engine) VerifySMTP(ctx context.Context, actor domain.Actor, testEmail string) (mailer.Status, bool, error) {
	if e.mailer == nil || !e.mailer.Configured() {
		status := e.SMTPStatus()
		apiErr := domain.ErrBadRequest("smtp_not_configured", "SMTP is not configured on this server")
		apiErr.Details = map[string]any{"smtp": status}
		return status, false, apiErr
	}

	trimmedEmail := strings.TrimSpace(testEmail)
	if err := e.mailer.Verify(ctx, trimmedEmail); err != nil {
		status := e.SMTPStatus()
		var apiErr *domain.APIError
		switch {
		case errors.Is(err, mailer.ErrNotConfigured):
			apiErr = domain.ErrBadRequest("smtp_not_configured", err.Error())
		case errors.Is(err, mailer.ErrInvalidEmail), errors.Is(err, mailer.ErrHeaderInjection):
			apiErr = domain.ErrBadRequest("invalid_email", err.Error())
		default:
			apiErr = domain.ErrUnprocessable("smtp_verification_failed", err.Error())
		}
		apiErr.Details = map[string]any{"smtp": status}
		return status, false, apiErr
	}

	status := e.SMTPStatus()
	testEmailSent := trimmedEmail != ""
	orgID := ""
	if org, err := e.ensureDefaultOrg(ctx); err == nil && org != nil {
		orgID = org.ID
	}
	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: orgID,
		Actor:          actor,
		Action:         "system.smtp_verified",
		ResourceType:   "system",
		ResourceID:     "smtp",
		DiffSummary: map[string]any{
			"host":          status.Host,
			"port":          status.Port,
			"tlsMode":       status.TLSMode,
			"testEmailSent": testEmailSent,
		},
	})
	return status, testEmailSent, nil
}

// CollabHub returns the engine's real-time collaboration & presence Hub.
func (e *Engine) CollabHub() *collab.Hub {
	return e.collabHub
}

// MintCollabTicket issues a short-lived single-use collaboration WebSocket ticket bound to (siteID, entryID, identity).
func (e *Engine) MintCollabTicket(siteID, entryID string, identity collab.PeerIdentity) (collab.Ticket, error) {
	return e.MintCollabTicketContext(context.Background(), siteID, entryID, identity)
}

// MintCollabTicketContext issues a short-lived single-use collaboration WebSocket ticket bound to (siteID, entryID, identity),
// propagating ctx to any distributed backing store.
func (e *Engine) MintCollabTicketContext(ctx context.Context, siteID, entryID string, identity collab.PeerIdentity) (collab.Ticket, error) {
	if e.collabTickets == nil {
		return collab.Ticket{}, domain.ErrInternal("collaboration ticket store unavailable", nil)
	}
	tk, err := e.collabTickets.MintContext(ctx, siteID, entryID, identity, collab.DefaultTicketTTL)
	if err != nil {
		return collab.Ticket{}, domain.ErrInternal("failed to mint collaboration ticket", err)
	}
	return tk, nil
}

// PeekCollabTicket verifies that a collaboration ticket exists and is unexpired without consuming it.
func (e *Engine) PeekCollabTicket(token string) error {
	return e.PeekCollabTicketContext(context.Background(), token)
}

// PeekCollabTicketContext verifies that a collaboration ticket exists and is unexpired without consuming it,
// propagating ctx to any distributed backing store.
func (e *Engine) PeekCollabTicketContext(ctx context.Context, token string) error {
	if e.collabTickets == nil {
		return collab.ErrTicketInvalid
	}
	return e.collabTickets.PeekValidContext(ctx, token)
}

// ConsumeCollabTicket atomically validates and burns a single-use collaboration ticket for (siteID, entryID).
func (e *Engine) ConsumeCollabTicket(token, siteID, entryID string) (collab.Ticket, error) {
	return e.ConsumeCollabTicketContext(context.Background(), token, siteID, entryID)
}

// ConsumeCollabTicketContext atomically validates and burns a single-use collaboration ticket for (siteID, entryID),
// propagating ctx to any distributed backing store.
func (e *Engine) ConsumeCollabTicketContext(ctx context.Context, token, siteID, entryID string) (collab.Ticket, error) {
	if e.collabTickets == nil {
		return collab.Ticket{}, collab.ErrTicketInvalid
	}
	return e.collabTickets.ConsumeContext(ctx, token, siteID, entryID)
}

// ListEntryPresence returns the deduplicated list of active collaborators currently connected to an entry.
func (e *Engine) ListEntryPresence(siteID, entryID string) []collab.EditorPresence {
	if e.collabHub == nil {
		return []collab.EditorPresence{}
	}
	return e.collabHub.Presence(siteID, entryID)
}

// DeliveryCache returns the active L2 DeliveryCache implementation.
func (e *Engine) DeliveryCache() cache.DeliveryCache {
	return e.deliveryCache
}

// SetDeliveryCache overrides the active DeliveryCache implementation.
func (e *Engine) SetDeliveryCache(c cache.DeliveryCache) {
	if c == nil {
		e.deliveryCache = cache.NewMemoryDeliveryCache(0)
		return
	}
	e.deliveryCache = c
}

type deferredBatchEffectsKey struct{}

type deferredEntrySavedBroadcast struct {
	siteID  string
	entryID string
	event   collab.EntrySavedEvent
}

type deferredBatchEffects struct {
	seen       map[string]struct{}
	tags       []string
	broadcasts []deferredEntrySavedBroadcast
}

func (c *deferredBatchEffects) addTags(tags []string) {
	if c.seen == nil {
		c.seen = make(map[string]struct{}, len(tags))
	}
	for _, t := range tags {
		if t == "" {
			continue
		}
		if _, exists := c.seen[t]; !exists {
			c.seen[t] = struct{}{}
			c.tags = append(c.tags, t)
		}
	}
}

func (c *deferredBatchEffects) addBroadcast(siteID, entryID string, event collab.EntrySavedEvent) {
	c.broadcasts = append(c.broadcasts, deferredEntrySavedBroadcast{
		siteID:  siteID,
		entryID: entryID,
		event:   event,
	})
}

func withDeferredBatchEffects(ctx context.Context) (context.Context, *deferredBatchEffects) {
	col := &deferredBatchEffects{}
	return context.WithValue(ctx, deferredBatchEffectsKey{}, col), col
}

func deferredBatchEffectsFromContext(ctx context.Context) *deferredBatchEffects {
	col, _ := ctx.Value(deferredBatchEffectsKey{}).(*deferredBatchEffects)
	return col
}

func (e *Engine) flushDeferredBatchEffects(ctx context.Context, col *deferredBatchEffects) {
	if col == nil {
		return
	}
	if len(col.tags) > 0 {
		e.InvalidateDeliveryCache(ctx, col.tags...)
	}
	if e.collabHub != nil && len(col.broadcasts) > 0 {
		for _, b := range col.broadcasts {
			e.collabHub.BroadcastEntrySavedContext(ctx, b.siteID, b.entryID, b.event)
		}
	}
}

// InvalidateDeliveryCache immediately purges cached Delivery Plane responses matching any tag.
func (e *Engine) InvalidateDeliveryCache(ctx context.Context, tags ...string) {
	if e.deliveryCache == nil || len(tags) == 0 {
		return
	}
	if col := deferredBatchEffectsFromContext(ctx); col != nil {
		col.addTags(tags)
		return
	}
	if err := e.deliveryCache.InvalidateTags(ctx, tags); err != nil {
		e.RecordCacheEvent("error")
		e.logger.Warn("failed to invalidate delivery cache tags",
			slog.Any("tags", tags),
			slog.Any("error", err),
		)
		return
	}
	e.RecordCacheEvent("invalidate")
}

// Now returns the engine's current UTC timestamp (respecting any injected test clock).
func (e *Engine) Now() time.Time {
	return e.now()
}

// SetRateLimiter overrides the rate Limiter implementation (e.g., for Redis/Valkey or tests).
func (e *Engine) SetRateLimiter(limiter ratelimit.Limiter) {
	if limiter == nil {
		e.rateLimiter = ratelimit.NewMemoryLimiterWithClock(e.now)
		return
	}
	e.rateLimiter = limiter
}

// RateLimiter returns the active rate Limiter implementation.
func (e *Engine) RateLimiter() ratelimit.Limiter {
	return e.rateLimiter
}

// SetEphemeralStore overrides the EphemeralStore implementation used for ephemeral auth/replay state.
func (e *Engine) SetEphemeralStore(s cache.EphemeralStore) {
	if s == nil {
		e.ephemeralStore = cache.NewMemoryEphemeralStoreWithClock(maxEphemeralAuthEntries, e.now)
		return
	}
	e.ephemeralStore = s
}

// EphemeralStore returns the active EphemeralStore implementation.
func (e *Engine) EphemeralStore() cache.EphemeralStore {
	return e.ephemeralStore
}

// SetOIDCClient overrides the OIDC client (useful for testing against mock providers).
func (e *Engine) SetOIDCClient(client *auth.OIDCClient) {
	e.oidcClient = client
}

// SetClock overrides the engine clock (for deterministic auth/MFA tests).
// Passing nil restores the real system clock while preserving Go's monotonic clock reading.
func (e *Engine) SetClock(nowFn func() time.Time) {
	e.nowFn = nowFn
}

func (e *Engine) now() time.Time {
	if e.nowFn != nil {
		return e.nowFn().UTC().Truncate(time.Microsecond)
	}
	return time.Now().UTC().Truncate(time.Microsecond)
}

// nowMonotonic preserves Go's monotonic clock reading when running on the real system
// clock so wall-clock NTP step-backs never freeze collab cooldowns or presence TTLs.
func (e *Engine) nowMonotonic() time.Time {
	if e.nowFn != nil {
		return e.nowFn()
	}
	return time.Now()
}

// SetMediaStorage overrides the active media StorageDriver (useful for tests and custom storage backends).
func (e *Engine) SetMediaStorage(driver media.StorageDriver) {
	e.mediaStorage = driver
	if driver != nil {
		e.mediaInitErr = nil
	}
}

// MediaStorage returns the active media StorageDriver.
func (e *Engine) MediaStorage() media.StorageDriver {
	return e.mediaStorage
}

// SetMediaFetcher overrides the active SSRF-safe SafeFetcher (e.g. for controlled tests).
func (e *Engine) SetMediaFetcher(fetcher *media.SafeFetcher) {
	if fetcher == nil {
		e.mediaFetcher = media.NewSafeFetcher()
		return
	}
	e.mediaFetcher = fetcher
}

// SetEntryCounter overrides the EntryCounter used for breaking-change impact reports.
func (e *Engine) SetEntryCounter(counter EntryCounter) {
	if counter == nil {
		e.entryCounter = zeroEntryCounter{}
		return
	}
	e.entryCounter = counter
}

// DefaultSiteSlug returns the active default site slug. Once BootstrapDefaultSite has resolved
// an existing site from the database, it returns that site's slug so changing OVERTCMS_DEFAULT_SITE_SLUG
// on restart cannot silently desync Delivery/Agent/MCP from the existing database site.
func (e *Engine) DefaultSiteSlug() string {
	e.siteSlugMu.RLock()
	resolved := e.resolvedSiteSlug
	e.siteSlugMu.RUnlock()
	if resolved != "" {
		return resolved
	}
	if s := strings.TrimSpace(e.cfg.DefaultSiteSlug); s != "" {
		return s
	}
	return "default"
}

func (e *Engine) setResolvedDefaultSiteSlug(slug string) {
	s := strings.TrimSpace(slug)
	if s == "" {
		return
	}
	e.siteSlugMu.Lock()
	e.resolvedSiteSlug = s
	e.siteSlugMu.Unlock()
}

// Store returns the underlying persistence store.
func (e *Engine) Store() store.Store {
	return e.store
}

// Config returns the active engine configuration.
func (e *Engine) Config() config.Config {
	return e.cfg
}

// Version returns the active engine version string.
func (e *Engine) Version() string {
	return e.version
}

// InitialSchemaFingerprint returns the deterministic fingerprint for an empty v1 schema.
func InitialSchemaFingerprint() string {
	return schema.ComputeSiteSchemaFingerprint(nil, nil)
}

// HealthStatus is the structured health/readiness payload returned by Engine.
type HealthStatus struct {
	Status   string   `json:"status"`
	Database string   `json:"database"`
	Redis    string   `json:"redis,omitempty"`
	Driver   string   `json:"driver"`
	Planes   []string `json:"planes"`
	Version  string   `json:"version"`
}

// Health returns liveness status including current database connectivity, driver,
// enabled planes, and version.
func (e *Engine) Health(ctx context.Context) HealthStatus {
	dbStatus := "ok"
	pingCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := e.store.Ping(pingCtx); err != nil {
		dbStatus = "unavailable"
	}
	planes := make([]string, len(e.cfg.Planes))
	copy(planes, e.cfg.Planes)

	return HealthStatus{
		Status:   "ok",
		Database: dbStatus,
		Driver:   e.store.Driver(),
		Planes:   planes,
		Version:  e.version,
	}
}

// Ready verifies that the database (and Redis/Valkey when configured) is reachable
// and returns readiness status. When a required dependency is unreachable, it returns
// a 503 Service Unavailable APIError.
func (e *Engine) Ready(ctx context.Context) (HealthStatus, error) {
	pingCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	planes := make([]string, len(e.cfg.Planes))
	copy(planes, e.cfg.Planes)

	status := HealthStatus{
		Status:   "ready",
		Database: "ok",
		Driver:   e.store.Driver(),
		Planes:   planes,
		Version:  e.version,
	}

	if err := e.store.Ping(pingCtx); err != nil {
		status.Status = "not_ready"
		status.Database = "unavailable"
		return status, domain.ErrServiceUnavailable("database is not ready")
	}
	if e.redisClient != nil {
		if err := e.redisClient.Ping(pingCtx); err != nil {
			status.Status = "not_ready"
			status.Redis = "unavailable"
			return status, domain.ErrServiceUnavailable("redis is not ready")
		}
		status.Redis = "ok"
	}
	return status, nil
}

// BootstrapDefaultSite idempotently ensures the default organization and default
// site exist. Safe under concurrent startup across processes or goroutines.
func (e *Engine) BootstrapDefaultSite(ctx context.Context) (*domain.Organization, *domain.Site, error) {
	org, err := e.ensureDefaultOrg(ctx)
	if err != nil {
		return nil, nil, err
	}

	siteSlug := e.DefaultSiteSlug()
	siteName := e.cfg.DefaultSiteName
	if siteName == "" {
		siteName = "Default Site"
	}
	siteTimezone := e.cfg.DefaultSiteTimezone
	if siteTimezone == "" {
		siteTimezone = "UTC"
	}

	site, err := e.store.Sites().GetBySlug(ctx, org.ID, siteSlug)
	if err == nil {
		e.setResolvedDefaultSiteSlug(site.Slug)
		return org, site, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return nil, nil, fmt.Errorf("bootstrap: lookup default site: %w", err)
	}

	// If the organization already has a site in the database (for example, an operator changed
	// OVERTCMS_DEFAULT_SITE_SLUG after first boot), preserve the existing primary site rather
	// than silently creating a blank orphan site that breaks live Delivery/Agent traffic and keys.
	existingSites, listErr := e.store.Sites().ListByOrg(ctx, org.ID)
	if listErr != nil {
		return nil, nil, fmt.Errorf("bootstrap: list existing sites: %w", listErr)
	}
	if len(existingSites) > 0 {
		primary := existingSites[0]
		e.setResolvedDefaultSiteSlug(primary.Slug)
		e.logger.Warn("configured OVERTCMS_DEFAULT_SITE_SLUG does not match existing database site; keeping existing site to prevent creating an empty orphan site",
			slog.String("configured_slug", siteSlug),
			slog.String("active_site_slug", primary.Slug),
			slog.String("active_site_id", primary.ID),
		)
		return org, &primary, nil
	}

	now := e.now()
	candidate := &domain.Site{
		ID:                domain.NewID(),
		OrganizationID:    org.ID,
		Slug:              siteSlug,
		Name:              siteName,
		BaseURL:           e.cfg.DefaultSiteBaseURL,
		Timezone:          siteTimezone,
		DefaultLocale:     DefaultLocale,
		Locales:           []string{DefaultLocale},
		Instruction:       "",
		Visibility:        domain.DefaultVisibilitySettings(),
		AgentWritesPaused: false,
		SchemaVersion:     1,
		SchemaFingerprint: InitialSchemaFingerprint(),
		CreatedAt:         now,
		UpdatedAt:         now,
	}

	if err := e.store.Sites().Create(ctx, candidate); err != nil {
		if errors.Is(err, store.ErrConflict) {
			// Concurrent bootstrap created the default site; re-read the winner.
			existing, getErr := e.store.Sites().GetBySlug(ctx, org.ID, siteSlug)
			if getErr != nil {
				return nil, nil, fmt.Errorf("bootstrap: re-read default site after conflict: %w", getErr)
			}
			e.setResolvedDefaultSiteSlug(existing.Slug)
			return org, existing, nil
		}
		return nil, nil, fmt.Errorf("bootstrap: create default site: %w", err)
	}
	e.setResolvedDefaultSiteSlug(candidate.Slug)

	// Record initial v1 site schema snapshot for drift history.
	if err := e.recordSiteSchemaVersion(ctx, candidate.ID, candidate.SchemaVersion, candidate.SchemaFingerprint, nil, nil, now); err != nil && !errors.Is(err, store.ErrConflict) {
		return nil, nil, fmt.Errorf("bootstrap: record initial site schema version: %w", err)
	}

	if bp := strings.ToLower(strings.TrimSpace(e.cfg.DefaultBlueprint)); bp != "" && bp != "blank" {
		if err := e.ApplyStarterBlueprint(ctx, candidate.Slug, bp); err != nil {
			return nil, nil, fmt.Errorf("bootstrap: apply default blueprint %q: %w", bp, err)
		}
		if refreshed, getErr := e.store.Sites().GetBySlug(ctx, org.ID, candidate.Slug); getErr == nil {
			candidate = refreshed
		}
	}

	e.logger.Info("bootstrapped default site",
		slog.String("org_slug", org.Slug),
		slog.String("site_slug", candidate.Slug),
		slog.String("site_id", candidate.ID),
	)
	return org, candidate, nil
}

func (e *Engine) ensureDefaultOrg(ctx context.Context) (*domain.Organization, error) {
	org, err := e.store.Organizations().GetBySlug(ctx, DefaultOrgSlug)
	if err == nil {
		return org, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("bootstrap: lookup default org: %w", err)
	}

	now := e.now()
	candidate := &domain.Organization{
		ID:            domain.NewID(),
		Slug:          DefaultOrgSlug,
		Name:          DefaultOrgName,
		MFAPolicy:     domain.MFAPolicyOptional,
		Notifications: domain.DefaultNotificationSettings(),
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := e.store.Organizations().Create(ctx, candidate); err != nil {
		if errors.Is(err, store.ErrConflict) {
			existing, getErr := e.store.Organizations().GetBySlug(ctx, DefaultOrgSlug)
			if getErr != nil {
				return nil, fmt.Errorf("bootstrap: re-read default org after conflict: %w", getErr)
			}
			return existing, nil
		}
		return nil, fmt.Errorf("bootstrap: create default org: %w", err)
	}

	e.logger.Info("bootstrapped default organization",
		slog.String("org_slug", candidate.Slug),
		slog.String("org_id", candidate.ID),
	)
	return candidate, nil
}

// GetDefaultSite returns the active default site in the default organization.
// If the configured slug is not found (e.g. CLI export after OVERTCMS_DEFAULT_SITE_SLUG changed),
// it falls back to the organization's existing primary site when one exists.
func (e *Engine) GetDefaultSite(ctx context.Context) (*domain.Site, error) {
	site, err := e.GetSite(ctx, e.DefaultSiteSlug())
	if err == nil {
		e.setResolvedDefaultSiteSlug(site.Slug)
		return site, nil
	}
	var apiErr *domain.APIError
	if errors.As(err, &apiErr) && apiErr.Code == "site_not_found" {
		if sites, listErr := e.ListSites(ctx); listErr == nil && len(sites) > 0 {
			e.setResolvedDefaultSiteSlug(sites[0].Slug)
			return &sites[0], nil
		}
	}
	return nil, err
}

// GetSite fetches a site by slug in the default organization.
func (e *Engine) GetSite(ctx context.Context, siteSlug string) (*domain.Site, error) {
	org, err := e.store.Organizations().GetBySlug(ctx, DefaultOrgSlug)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("organization_not_found", "default organization not found")
		}
		return nil, domain.ErrInternal("failed to load organization", err)
	}

	site, err := e.store.Sites().GetBySlug(ctx, org.ID, siteSlug)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("site_not_found", fmt.Sprintf("site %q not found", siteSlug))
		}
		return nil, domain.ErrInternal("failed to load site", err)
	}
	return site, nil
}

// ListSites lists all sites in the default organization.
func (e *Engine) ListSites(ctx context.Context) ([]domain.Site, error) {
	org, err := e.store.Organizations().GetBySlug(ctx, DefaultOrgSlug)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("organization_not_found", "default organization not found")
		}
		return nil, domain.ErrInternal("failed to load organization", err)
	}

	sites, err := e.store.Sites().ListByOrg(ctx, org.ID)
	if err != nil {
		return nil, domain.ErrInternal("failed to list sites", err)
	}
	return sites, nil
}

// MaxSites returns the configured site cap (0 = unlimited).
func (e *Engine) MaxSites() int {
	return e.cfg.MaxSites
}

var siteSlugPattern = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

func slugifySiteName(name string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevDash = false
		} else if b.Len() > 0 && !prevDash {
			b.WriteByte('-')
			prevDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-")
	}
	return out
}

// CreateSiteInput defines the payload for creating a new site inside the organization.
type CreateSiteInput struct {
	Name             string   `json:"name"`
	Slug             string   `json:"slug"`
	BaseURL          string   `json:"baseUrl"`
	Timezone         string   `json:"timezone"`
	DefaultLocale    string   `json:"defaultLocale"`
	Locales          []string `json:"locales"`
	Instruction      string   `json:"instruction"`
	StarterBlueprint string   `json:"starterBlueprint"`
}

// CreateSite creates a new isolated site inside the default organization (each site has its own
// content models, entries, media, visibility settings, and delivery API), enforcing OVERTCMS_MAX_SITES.
func (e *Engine) CreateSite(ctx context.Context, input CreateSiteInput) (*domain.Site, error) {
	org, err := e.store.Organizations().GetBySlug(ctx, DefaultOrgSlug)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("organization_not_found", "default organization not found")
		}
		return nil, domain.ErrInternal("failed to load organization", err)
	}

	existingSites, err := e.store.Sites().ListByOrg(ctx, org.ID)
	if err != nil {
		return nil, domain.ErrInternal("failed to list sites", err)
	}
	if e.cfg.MaxSites > 0 && len(existingSites) >= e.cfg.MaxSites {
		apiErr := domain.ErrForbidden("site_limit_reached", fmt.Sprintf("this workspace has reached its limit of %d sites", e.cfg.MaxSites))
		apiErr.Details = map[string]any{
			"maxSites":     e.cfg.MaxSites,
			"currentSites": len(existingSites),
		}
		return nil, apiErr
	}

	issues := make([]domain.ValidationIssue, 0)
	rawName := input.Name
	name := strings.TrimSpace(rawName)
	if name == "" {
		issues = append(issues, domain.ValidationIssue{
			Field:   "name",
			Label:   "Site Name",
			Code:    "required",
			Message: "site name is required",
		})
	} else if strings.ContainsAny(rawName, "\r\n\x00") {
		issues = append(issues, domain.ValidationIssue{
			Field:   "name",
			Label:   "Site Name",
			Code:    "invalid_characters",
			Message: "site name must not contain CR, LF, or NUL characters",
		})
	} else if n := utf8.RuneCountInString(name); n > MaxSiteNameRunes {
		issues = append(issues, domain.ValidationIssue{
			Field:   "name",
			Label:   "Site Name",
			Code:    "max_length",
			Message: fmt.Sprintf("site name must be at most %d characters", MaxSiteNameRunes),
		})
	}

	slug := strings.ToLower(strings.TrimSpace(input.Slug))
	if slug == "" && name != "" {
		slug = slugifySiteName(name)
	}
	if slug == "" || len(slug) > 63 || !siteSlugPattern.MatchString(slug) {
		issues = append(issues, domain.ValidationIssue{
			Field:   "slug",
			Label:   "Site Slug",
			Code:    "invalid_slug",
			Message: "site slug must be 1 to 63 lowercase letters, digits, or single hyphens",
		})
	} else if slug == "trash" {
		issues = append(issues, domain.ValidationIssue{
			Field:   "slug",
			Label:   "Site Slug",
			Code:    "reserved_slug",
			Message: "site slug \"trash\" is reserved",
		})
	}

	baseURL := strings.TrimSpace(input.BaseURL)
	if baseURL != "" {
		if err := config.ValidateBaseURL(baseURL); err != nil {
			issues = append(issues, domain.ValidationIssue{
				Field:   "baseUrl",
				Label:   "Base URL",
				Code:    "invalid_url",
				Message: fmt.Sprintf("invalid baseUrl: %v", err),
			})
		}
	}

	tz := strings.TrimSpace(input.Timezone)
	if tz == "" {
		tz = "UTC"
	} else if _, err := time.LoadLocation(tz); err != nil {
		issues = append(issues, domain.ValidationIssue{
			Field:   "timezone",
			Label:   "Timezone",
			Code:    "invalid_timezone",
			Message: fmt.Sprintf("invalid IANA timezone %q", tz),
		})
	}

	defaultLocale := strings.TrimSpace(input.DefaultLocale)
	if defaultLocale == "" {
		defaultLocale = DefaultLocale
	} else if !isValidLocaleCode(defaultLocale) {
		issues = append(issues, domain.ValidationIssue{
			Field:   "defaultLocale",
			Label:   "Default Locale",
			Code:    "invalid_locale",
			Message: "defaultLocale must be a valid BCP-47 locale code (e.g. en, en-US)",
		})
	}

	locales := []string{defaultLocale}
	if len(input.Locales) > 0 {
		cleaned := make([]string, 0, len(input.Locales))
		seen := make(map[string]struct{}, len(input.Locales))
		hasInvalid := false
		hasDefault := false
		for _, loc := range input.Locales {
			trimmed := strings.TrimSpace(loc)
			if !isValidLocaleCode(trimmed) {
				hasInvalid = true
				continue
			}
			key := strings.ToLower(trimmed)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			if strings.EqualFold(trimmed, defaultLocale) {
				hasDefault = true
			}
			cleaned = append(cleaned, trimmed)
		}
		if hasInvalid || len(cleaned) == 0 {
			issues = append(issues, domain.ValidationIssue{
				Field:   "locales",
				Label:   "Locales",
				Code:    "invalid_locales",
				Message: "locales must contain valid BCP-47 locale codes",
			})
		} else {
			if !hasDefault && isValidLocaleCode(defaultLocale) {
				cleaned = append([]string{defaultLocale}, cleaned...)
			}
			locales = cleaned
		}
	}

	if n := utf8.RuneCountInString(input.Instruction); n > MaxSiteInstructionRunes {
		issues = append(issues, domain.ValidationIssue{
			Field:   "instruction",
			Label:   "Site Instruction",
			Code:    "max_length",
			Message: fmt.Sprintf("site instruction must be at most %d characters", MaxSiteInstructionRunes),
		})
	}

	bp := strings.ToLower(strings.TrimSpace(input.StarterBlueprint))
	switch bp {
	case "", "blank", "editorial-blog", "docs-hub", "company-marketing":
	default:
		issues = append(issues, domain.ValidationIssue{
			Field:   "starterBlueprint",
			Label:   "Starter Blueprint",
			Code:    "invalid_value",
			Message: fmt.Sprintf("invalid starterBlueprint %q: must be blank, editorial-blog, docs-hub, or company-marketing", bp),
		})
	}

	if len(issues) > 0 {
		return nil, domain.ErrValidation("site creation failed validation", issues...)
	}

	if trashed, tErr := e.store.Sites().GetDeletedBySlug(ctx, org.ID, slug); tErr == nil && trashed != nil {
		return nil, domain.ErrConflict("site_slug_in_trash", fmt.Sprintf("a site with slug %q is in Trash; restore or permanently delete it first", slug))
	} else if tErr != nil && !errors.Is(tErr, store.ErrNotFound) {
		return nil, domain.ErrInternal("failed to check trashed sites", tErr)
	}

	now := e.now()
	candidate := &domain.Site{
		ID:                domain.NewID(),
		OrganizationID:    org.ID,
		Slug:              slug,
		Name:              name,
		BaseURL:           baseURL,
		Timezone:          tz,
		DefaultLocale:     defaultLocale,
		Locales:           locales,
		Instruction:       input.Instruction,
		Visibility:        domain.DefaultVisibilitySettings(),
		AgentWritesPaused: false,
		SchemaVersion:     1,
		SchemaFingerprint: InitialSchemaFingerprint(),
		CreatedAt:         now,
		UpdatedAt:         now,
	}

	if err := e.store.Sites().Create(ctx, candidate); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return nil, domain.ErrConflict("site_slug_exists", fmt.Sprintf("a site with slug %q already exists", slug))
		}
		return nil, domain.ErrInternal("failed to create site", err)
	}

	if err := e.recordSiteSchemaVersion(ctx, candidate.ID, candidate.SchemaVersion, candidate.SchemaFingerprint, nil, nil, now); err != nil && !errors.Is(err, store.ErrConflict) {
		return nil, domain.ErrInternal("failed to record initial site schema version", err)
	}

	if bp != "" && bp != "blank" {
		if err := e.ApplyStarterBlueprint(ctx, candidate.Slug, bp); err != nil {
			return nil, domain.ErrInternal("failed to apply starter blueprint", err)
		}
		if refreshed, getErr := e.store.Sites().GetBySlug(ctx, org.ID, candidate.Slug); getErr == nil {
			candidate = refreshed
		}
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: org.ID,
		SiteID:         candidate.ID,
		Actor:          ActorFromContext(ctx),
		Action:         "site.created",
		ResourceType:   "site",
		ResourceID:     candidate.ID,
		DiffSummary: map[string]any{
			"slug":             candidate.Slug,
			"name":             candidate.Name,
			"starterBlueprint": bp,
		},
	})
	return candidate, nil
}

// ListDeletedSites lists all soft-deleted (trashed) sites in the default organization.
func (e *Engine) ListDeletedSites(ctx context.Context) ([]domain.Site, error) {
	org, err := e.store.Organizations().GetBySlug(ctx, DefaultOrgSlug)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("organization_not_found", "default organization not found")
		}
		return nil, domain.ErrInternal("failed to load organization", err)
	}
	sites, err := e.store.Sites().ListDeletedByOrg(ctx, org.ID)
	if err != nil {
		return nil, domain.ErrInternal("failed to list trashed sites", err)
	}
	if sites == nil {
		sites = []domain.Site{}
	}
	return sites, nil
}

// TrashSite soft-deletes a non-default site so all of its endpoints immediately stop serving
// while keeping its isolated data recoverable until restored or permanently purged.
func (e *Engine) TrashSite(ctx context.Context, siteSlug string) (*domain.Site, error) {
	siteSlug = strings.TrimSpace(siteSlug)
	if strings.EqualFold(siteSlug, e.DefaultSiteSlug()) {
		return nil, domain.ErrForbidden("cannot_trash_default_site", "the primary default site cannot be moved to trash")
	}
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(site.Slug, e.DefaultSiteSlug()) {
		return nil, domain.ErrForbidden("cannot_trash_default_site", "the primary default site cannot be moved to trash")
	}

	now := e.now()
	if err := e.store.Sites().SoftDelete(ctx, site.ID, now); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("site_not_found", fmt.Sprintf("site %q not found", siteSlug))
		}
		return nil, domain.ErrInternal("failed to move site to trash", err)
	}

	e.InvalidateDeliveryCache(ctx, "site:"+site.Slug)
	e.siteFPCacheMu.Lock()
	for k := range e.siteFPCache {
		if k.siteID == site.ID {
			delete(e.siteFPCache, k)
		}
	}
	e.siteFPCacheMu.Unlock()

	deletedAt := now.UTC()
	site.DeletedAt = &deletedAt
	site.UpdatedAt = deletedAt

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Actor:          ActorFromContext(ctx),
		Action:         "site.trashed",
		ResourceType:   "site",
		ResourceID:     site.ID,
		DiffSummary: map[string]any{
			"slug": site.Slug,
			"name": site.Name,
		},
	})
	return site, nil
}

// RestoreSite restores a previously trashed site back to active status.
func (e *Engine) RestoreSite(ctx context.Context, siteSlug string) (*domain.Site, error) {
	org, err := e.store.Organizations().GetBySlug(ctx, DefaultOrgSlug)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("organization_not_found", "default organization not found")
		}
		return nil, domain.ErrInternal("failed to load organization", err)
	}

	site, err := e.store.Sites().GetDeletedBySlug(ctx, org.ID, strings.TrimSpace(siteSlug))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("site_not_in_trash", fmt.Sprintf("trashed site %q not found", siteSlug))
		}
		return nil, domain.ErrInternal("failed to load trashed site", err)
	}

	existingSites, err := e.store.Sites().ListByOrg(ctx, org.ID)
	if err != nil {
		return nil, domain.ErrInternal("failed to list sites", err)
	}
	if e.cfg.MaxSites > 0 && len(existingSites) >= e.cfg.MaxSites {
		apiErr := domain.ErrForbidden("site_limit_reached", fmt.Sprintf("this workspace has reached its limit of %d sites", e.cfg.MaxSites))
		apiErr.Details = map[string]any{
			"maxSites":     e.cfg.MaxSites,
			"currentSites": len(existingSites),
		}
		return nil, apiErr
	}

	now := e.now()
	if err := e.store.Sites().Restore(ctx, site.ID, now); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, domain.ErrNotFound("site_not_in_trash", fmt.Sprintf("trashed site %q not found", siteSlug))
		}
		return nil, domain.ErrInternal("failed to restore site", err)
	}

	e.InvalidateDeliveryCache(ctx, "site:"+site.Slug)
	restored, err := e.store.Sites().GetBySlug(ctx, org.ID, site.Slug)
	if err != nil {
		site.DeletedAt = nil
		site.UpdatedAt = now.UTC()
		restored = site
	}

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: org.ID,
		SiteID:         restored.ID,
		Actor:          ActorFromContext(ctx),
		Action:         "site.restored",
		ResourceType:   "site",
		ResourceID:     restored.ID,
		DiffSummary: map[string]any{
			"slug": restored.Slug,
			"name": restored.Name,
		},
	})
	return restored, nil
}

// PurgeSite permanently deletes a trashed site and all data scoped strictly to its site_id,
// leaving sibling sites in the same organization completely untouched.
func (e *Engine) PurgeSite(ctx context.Context, siteSlug string) error {
	siteSlug = strings.TrimSpace(siteSlug)
	if strings.EqualFold(siteSlug, e.DefaultSiteSlug()) {
		return domain.ErrForbidden("cannot_delete_default_site", "the primary default site cannot be deleted")
	}
	org, err := e.store.Organizations().GetBySlug(ctx, DefaultOrgSlug)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return domain.ErrNotFound("organization_not_found", "default organization not found")
		}
		return domain.ErrInternal("failed to load organization", err)
	}

	site, err := e.store.Sites().GetDeletedBySlug(ctx, org.ID, siteSlug)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return domain.ErrNotFound("site_not_in_trash", fmt.Sprintf("trashed site %q not found; move the site to Trash first", siteSlug))
		}
		return domain.ErrInternal("failed to load trashed site", err)
	}
	if strings.EqualFold(site.Slug, e.DefaultSiteSlug()) {
		return domain.ErrForbidden("cannot_delete_default_site", "the primary default site cannot be deleted")
	}

	// Collect storage keys belonging exclusively to this site before cascading DB rows.
	var mediaKeys []string
	var mediaCursor *store.MediaCursor
	for {
		page, listErr := e.store.Media().List(ctx, store.MediaListQuery{
			SiteID: site.ID,
			Limit:  100,
			Cursor: mediaCursor,
		})
		if listErr != nil {
			return domain.ErrInternal("failed to enumerate site media for purge", listErr)
		}
		for _, a := range page.Assets {
			if strings.TrimSpace(a.StorageKey) != "" {
				mediaKeys = append(mediaKeys, a.StorageKey)
			}
			if strings.TrimSpace(a.QuarantineKey) != "" {
				mediaKeys = append(mediaKeys, a.QuarantineKey)
			}
		}
		if !page.HasMore || page.NextCursor == "" {
			break
		}
		nextCur, curErr := store.DecodeMediaCursor(page.NextCursor)
		if curErr != nil {
			break
		}
		mediaCursor = nextCur
	}

	// HardDelete removes only this site row; foreign keys with ON DELETE CASCADE remove
	// strictly the rows bound to this site_id.
	if err := e.store.Sites().HardDelete(ctx, site.ID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return domain.ErrNotFound("site_not_in_trash", fmt.Sprintf("trashed site %q not found", siteSlug))
		}
		return domain.ErrInternal("failed to permanently delete site", err)
	}

	if e.mediaStorage != nil && len(mediaKeys) > 0 {
		cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		for _, k := range mediaKeys {
			_ = e.mediaStorage.Delete(cleanCtx, k)
		}
	}

	e.InvalidateDeliveryCache(ctx, "site:"+site.Slug)
	e.siteFPCacheMu.Lock()
	for k := range e.siteFPCache {
		if k.siteID == site.ID {
			delete(e.siteFPCache, k)
		}
	}
	e.siteFPCacheMu.Unlock()

	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: org.ID,
		SiteID:         site.ID,
		Actor:          ActorFromContext(ctx),
		Action:         "site.purged",
		ResourceType:   "site",
		ResourceID:     site.ID,
		DiffSummary: map[string]any{
			"slug":              site.Slug,
			"name":              site.Name,
			"deletedMediaFiles": len(mediaKeys),
		},
	})
	return nil
}

// UpdateSiteInput defines partial PATCH fields for updating a site.
// Nil pointer fields are left unchanged (null/omitted does not delete).
// Optional fields may be cleared explicitly via ClearFields.
type UpdateSiteInput struct {
	Name              *string   `json:"name"`
	BaseURL           *string   `json:"baseUrl"`
	Timezone          *string   `json:"timezone"`
	DefaultLocale     *string   `json:"defaultLocale"`
	Locales           *[]string `json:"locales"`
	Instruction       *string   `json:"instruction"`
	AgentWritesPaused *bool     `json:"agentWritesPaused"`
	ClearFields       []string  `json:"clearFields"`
}

// UpdateSite validates and applies partial updates to a site.
func (e *Engine) UpdateSite(ctx context.Context, siteSlug string, input UpdateSiteInput) (*domain.Site, error) {
	site, err := e.GetSite(ctx, siteSlug)
	if err != nil {
		return nil, err
	}
	if actor := ActorFromContext(ctx); actor.Kind == domain.ActorKindAPIKey || actor.Kind == domain.ActorKindMCP {
		if err := checkAgentWriteAllowed(site, actor); err != nil {
			return nil, err
		}
		if input.AgentWritesPaused != nil {
			return nil, domain.ErrForbidden("control_plane_only", "agent keys cannot modify agentWritesPaused")
		}
	}

	issues := make([]domain.ValidationIssue, 0)

	// Apply explicit clearFields first and reject fields both set and cleared.
	for _, f := range input.ClearFields {
		switch f {
		case "baseUrl":
			if input.BaseURL != nil {
				issues = append(issues, domain.ValidationIssue{
					Field:   "baseUrl",
					Label:   "Base URL",
					Code:    "field_both_set_and_cleared",
					Message: "field \"baseUrl\" cannot be both set and included in clearFields",
				})
				continue
			}
			site.BaseURL = ""
		case "instruction":
			if input.Instruction != nil {
				issues = append(issues, domain.ValidationIssue{
					Field:   "instruction",
					Label:   "Site Instruction",
					Code:    "field_both_set_and_cleared",
					Message: "field \"instruction\" cannot be both set and included in clearFields",
				})
				continue
			}
			site.Instruction = ""
		default:
			issues = append(issues, domain.ValidationIssue{
				Field:   "clearFields",
				Label:   "Clear Fields",
				Code:    "invalid_clear_field",
				Message: fmt.Sprintf("field %q cannot be cleared", f),
				Constraint: map[string]any{
					"allowedValues": []string{"baseUrl", "instruction"},
				},
			})
		}
	}

	if input.Name != nil {
		rawName := *input.Name
		name := strings.TrimSpace(rawName)
		if name == "" {
			issues = append(issues, domain.ValidationIssue{
				Field:   "name",
				Label:   "Site Name",
				Code:    "required",
				Message: "site name must not be empty",
			})
		} else if strings.ContainsAny(rawName, "\r\n\x00") {
			issues = append(issues, domain.ValidationIssue{
				Field:   "name",
				Label:   "Site Name",
				Code:    "invalid_characters",
				Message: "site name must not contain CR, LF, or NUL characters",
			})
		} else if n := utf8.RuneCountInString(name); n > MaxSiteNameRunes {
			issues = append(issues, domain.ValidationIssue{
				Field:   "name",
				Label:   "Site Name",
				Code:    "max_length",
				Message: fmt.Sprintf("site name must be at most %d characters", MaxSiteNameRunes),
				Constraint: map[string]any{
					"maxLength":    MaxSiteNameRunes,
					"actualLength": n,
				},
			})
		} else {
			site.Name = name
		}
	}

	if input.BaseURL != nil {
		rawURL := strings.TrimSpace(*input.BaseURL)
		if rawURL != "" {
			if err := config.ValidateBaseURL(rawURL); err != nil {
				issues = append(issues, domain.ValidationIssue{
					Field:   "baseUrl",
					Label:   "Base URL",
					Code:    "invalid_url",
					Message: fmt.Sprintf("invalid baseUrl: %v", err),
					Constraint: map[string]any{
						"allowedSchemes": []string{"http", "https"},
					},
				})
			} else {
				site.BaseURL = rawURL
			}
		} else {
			site.BaseURL = ""
		}
	}

	if input.Timezone != nil {
		tz := strings.TrimSpace(*input.Timezone)
		if tz == "" {
			issues = append(issues, domain.ValidationIssue{
				Field:   "timezone",
				Label:   "Timezone",
				Code:    "invalid_timezone",
				Message: "timezone must be a valid IANA timezone identifier",
			})
		} else if _, err := time.LoadLocation(tz); err != nil {
			issues = append(issues, domain.ValidationIssue{
				Field:   "timezone",
				Label:   "Timezone",
				Code:    "invalid_timezone",
				Message: fmt.Sprintf("invalid IANA timezone %q", tz),
			})
		} else {
			site.Timezone = tz
		}
	}

	if input.Instruction != nil {
		n := utf8.RuneCountInString(*input.Instruction)
		if n > MaxSiteInstructionRunes {
			issues = append(issues, domain.ValidationIssue{
				Field:   "instruction",
				Label:   "Site Instruction",
				Code:    "max_length",
				Message: fmt.Sprintf("site instruction must be at most %d characters (got %d)", MaxSiteInstructionRunes, n),
				Constraint: map[string]any{
					"maxLength":    MaxSiteInstructionRunes,
					"actualLength": n,
				},
				Instruction: "Provide concise site-level authoring guidance for AI agents (up to 8,000 characters).",
			})
		} else {
			site.Instruction = *input.Instruction
		}
	}

	prevLocales := append([]string(nil), site.Locales...)
	if input.Locales != nil {
		cleaned := make([]string, 0, len(*input.Locales))
		seen := make(map[string]struct{}, len(*input.Locales))
		hasInvalid := false
		for _, loc := range *input.Locales {
			trimmed := strings.TrimSpace(loc)
			if !isValidLocaleCode(trimmed) {
				hasInvalid = true
				continue
			}
			if _, ok := seen[strings.ToLower(trimmed)]; ok {
				continue
			}
			seen[strings.ToLower(trimmed)] = struct{}{}
			cleaned = append(cleaned, trimmed)
		}
		if hasInvalid || len(cleaned) == 0 {
			issues = append(issues, domain.ValidationIssue{
				Field:   "locales",
				Label:   "Locales",
				Code:    "invalid_locales",
				Message: "locales must contain valid BCP-47 locale codes (e.g. en, en-US, fr-CA; max 35 chars)",
				Constraint: map[string]any{
					"minItems": 1,
				},
			})
		} else {
			site.Locales = cleaned
		}
	}

	if input.DefaultLocale != nil {
		dl := strings.TrimSpace(*input.DefaultLocale)
		if !isValidLocaleCode(dl) {
			issues = append(issues, domain.ValidationIssue{
				Field:   "defaultLocale",
				Label:   "Default Locale",
				Code:    "invalid_locale",
				Message: "defaultLocale must be a valid BCP-47 locale code (e.g. en, en-US)",
			})
		} else {
			site.DefaultLocale = dl
		}
	}

	// Cross-field invariant: defaultLocale must be present in locales (matched case-insensitively
	// and canonicalized to the exact casing stored in site.Locales).
	matchedLocale := ""
	for _, loc := range site.Locales {
		if strings.EqualFold(loc, site.DefaultLocale) {
			matchedLocale = loc
			break
		}
	}
	if matchedLocale == "" {
		issues = append(issues, domain.ValidationIssue{
			Field:   "defaultLocale",
			Label:   "Default Locale",
			Code:    "not_in_locales",
			Message: fmt.Sprintf("defaultLocale %q must be present in locales", site.DefaultLocale),
			Constraint: map[string]any{
				"allowedValues": site.Locales,
			},
		})
	} else {
		site.DefaultLocale = matchedLocale
	}

	if len(issues) > 0 {
		return nil, domain.ErrValidation("site update validation failed", issues...)
	}

	// Reject removing a locale while non-trashed entries still exist in that locale.
	if input.Locales != nil && e.store != nil && e.store.Entries() != nil {
		for _, oldLoc := range prevLocales {
			if containsString(site.Locales, oldLoc) {
				continue
			}
			listed, listErr := e.store.Entries().List(ctx, store.EntryListQuery{
				SiteID:         site.ID,
				Locale:         oldLoc,
				IncludeTrashed: false,
				Limit:          1,
			})
			if listErr != nil {
				return nil, domain.ErrInternal("failed to check entries for removed locale", listErr)
			}
			if len(listed.Entries) > 0 {
				return nil, domain.ErrConflictWithDetails(
					"locale_in_use",
					fmt.Sprintf("locale %q cannot be removed while non-trashed entries exist in that locale", oldLoc),
					map[string]any{
						"locale": oldLoc,
					},
				)
			}
		}
	}

	expectedMetaVersion := site.MetadataVersion
	now := e.now()
	site.UpdatedAt = now
	outFP := site.SchemaFingerprint
	if e.store != nil && e.store.PostTypes() != nil {
		if err := e.store.PostTypes().RunSchemaMutationTx(ctx, site.ID, func(txCtx context.Context, tx store.SchemaMutationTx) error {
			if err := checkExactSchemaFingerprintTx(txCtx, tx); err != nil {
				return err
			}
			if ExactSchemaFingerprintFromContext(txCtx) != "" {
				outFP = ExactSchemaFingerprintFromContext(txCtx)
			}
			if err := tx.UpdateSiteMetadataSafe(txCtx, site, expectedMetaVersion); err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return domain.ErrNotFound("site_not_found", fmt.Sprintf("site %q not found", siteSlug))
				}
				if errors.Is(err, store.ErrVersionConflict) {
					return domain.ErrConflict("site_version_conflict", "site metadata was modified concurrently; retry with the latest state")
				}
				if errors.Is(err, store.ErrConflict) {
					return domain.ErrConflict("site_conflict", "site update conflicted with existing record")
				}
				return domain.ErrInternal("failed to update site", err)
			}
			return nil
		}); err != nil {
			return nil, err
		}
	} else {
		if err := e.store.Sites().UpdateMetadataSafe(ctx, site, expectedMetaVersion); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, domain.ErrNotFound("site_not_found", fmt.Sprintf("site %q not found", siteSlug))
			}
			if errors.Is(err, store.ErrVersionConflict) {
				return nil, domain.ErrConflict("site_version_conflict", "site metadata was modified concurrently; retry with the latest state")
			}
			if errors.Is(err, store.ErrConflict) {
				return nil, domain.ErrConflict("site_conflict", "site update conflicted with existing record")
			}
			return nil, domain.ErrInternal("failed to update site", err)
		}
	}
	recordSchemaFingerprintOut(ctx, outFP)

	killSwitchChanged := false
	if input.AgentWritesPaused != nil {
		changed, ksErr := e.store.Sites().SetAgentWritesPausedAtomic(ctx, site.ID, *input.AgentWritesPaused, now)
		if ksErr != nil {
			if errors.Is(ksErr, store.ErrNotFound) {
				return nil, domain.ErrNotFound("site_not_found", fmt.Sprintf("site %q not found", siteSlug))
			}
			return nil, domain.ErrInternal("failed to update agent_writes_paused", ksErr)
		}
		site.AgentWritesPaused = *input.AgentWritesPaused
		killSwitchChanged = changed
	} else if fresh, getErr := e.store.Sites().GetByID(ctx, site.ID); getErr == nil && fresh != nil {
		site.AgentWritesPaused = fresh.AgentWritesPaused
	}

	action := "site.updated"
	if killSwitchChanged {
		if *input.AgentWritesPaused {
			action = "site.agent_writes_paused"
		} else {
			action = "site.agent_writes_resumed"
		}
	}
	e.RecordAudit(ctx, AuditEvent{
		OrganizationID: site.OrganizationID,
		SiteID:         site.ID,
		Action:         action,
		ResourceType:   "site",
		ResourceID:     site.ID,
		DiffSummary: map[string]any{
			"slug":              site.Slug,
			"agentWritesPaused": site.AgentWritesPaused,
		},
	})
	e.InvalidateDeliveryCache(ctx, "site:"+site.Slug)
	e.emitOutboxEvent(ctx, newOutboxEvent(site.ID, domain.EventSiteUpdated, "site", site.ID, map[string]any{
		"siteSlug":      site.Slug,
		"name":          site.Name,
		"baseUrl":       site.BaseURL,
		"defaultLocale": site.DefaultLocale,
		"locales":       site.Locales,
	}, []string{"site:" + site.Slug, "llms"}, now))
	if killSwitchChanged {
		e.notifyAgentKillSwitch(ctx, site, site.AgentWritesPaused)
	}

	return site, nil
}

func containsString(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

// isValidLocaleCode enforces a strict ASCII BCP-47 (RFC 5646) locale code
// (e.g. "en", "en-US", "zh-Hans-CN", "es-419", "pt_BR", "x-a", "en-x-a", "de-x-1")
// up to 35 characters so arbitrary terminal escapes or malformed tags cannot be persisted.
func isValidLocaleCode(s string) bool {
	if len(s) < 2 || len(s) > 35 {
		return false
	}
	// Reject leading/trailing/consecutive separators.
	if s[0] == '-' || s[0] == '_' || s[len(s)-1] == '-' || s[len(s)-1] == '_' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if (s[i] == '-' || s[i] == '_') && (s[i-1] == '-' || s[i-1] == '_') {
			return false
		}
	}
	segs := strings.FieldsFunc(s, func(r rune) bool { return r == '-' || r == '_' })
	if len(segs) == 0 {
		return false
	}

	isAlphaStr := func(v string) bool {
		for i := 0; i < len(v); i++ {
			c := v[i]
			isLetter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
			if !isLetter {
				return false
			}
		}
		return len(v) > 0
	}
	isDigitStr := func(v string) bool {
		for i := 0; i < len(v); i++ {
			if v[i] < '0' || v[i] > '9' {
				return false
			}
		}
		return len(v) > 0
	}
	isAlphaNumStr := func(v string) bool {
		for i := 0; i < len(v); i++ {
			c := v[i]
			isAN := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
			if !isAN {
				return false
			}
		}
		return len(v) > 0
	}

	inPrivateUse := false
	inExtension := false
	seenExtSingletons := make(map[byte]bool, 4)

	for idx, seg := range segs {
		if len(seg) < 1 || len(seg) > 8 || !isAlphaNumStr(seg) {
			return false
		}
		if inPrivateUse {
			// RFC 5646 privateuse: 1*8alphanum after "x"/"X".
			continue
		}
		if idx == 0 {
			if len(seg) == 1 {
				switch seg[0] {
				case 'x', 'X':
					if len(segs) < 2 {
						return false
					}
					inPrivateUse = true
					continue
				case 'i', 'I':
					// Irregular grandfathered tags (e.g. "i-klingon"): must have at least one 2..8 subtag.
					if len(segs) < 2 || len(segs[1]) < 2 {
						return false
					}
					inExtension = true
					continue
				default:
					return false
				}
			}
			// Primary language subtag: 2..8 ASCII letters.
			if !isAlphaStr(seg) {
				return false
			}
			continue
		}

		// Subsequent subtags before private-use:
		if len(seg) == 1 {
			if idx == len(segs)-1 {
				// No trailing singleton ("en-a", "en-x", "en-1").
				return false
			}
			if seg[0] == 'x' || seg[0] == 'X' {
				// Private-use introducer: remaining subtags are 1*8alphanum ("en-x-a", "de-x-1").
				inPrivateUse = true
				inExtension = false
				continue
			}
			// Non-private extension singleton: must be followed by a 2..8 subtag and not repeated.
			if len(segs[idx+1]) < 2 {
				return false
			}
			lower := seg[0]
			if lower >= 'A' && lower <= 'Z' {
				lower += 'a' - 'A'
			}
			if seenExtSingletons[lower] {
				return false
			}
			seenExtSingletons[lower] = true
			inExtension = true
			continue
		}

		if inExtension {
			// Extension subtag: 2..8 alphanum (already checked len <= 8 and isAlphaNumStr).
			continue
		}

		// Standard langtag subtags (extlang / script / region / variant):
		switch len(seg) {
		case 2:
			// ISO 3166-1 alpha-2 region: strictly 2 letters (rejects "en-12", "en-1a").
			if !isAlphaStr(seg) {
				return false
			}
		case 3:
			// Either 3-letter extlang or 3-digit UN M.49 region ("es-419").
			if !isAlphaStr(seg) && !isDigitStr(seg) {
				return false
			}
		case 4:
			// Either 4-letter ISO 15924 script ("Hans") or DIGIT + 3 alphanum variant ("1901").
			if !isAlphaStr(seg) && (seg[0] < '0' || seg[0] > '9') {
				return false
			}
		default:
			// 5..8 alphanum variant subtag.
		}
	}
	return true
}

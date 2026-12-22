package delivery

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/cache"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/media"
	"github.com/OvertCMS/overt-cms-core/internal/openapi"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
	"github.com/OvertCMS/overt-cms-core/internal/ratelimit"
)

const (
	publicCacheControl                   = "public, max-age=60, stale-while-revalidate=300"
	privateCacheControl                  = "private, max-age=60"
	mediaCacheControl                    = "public, max-age=31536000, immutable"
	mediaSandboxCSP                      = "sandbox; default-src 'none'; script-src 'none'; style-src 'none'"
	deliveryCacheTTL                     = 60 * time.Second
	mediaChunkWriteTimeout               = 30 * time.Second
	mediaChunkWriteTimeoutPressure       = 5 * time.Second
	mediaMinThroughputGrace              = 10 * time.Second
	mediaMinBytesPerSec                  = 4096 // 4 KiB/s minimum average throughput after grace period
	defaultMaxMediaStreamsPerIP          = 16
	defaultMaxMediaStreamsPerIPUnderLoad = 8
	defaultMaxMediaStreamsGlobal         = 256
	mediaZeroProgressEvictThreshold      = 500 * time.Millisecond
	mediaStallEvictThreshold             = 4 * time.Second
	mediaSustainedProgressBytes          = 512 << 10 // 512 KiB exceeds typical OS TCP send buffer, proving peer drain
	mediaSustainedProgressDelay          = 150 * time.Millisecond
	mediaPreemptStartupGrace             = 200 * time.Millisecond
	mediaActiveDrainRecentWindow         = 2 * time.Second
	mediaActiveDrainMinBytesPerSec       = 32 << 10 // 32 KiB/s active download rate protected from Tier-3 preemption
	headerCacheStatus                    = "X-OvertCMS-Cache"
)

var errMediaStreamTooSlow = errors.New("delivery: media stream below minimum throughput")

type mediaStreamHandle struct {
	id           uint64
	ipKey        string
	broad24Key   string
	broad48Key   string
	broad32Key   string
	startedAtNS  int64
	lastProgress atomic.Int64
	writtenBytes atomic.Int64
	hasProgress  atomic.Bool
	evicted      atomic.Bool

	rcMu   sync.Mutex
	closed bool
	rc     *http.ResponseController
}

func (h *mediaStreamHandle) bindController(rc *http.ResponseController) {
	if h == nil {
		return
	}
	h.rcMu.Lock()
	defer h.rcMu.Unlock()
	if h.closed {
		return
	}
	h.rc = rc
	if h.evicted.Load() && rc != nil {
		_ = rc.SetWriteDeadline(time.Now().Add(-time.Second))
	}
}

func (h *mediaStreamHandle) markProgress() {
	if h != nil {
		h.hasProgress.Store(true)
		h.lastProgress.Store(time.Now().UnixNano())
	}
}

// markWrite records a successful chunk write. Only sustained progress (exceeding the initial
// kernel TCP send buffer or continuing past the initial startup window) promotes hasProgress,
// so a non-reading client whose first write merely filled the OS socket buffer remains eligible
// for fast zero-progress eviction.
func (h *mediaStreamHandle) markWrite(sustained bool, totalWritten int64) {
	if h == nil {
		return
	}
	if totalWritten > 0 {
		h.writtenBytes.Store(totalWritten)
	}
	if sustained {
		h.hasProgress.Store(true)
		h.lastProgress.Store(time.Now().UnixNano())
	}
}

func (h *mediaStreamHandle) close() {
	if h == nil {
		return
	}
	h.rcMu.Lock()
	h.closed = true
	h.rc = nil
	h.rcMu.Unlock()
}

func (h *mediaStreamHandle) abort() {
	if h == nil {
		return
	}
	h.evicted.Store(true)
	h.rcMu.Lock()
	defer h.rcMu.Unlock()
	if !h.closed && h.rc != nil {
		_ = h.rc.SetWriteDeadline(time.Now().Add(-time.Second))
	}
}

type mediaStreamLimiter struct {
	mu               sync.Mutex
	nextID           uint64
	active           map[string]int
	broad24          map[string]int
	broad48          map[string]int
	broad32          map[string]int
	handles          map[uint64]*mediaStreamHandle
	legacyByIP       map[string][]*mediaStreamHandle
	totalActive      int
	maxPerIP         int
	maxGlobal        int
	zeroEvictAfterNS int64
	evictAfterNS     int64
}

func newMediaStreamLimiter(maxPerIP int) *mediaStreamLimiter {
	return newMediaStreamLimiterWithGlobal(maxPerIP, defaultMaxMediaStreamsGlobal)
}

func newMediaStreamLimiterWithGlobal(maxPerIP, maxGlobal int) *mediaStreamLimiter {
	if maxPerIP <= 0 {
		maxPerIP = defaultMaxMediaStreamsPerIP
	}
	if maxGlobal <= 0 {
		maxGlobal = defaultMaxMediaStreamsGlobal
	}
	return &mediaStreamLimiter{
		active:           make(map[string]int),
		broad24:          make(map[string]int),
		broad48:          make(map[string]int),
		broad32:          make(map[string]int),
		handles:          make(map[uint64]*mediaStreamHandle),
		legacyByIP:       make(map[string][]*mediaStreamHandle),
		maxPerIP:         maxPerIP,
		maxGlobal:        maxGlobal,
		zeroEvictAfterNS: int64(mediaZeroProgressEvictThreshold),
		evictAfterNS:     int64(mediaStallEvictThreshold),
	}
}

func (l *mediaStreamLimiter) acquire(ipKey string) bool {
	h := l.acquireStream(ipKey)
	if h == nil {
		return false
	}
	l.mu.Lock()
	l.legacyByIP[h.ipKey] = append(l.legacyByIP[h.ipKey], h)
	l.mu.Unlock()
	return true
}

func (l *mediaStreamLimiter) release(ipKey string) {
	if ipKey == "" {
		ipKey = "unknown"
	}
	l.mu.Lock()
	list := l.legacyByIP[ipKey]
	var h *mediaStreamHandle
	if len(list) > 0 {
		h = list[len(list)-1]
		list = list[:len(list)-1]
		if len(list) == 0 {
			delete(l.legacyByIP, ipKey)
		} else {
			l.legacyByIP[ipKey] = list
		}
	}
	l.mu.Unlock()
	if h != nil {
		l.releaseStream(h)
	}
}

func (l *mediaStreamLimiter) acquireStream(ipKey string) *mediaStreamHandle {
	if ipKey == "" {
		ipKey = "unknown"
	}
	b24, b48, b32 := broadMediaStreamKeys(ipKey)
	nowNS := time.Now().UnixNano()

	l.mu.Lock()
	underLoad := l.maxGlobal >= 4 && l.totalActive >= l.maxGlobal/2

	effectivePerIP := l.maxPerIP
	if underLoad && effectivePerIP > defaultMaxMediaStreamsPerIPUnderLoad {
		effectivePerIP = defaultMaxMediaStreamsPerIPUnderLoad
	}
	if l.active[ipKey] >= effectivePerIP {
		l.mu.Unlock()
		return nil
	}

	// Fairness tier for IPv4 (/24): prevents an attacker controlling a /24 subnet from
	// saturating all global slots while leaving ample room for honest NAT/office users.
	if b24 != "" {
		max24 := l.maxGlobal / 4
		if max24 < l.maxPerIP {
			max24 = l.maxPerIP
		}
		if underLoad {
			max24 = max(defaultMaxMediaStreamsPerIPUnderLoad*2, l.maxGlobal/8)
		}
		if l.broad24[b24] >= max24 {
			l.mu.Unlock()
			return nil
		}
	}

	// Second & third fairness tiers for IPv6 (/48 and /32): one /48 (256 /56 buckets)
	// can never monopolize more than ~12.5% normal / ~6.25% under load of global capacity.
	if b48 != "" {
		max48 := l.maxGlobal / 8
		if max48 < l.maxPerIP {
			max48 = l.maxPerIP
		}
		if underLoad {
			max48 = max(defaultMaxMediaStreamsPerIPUnderLoad*2, l.maxGlobal/16)
		}
		if l.broad48[b48] >= max48 {
			l.mu.Unlock()
			return nil
		}
	}
	if b32 != "" {
		max32 := l.maxGlobal / 4
		if max32 < l.maxPerIP*2 {
			max32 = l.maxPerIP * 2
		}
		if underLoad {
			max32 = max(defaultMaxMediaStreamsPerIPUnderLoad*4, l.maxGlobal/8)
		}
		if l.broad32[b32] >= max32 {
			l.mu.Unlock()
			return nil
		}
	}

	var victim *mediaStreamHandle
	if l.totalActive >= l.maxGlobal {
		// Bucket-fair stalled-stream eviction:
		//   1. Prefer streams that have NEVER made progress (zero-read slowloris dials)
		//      past zeroEvictAfterNS (500ms) from the heaviest bucket first.
		//   2. Only if no zero-progress victim exists, evict a stream with progress that
		//      has been stalled past evictAfterNS (4s), again preferring the heaviest
		//      bucket so honest pausing video/audio players are protected from churn attacks.
		bucketWeight := func(cand *mediaStreamHandle) int {
			w := l.active[cand.ipKey]
			if cand.broad24Key != "" && l.broad24[cand.broad24Key] > w {
				w = l.broad24[cand.broad24Key]
			}
			if cand.broad48Key != "" && l.broad48[cand.broad48Key] > w {
				w = l.broad48[cand.broad48Key]
			}
			if cand.broad32Key != "" && l.broad32[cand.broad32Key] > w {
				w = l.broad32[cand.broad32Key]
			}
			return w
		}
		pickVictim := func(requireZeroProgress bool, cutoff int64) *mediaStreamHandle {
			var best *mediaStreamHandle
			var bestWeight int
			var bestLP int64
			for _, cand := range l.handles {
				if requireZeroProgress && cand.hasProgress.Load() {
					continue
				}
				lp := cand.lastProgress.Load()
				if lp > cutoff {
					continue
				}
				w := bucketWeight(cand)
				if best == nil || w > bestWeight || (w == bestWeight && lp < bestLP) {
					best = cand
					bestWeight = w
					bestLP = lp
				}
			}
			return best
		}
		victim = pickVictim(true, nowNS-l.zeroEvictAfterNS)
		if victim == nil {
			victim = pickVictim(false, nowNS-l.evictAfterNS)
		}
		if victim == nil {
			// Tier 3 (max-min bucket-fair preemption regardless of age):
			// If a spread-out attacker keeps re-dialing so every slot stays younger than
			// evictAfterNS, allow a lighter incoming bucket to preempt from any strictly
			// heavier bucket (weight > reqWeight + 1). Prefer non-draining streams first,
			// then newest streams so churn attackers lose their freshly dialed slots while
			// single-stream honest pausing players (weight == 1) are never touched.
			reqWeight := l.active[ipKey]
			if b24 != "" && l.broad24[b24] > reqWeight {
				reqWeight = l.broad24[b24]
			}
			if b48 != "" && l.broad48[b48] > reqWeight {
				reqWeight = l.broad48[b48]
			}
			if b32 != "" && l.broad32[b32] > reqWeight {
				reqWeight = l.broad32[b32]
			}
			var best *mediaStreamHandle
			var bestWeight int
			var bestHasProg bool
			var bestStarted int64
			for _, cand := range l.handles {
				w := bucketWeight(cand)
				if w <= reqWeight+1 {
					continue
				}
				ageNS := nowNS - cand.startedAtNS
				hp := cand.hasProgress.Load()
				// Never preempt an actively-draining honest download (proven sustained drain,
				// recent progress within 2s, and throughput >= 32 KiB/s once past 1s) when
				// its owning bucket is within the per-IP load cap (<= 8). Heavier /24, /48,
				// and /32 buckets remain preemptable to prevent distributed slot hoarding.
				if hp && w <= defaultMaxMediaStreamsPerIPUnderLoad {
					idleNS := nowNS - cand.lastProgress.Load()
					if idleNS < int64(mediaActiveDrainRecentWindow) {
						wb := cand.writtenBytes.Load()
						if wb == 0 || ageNS < int64(time.Second) || wb*int64(time.Second) >= mediaActiveDrainMinBytesPerSec*ageNS {
							continue
						}
					}
				} else if !hp && w <= defaultMaxMediaStreamsPerIPUnderLoad && ageNS < int64(mediaPreemptStartupGrace) {
					// Give normal per-IP/CGNAT buckets (w <= 8) a brief 200ms startup grace
					// to cross the 150ms sustained-drain check before Tier 3 can preempt them.
					continue
				}
				better := best == nil ||
					w > bestWeight ||
					(w == bestWeight && !hp && bestHasProg) ||
					(w == bestWeight && hp == bestHasProg && cand.startedAtNS > bestStarted)
				if better {
					best = cand
					bestWeight = w
					bestHasProg = hp
					bestStarted = cand.startedAtNS
				}
			}
			victim = best
		}
		if victim == nil {
			l.mu.Unlock()
			return nil
		}
		l.removeHandleLocked(victim)
	}

	l.nextID++
	h := &mediaStreamHandle{
		id:          l.nextID,
		ipKey:       ipKey,
		broad24Key:  b24,
		broad48Key:  b48,
		broad32Key:  b32,
		startedAtNS: nowNS,
	}
	h.lastProgress.Store(nowNS)
	l.handles[h.id] = h
	l.active[ipKey]++
	if b24 != "" {
		l.broad24[b24]++
	}
	if b48 != "" {
		l.broad48[b48]++
	}
	if b32 != "" {
		l.broad32[b32]++
	}
	l.totalActive++
	l.mu.Unlock()

	if victim != nil {
		victim.abort()
	}
	return h
}

func (l *mediaStreamLimiter) removeHandleLocked(h *mediaStreamHandle) {
	if h == nil {
		return
	}
	if _, exists := l.handles[h.id]; !exists {
		return
	}
	delete(l.handles, h.id)
	if cur := l.active[h.ipKey]; cur <= 1 {
		delete(l.active, h.ipKey)
	} else {
		l.active[h.ipKey] = cur - 1
	}
	if h.broad24Key != "" {
		if cur := l.broad24[h.broad24Key]; cur <= 1 {
			delete(l.broad24, h.broad24Key)
		} else {
			l.broad24[h.broad24Key] = cur - 1
		}
	}
	if h.broad48Key != "" {
		if cur := l.broad48[h.broad48Key]; cur <= 1 {
			delete(l.broad48, h.broad48Key)
		} else {
			l.broad48[h.broad48Key] = cur - 1
		}
	}
	if h.broad32Key != "" {
		if cur := l.broad32[h.broad32Key]; cur <= 1 {
			delete(l.broad32, h.broad32Key)
		} else {
			l.broad32[h.broad32Key] = cur - 1
		}
	}
	if l.totalActive > 0 {
		l.totalActive--
	}
}

func (l *mediaStreamLimiter) releaseStream(h *mediaStreamHandle) {
	if h == nil {
		return
	}
	h.close()
	l.mu.Lock()
	l.removeHandleLocked(h)
	l.mu.Unlock()
}

func (l *mediaStreamLimiter) chunkWriteTimeout() time.Duration {
	l.mu.Lock()
	underPressure := l.maxGlobal >= 4 && l.totalActive >= (l.maxGlobal*3)/4
	l.mu.Unlock()
	if underPressure {
		return mediaChunkWriteTimeoutPressure
	}
	return mediaChunkWriteTimeout
}

func broadMediaStreamKeys(ipKey string) (prefix24, prefix48, prefix32 string) {
	if pfx, err := netip.ParsePrefix(ipKey); err == nil && pfx.Addr().Is6() {
		addr := pfx.Addr()
		return "", netip.PrefixFrom(addr, 48).Masked().String(), netip.PrefixFrom(addr, 32).Masked().String()
	}
	if addr, err := netip.ParseAddr(ipKey); err == nil {
		addr = addr.Unmap()
		if addr.Is6() {
			return "", netip.PrefixFrom(addr, 48).Masked().String(), netip.PrefixFrom(addr, 32).Masked().String()
		}
		if addr.Is4() {
			return netip.PrefixFrom(addr, 24).Masked().String(), "", ""
		}
	}
	return "", "", ""
}

func normalizeMediaStreamIP(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		s = ap.Addr().Unmap().String()
	} else if host, _, err := net.SplitHostPort(s); err == nil {
		s = strings.TrimSpace(host)
	}
	s = strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	if addr, err := netip.ParseAddr(s); err == nil {
		addr = addr.Unmap()
		if addr.Is6() {
			// Group IPv6 at /56 for media stream limiting so a single /60 allocation
			// shares one bucket and cannot multiply capacity across /64 subnets.
			return netip.PrefixFrom(addr, 56).Masked().String()
		}
		return addr.String()
	}
	return ratelimit.NormalizeIPKey(s)
}

func mediaStreamClientIPKey(r *http.Request, engine *core.Engine) string {
	if ipKey := normalizeMediaStreamIP(httpx.ClientIPForConfig(r, engine.Config())); ipKey != "" {
		return ipKey
	}
	if ipKey := normalizeMediaStreamIP(r.RemoteAddr); ipKey != "" {
		return ipKey
	}
	return strings.TrimSpace(r.RemoteAddr)
}

type chunkDeadlineWriter struct {
	http.ResponseWriter
	rc             *http.ResponseController
	timeout        time.Duration
	timeoutFn      func() time.Duration
	handle         *mediaStreamHandle
	startedAt      time.Time
	written        int64
	grace          time.Duration
	minBytesPerSec int64
}

func newChunkDeadlineWriter(w http.ResponseWriter, timeout time.Duration) *chunkDeadlineWriter {
	return newTrackedChunkDeadlineWriter(w, func() time.Duration {
		if timeout > 0 {
			return timeout
		}
		return mediaChunkWriteTimeout
	}, nil)
}

func newTrackedChunkDeadlineWriter(w http.ResponseWriter, timeoutFn func() time.Duration, handle *mediaStreamHandle) *chunkDeadlineWriter {
	rc := http.NewResponseController(w)
	if handle != nil {
		handle.bindController(rc)
	}
	return &chunkDeadlineWriter{
		ResponseWriter: w,
		rc:             rc,
		timeout:        mediaChunkWriteTimeout,
		timeoutFn:      timeoutFn,
		handle:         handle,
		startedAt:      time.Now(),
		grace:          mediaMinThroughputGrace,
		minBytesPerSec: mediaMinBytesPerSec,
	}
}

func (cw *chunkDeadlineWriter) Write(p []byte) (int, error) {
	if cw.handle != nil && cw.handle.evicted.Load() {
		return 0, errMediaStreamTooSlow
	}
	if cw.minBytesPerSec > 0 && cw.grace > 0 {
		if elapsed := time.Since(cw.startedAt); elapsed >= cw.grace {
			if cw.written*int64(time.Second) < cw.minBytesPerSec*int64(elapsed) {
				return 0, errMediaStreamTooSlow
			}
		}
	}
	timeout := cw.timeout
	if cw.timeoutFn != nil {
		if d := cw.timeoutFn(); d > 0 {
			timeout = d
		}
	}
	_ = cw.rc.SetWriteDeadline(time.Now().Add(timeout))
	n, err := cw.ResponseWriter.Write(p)
	cw.written += int64(n)
	if n > 0 && err == nil {
		sustained := cw.written > mediaSustainedProgressBytes || time.Since(cw.startedAt) >= mediaSustainedProgressDelay
		cw.handle.markWrite(sustained, cw.written)
	}
	if err == nil && cw.minBytesPerSec > 0 && cw.grace > 0 {
		if elapsed := time.Since(cw.startedAt); elapsed >= cw.grace {
			if cw.written*int64(time.Second) < cw.minBytesPerSec*int64(elapsed) {
				return n, errMediaStreamTooSlow
			}
		}
	}
	return n, err
}

func (cw *chunkDeadlineWriter) Unwrap() http.ResponseWriter {
	return cw.ResponseWriter
}

type cacheQuerySpec struct {
	allowedKeys  map[string]struct{}
	allowFilters bool
}

var (
	noQueryCacheSpec = cacheQuerySpec{}

	entryQueryCacheSpec = cacheQuerySpec{
		allowedKeys: map[string]struct{}{
			"locale":  {},
			"fields":  {},
			"expand":  {},
			"depth":   {},
			"include": {},
		},
	}

	collectionQueryCacheSpec = cacheQuerySpec{
		allowedKeys: map[string]struct{}{
			"locale":  {},
			"fields":  {},
			"expand":  {},
			"depth":   {},
			"include": {},
			"sort":    {},
			"limit":   {},
			"cursor":  {},
			"parent":  {},
			"tree":    {},
		},
		allowFilters: true,
	}
)

// PublicSite is the read-only public projection of a Site exposed on the Delivery Plane.
// Internal IDs, AI instructions, and operational flags are deliberately excluded.
type PublicSite struct {
	Slug          string   `json:"slug"`
	Name          string   `json:"name"`
	BaseURL       string   `json:"baseUrl"`
	DefaultLocale string   `json:"defaultLocale"`
	Locales       []string `json:"locales"`
}

// NewRouter builds a standalone Delivery Plane router.
func NewRouter(engine *core.Engine, logger *slog.Logger) chi.Router {
	r := httpx.NewBaseRouterWithConfig("delivery", engine.Config(), logger)
	httpx.RegisterHealthRoutes(r, engine)
	RegisterRoutes(r, engine)
	return r
}

// deliverySiteVaryMiddleware ensures every Delivery response declares Vary: X-OvertCMS-Site
// so shared CDNs/proxies never serve one site's cached response for a different site header.
func deliverySiteVaryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addVaryHeader(w, httpx.HeaderSiteSlug)
		next.ServeHTTP(w, r)
	})
}

// RegisterRoutes mounts strictly read-only Delivery Plane routes onto r.
func RegisterRoutes(r chi.Router, engine *core.Engine) {
	r.Group(func(dr chi.Router) {
		dr.Use(deliverySiteVaryMiddleware)
		dr.Use(httpx.RequestTimeout(httpx.DefaultDeliveryTimeout))
		dr.Use(httpx.OptionalDeliveryAPIKey(engine))
		// OpenAPI 3.1 description of this plane (same access rules as the rest of Delivery).
		dr.Get("/delivery/v1/openapi.json", openapi.Handler(openapi.Delivery))
		registerDeliveryRoutes(dr, engine)
	})
	// Media streaming runs without the 15s Delivery request timeout so large downloads
	// are never severed mid-body; per-chunk write deadlines guard against stalled clients.
	r.Group(func(mr chi.Router) {
		mr.Use(deliverySiteVaryMiddleware)
		mr.Use(httpx.OptionalDeliveryAPIKey(engine))
		registerDeliveryMediaRoutes(mr, engine)
	})
	// Headless Form discovery & public submission ingestion (per-form CORS + rate-limiting).
	registerDeliveryFormRoutes(r, engine)
}

func authorizeDeliveryDraftPreview(r *http.Request, engine *core.Engine, siteSlug, postType string, q url.Values) (bool, func(string) bool, error) {
	want := strings.EqualFold(strings.TrimSpace(r.Header.Get("X-OvertCMS-Preview")), "draft") ||
		strings.EqualFold(strings.TrimSpace(q.Get("preview")), "draft")
	if !want {
		return false, nil, nil
	}
	key := httpx.APIKeyFromContext(r.Context())
	if key == nil {
		authHeader := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
			token := strings.TrimSpace(authHeader[7:])
			if token != "" {
				authenticated, err := engine.AuthenticateAPIKey(r.Context(), token, httpx.ClientIP(r))
				if err != nil {
					return false, nil, err
				}
				key = authenticated
			}
		}
	}
	if key == nil {
		return false, nil, domain.ErrUnauthorizedCode("draft_preview_auth_required", "draft preview requires a valid site API key with entries:read scope")
	}
	site, err := engine.GetSite(r.Context(), siteSlug)
	if err != nil {
		return false, nil, err
	}
	if key.SiteID != site.ID {
		return false, nil, domain.ErrForbidden("site_mismatch", "API key is not authorized for this site")
	}
	if key.Preset == auth.PresetPublicRead || !auth.APIKeyHasScope(key.Preset, key.Scopes, auth.ScopeEntriesRead) {
		return false, nil, domain.ErrForbidden("insufficient_scope", "API key lacks required draft preview permission (entries:read on a non-public_read key)")
	}
	if !auth.APIKeyAllowsPostType(key.AllowedPostTypes, postType, "read") {
		return false, nil, domain.ErrForbidden("post_type_not_allowed", "API key is not authorized to read this post type")
	}
	if _, err := engine.CheckAPIKeyRateLimit(r.Context(), key); err != nil {
		return false, nil, err
	}
	var allowedFn func(string) bool
	if len(key.AllowedPostTypes) > 0 {
		allowed := key.AllowedPostTypes
		allowedFn = func(pt string) bool {
			return auth.APIKeyAllowsPostType(allowed, pt, "read")
		}
	}
	return true, allowedFn, nil
}

func writeDeliveryDraftJSON(w http.ResponseWriter, payload any) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-OvertCMS-Preview", "draft")
	addVaryHeader(w, "Authorization")
	addVaryHeader(w, "X-OvertCMS-Preview")
	httpx.WriteJSON(w, http.StatusOK, payload)
}

func deliveryAllowedPostTypes(r *http.Request, engine *core.Engine) func(string) bool {
	if !engine.Config().DeliveryRequireAPIKey {
		return nil
	}
	key := httpx.APIKeyFromContext(r.Context())
	if key == nil || len(key.AllowedPostTypes) == 0 {
		return nil
	}
	allowed := key.AllowedPostTypes
	return func(postType string) bool {
		return auth.APIKeyAllowsPostType(allowed, postType, "read")
	}
}

func deliveryScopeCacheSuffix(r *http.Request, requireAuth bool) string {
	if !requireAuth {
		return ""
	}
	key := httpx.APIKeyFromContext(r.Context())
	if key == nil || len(key.AllowedPostTypes) == 0 {
		return ""
	}
	parts := make([]string, 0, len(key.AllowedPostTypes))
	for pt, level := range key.AllowedPostTypes {
		parts = append(parts, pt+"="+level)
	}
	sort.Strings(parts)
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return "|scope=" + hex.EncodeToString(sum[:])
}

type queryKV struct {
	key string
	val string
}

func parseDeliveryQueryStrict(r *http.Request) (url.Values, error) {
	if r.URL.RawQuery == "" {
		return nil, nil
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, domain.ErrBadRequest("invalid_query", "malformed or excessive query parameters")
	}
	return q, nil
}

// cacheKeyForRequest builds a canonical L2 cache key strictly from siteSlug, URL path, route-specific
// allowlisted query parameters parsed via url.ParseQuery (matching handler semantics identically and
// rejecting malformed or >10,000-parameter queries), and a deterministic API-key post-type scope hash
// when DeliveryRequireAPIKey=true.
func cacheKeyForRequest(siteSlug string, r *http.Request, spec cacheQuerySpec, requireAuth bool) (string, error) {
	scopeSuffix := deliveryScopeCacheSuffix(r, requireAuth)
	rawQuery := r.URL.RawQuery
	if rawQuery == "" {
		return siteSlug + "|" + r.URL.Path + scopeSuffix, nil
	}
	q, err := parseDeliveryQueryStrict(r)
	if err != nil {
		return "", err
	}
	if len(spec.allowedKeys) == 0 && !spec.allowFilters {
		return siteSlug + "|" + r.URL.Path + scopeSuffix, nil
	}

	var stackPairs [8]queryKV
	pairs := stackPairs[:0]
	for k, vals := range q {
		_, allowed := spec.allowedKeys[k]
		if !allowed && (!spec.allowFilters || !strings.HasPrefix(k, "filter[") || !strings.HasSuffix(k, "]")) {
			continue
		}
		v := ""
		if len(vals) > 0 {
			v = vals[0]
		}
		pairs = append(pairs, queryKV{key: k, val: v})
	}
	if len(pairs) == 0 {
		return siteSlug + "|" + r.URL.Path + scopeSuffix, nil
	}
	if len(pairs) > 1 {
		slices.SortFunc(pairs, func(a, b queryKV) int {
			return strings.Compare(a.key, b.key)
		})
	}
	var sb strings.Builder
	sb.Grow(len(siteSlug) + 1 + len(r.URL.Path) + 1 + len(rawQuery) + len(scopeSuffix))
	sb.WriteString(siteSlug)
	sb.WriteByte('|')
	sb.WriteString(r.URL.Path)
	sb.WriteByte('?')
	for i, p := range pairs {
		if i > 0 {
			sb.WriteByte('&')
		}
		sb.WriteString(url.QueryEscape(p.key))
		sb.WriteByte('=')
		sb.WriteString(url.QueryEscape(p.val))
	}
	sb.WriteString(scopeSuffix)
	return sb.String(), nil
}

func addVaryHeader(w http.ResponseWriter, token string) {
	token = strings.TrimSpace(token)
	if token == "" {
		return
	}
	existing := w.Header().Values("Vary")
	for _, hdr := range existing {
		for _, part := range strings.Split(hdr, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return
			}
		}
	}
	if cur := w.Header().Get("Vary"); cur != "" {
		w.Header().Set("Vary", cur+", "+token)
		return
	}
	w.Header().Set("Vary", token)
}

func parseDeliveryDepth(q url.Values) (int, error) {
	raw := strings.TrimSpace(q.Get("depth"))
	if raw == "" {
		return 0, nil
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil || parsed < 0 {
		return 0, domain.ErrBadRequest("invalid_depth", "depth must be a non-negative integer")
	}
	return parsed, nil
}

func sanitizeAttachmentFilename(raw, fallback string) string {
	base := path.Base(strings.ReplaceAll(strings.TrimSpace(raw), `\`, "/"))
	var sb strings.Builder
	for i := 0; i < len(base); i++ {
		c := base[i]
		if c < 0x20 || c == 0x7f || c == '"' || c == '\\' || c == ';' || c == '/' {
			continue
		}
		sb.WriteByte(c)
	}
	clean := strings.TrimSpace(sb.String())
	if clean == "" || clean == "." || clean == ".." {
		return fallback
	}
	return clean
}

func shouldForceAttachment(asset *domain.MediaAsset) bool {
	if asset == nil {
		return false
	}
	if asset.Kind == domain.MediaKindDocument {
		return true
	}
	switch asset.Kind {
	case domain.MediaKindImage, domain.MediaKindAudio, domain.MediaKindVideo:
	default:
		return true
	}
	mt := strings.ToLower(strings.TrimSpace(asset.MIMEType))
	return mt == "application/pdf" || strings.HasPrefix(mt, "text/")
}

func serveCachedJSON(
	w http.ResponseWriter,
	r *http.Request,
	engine *core.Engine,
	siteSlug string,
	spec cacheQuerySpec,
	baselineTags []string,
	varyPreview bool,
	compute func() (payload any, etag string, surrogateKeys []string, err error),
) {
	// Strictly bypass L2 cache only on preview-capable routes (entry/singleton) when a
	// plausible preview token ("pv_...") is supplied, so random X-Preview-Token headers
	// cannot force cache misses on collection/site/sitemap routes or DoS L2 cache.
	rawPreviewTok := strings.TrimSpace(r.Header.Get(httpx.HeaderPreviewToken))
	isPreviewReq := varyPreview && strings.HasPrefix(rawPreviewTok, "pv_")
	requireAuth := engine.Config().DeliveryRequireAPIKey
	dc := engine.DeliveryCache()
	key, keyErr := cacheKeyForRequest(siteSlug, r, spec, requireAuth)
	if keyErr != nil {
		httpx.WriteError(w, keyErr)
		return
	}

	applyDeliveryHeaders := func(surrogateKeys []string) {
		if varyPreview {
			addVaryHeader(w, httpx.HeaderPreviewToken)
		}
		if requireAuth {
			w.Header().Set("Cache-Control", privateCacheControl)
			addVaryHeader(w, "Authorization")
			// Suppress Surrogate-Key on private API-key-protected delivery responses to prevent public CDN caching.
			return
		}
		w.Header().Set("Cache-Control", publicCacheControl)
		if len(surrogateKeys) > 0 {
			w.Header().Set(httpx.HeaderSurrogateKey, strings.Join(surrogateKeys, " "))
		}
	}

	if !isPreviewReq && dc != nil {
		var (
			cached *cache.CachedResponse
			hit    bool
		)
		if roc, ok := dc.(cache.ReadOnlyDeliveryCache); ok {
			cached, hit = roc.GetReadOnly(r.Context(), key)
		} else {
			cached, hit = dc.Get(r.Context(), key)
		}
		if hit {
			engine.RecordCacheEvent("hit")
			w.Header().Set(headerCacheStatus, "HIT")
			applyDeliveryHeaders(cached.SurrogateKeys)
			if cached.ETag != "" {
				w.Header().Set("ETag", cached.ETag)
				if httpx.IfNoneMatchMatches(r.Header.Get("If-None-Match"), cached.ETag) {
					w.WriteHeader(http.StatusNotModified)
					return
				}
			}
			ct := cached.ContentType
			if ct == "" {
				ct = "application/json; charset=utf-8"
			}
			w.Header().Set("Content-Type", ct)
			w.WriteHeader(cached.Status)
			_, _ = w.Write(cached.Body) //nolint:gosec // cached non-HTML delivery response with explicit Content-Type and nosniff
			return
		}
		engine.RecordCacheEvent("miss")
	}

	var (
		versionedCache cache.VersionedDeliveryCache
		tagVersions    map[string]int64
	)
	if !isPreviewReq && dc != nil {
		if vc, ok := dc.(cache.VersionedDeliveryCache); ok {
			versionedCache = vc
			tagVersions = vc.SnapshotTagVersions(r.Context(), baselineTags)
		}
	}

	payload, etag, surrogateKeys, err := compute()
	if err != nil {
		httpx.WriteError(w, err)
		return
	}

	body, err := json.Marshal(payload)
	if err != nil {
		httpx.WriteError(w, domain.ErrInternal("failed to encode delivery response", err))
		return
	}

	if etag == "" {
		sum := sha256.Sum256(body)
		etag = `"sha256:` + hex.EncodeToString(sum[:]) + `"`
	}

	if !isPreviewReq && dc != nil {
		cc := publicCacheControl
		if requireAuth {
			cc = privateCacheControl
		}
		cachedResp := cache.CachedResponse{
			Status:        http.StatusOK,
			ContentType:   "application/json; charset=utf-8",
			ETag:          etag,
			SurrogateKeys: surrogateKeys,
			CacheControl:  cc,
			Body:          body,
		}
		if versionedCache != nil {
			if setErr := versionedCache.SetWithTagVersions(r.Context(), key, cachedResp, deliveryCacheTTL, tagVersions); setErr != nil {
				engine.RecordCacheEvent("error")
			} else {
				engine.RecordCacheEvent("set")
			}
		} else {
			dc.Set(r.Context(), key, cachedResp, deliveryCacheTTL)
			engine.RecordCacheEvent("set")
		}
		w.Header().Set(headerCacheStatus, "MISS")
	}

	applyDeliveryHeaders(surrogateKeys)
	w.Header().Set("ETag", etag)
	if httpx.IfNoneMatchMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func serveCachedText(
	w http.ResponseWriter,
	r *http.Request,
	engine *core.Engine,
	siteSlug string,
	contentType string,
	spec cacheQuerySpec,
	baselineTags []string,
	compute func() (text string, etag string, surrogateKeys []string, err error),
) {
	requireAuth := engine.Config().DeliveryRequireAPIKey
	dc := engine.DeliveryCache()
	key, keyErr := cacheKeyForRequest(siteSlug, r, spec, requireAuth)
	if keyErr != nil {
		httpx.WriteError(w, keyErr)
		return
	}

	applyDeliveryHeaders := func(surrogateKeys []string) {
		if requireAuth {
			w.Header().Set("Cache-Control", privateCacheControl)
			addVaryHeader(w, "Authorization")
			return
		}
		w.Header().Set("Cache-Control", publicCacheControl)
		if len(surrogateKeys) > 0 {
			w.Header().Set(httpx.HeaderSurrogateKey, strings.Join(surrogateKeys, " "))
		}
	}

	if dc != nil {
		if cached, hit := dc.Get(r.Context(), key); hit {
			engine.RecordCacheEvent("hit")
			w.Header().Set(headerCacheStatus, "HIT")
			applyDeliveryHeaders(cached.SurrogateKeys)
			if cached.ETag != "" {
				w.Header().Set("ETag", cached.ETag)
				if httpx.IfNoneMatchMatches(r.Header.Get("If-None-Match"), cached.ETag) {
					w.WriteHeader(http.StatusNotModified)
					return
				}
			}
			ct := cached.ContentType
			if ct == "" {
				ct = contentType
			}
			w.Header().Set("Content-Type", ct)
			w.WriteHeader(cached.Status)
			_, _ = w.Write(cached.Body) //nolint:gosec // cached non-HTML delivery response with explicit Content-Type and nosniff
			return
		}
		engine.RecordCacheEvent("miss")
	}

	var (
		versionedCache cache.VersionedDeliveryCache
		tagVersions    map[string]int64
	)
	if dc != nil {
		if vc, ok := dc.(cache.VersionedDeliveryCache); ok {
			versionedCache = vc
			tagVersions = vc.SnapshotTagVersions(r.Context(), baselineTags)
		}
	}

	text, etag, surrogateKeys, err := compute()
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	body := []byte(text)
	if etag == "" {
		sum := sha256.Sum256(body)
		etag = `"sha256:` + hex.EncodeToString(sum[:]) + `"`
	}

	if dc != nil {
		cc := publicCacheControl
		if requireAuth {
			cc = privateCacheControl
		}
		cachedResp := cache.CachedResponse{
			Status:        http.StatusOK,
			ContentType:   contentType,
			ETag:          etag,
			SurrogateKeys: surrogateKeys,
			CacheControl:  cc,
			Body:          body,
		}
		if versionedCache != nil {
			if setErr := versionedCache.SetWithTagVersions(r.Context(), key, cachedResp, deliveryCacheTTL, tagVersions); setErr != nil {
				engine.RecordCacheEvent("error")
			} else {
				engine.RecordCacheEvent("set")
			}
		} else {
			dc.Set(r.Context(), key, cachedResp, deliveryCacheTTL)
			engine.RecordCacheEvent("set")
		}
		w.Header().Set(headerCacheStatus, "MISS")
	}

	applyDeliveryHeaders(surrogateKeys)
	w.Header().Set("ETag", etag)
	if httpx.IfNoneMatchMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func registerDeliveryRoutes(r chi.Router, engine *core.Engine) {
	r.Get("/delivery/v1/site", func(w http.ResponseWriter, r *http.Request) {
		siteSlug := httpx.ResolveSiteSlug(r, engine)
		serveCachedJSON(w, r, engine, siteSlug, noQueryCacheSpec, []string{"site:" + siteSlug}, false, func() (any, string, []string, error) {
			site, err := engine.GetSite(r.Context(), siteSlug)
			if err != nil {
				return nil, "", nil, err
			}
			locales := make([]string, len(site.Locales))
			copy(locales, site.Locales)

			return PublicSite{
				Slug:          site.Slug,
				Name:          site.Name,
				BaseURL:       site.BaseURL,
				DefaultLocale: site.DefaultLocale,
				Locales:       locales,
			}, "", []string{"site:" + site.Slug}, nil
		})
	})

	r.Get("/delivery/v1/redirects", func(w http.ResponseWriter, r *http.Request) {
		siteSlug := httpx.ResolveSiteSlug(r, engine)
		serveCachedJSON(w, r, engine, siteSlug, noQueryCacheSpec, []string{"site:" + siteSlug, "redirects"}, false, func() (any, string, []string, error) {
			redirects, err := engine.ListRedirects(r.Context(), siteSlug)
			if err != nil {
				return nil, "", nil, err
			}
			payload := map[string]any{"redirects": redirects}
			return payload, computePayloadETag(payload), []string{"site:" + siteSlug, "redirects"}, nil
		})
	})

	r.Get("/delivery/v1/sitemap.json", func(w http.ResponseWriter, r *http.Request) {
		siteSlug := httpx.ResolveSiteSlug(r, engine)
		allowedPostTypes := deliveryAllowedPostTypes(r, engine)
		serveCachedJSON(w, r, engine, siteSlug, noQueryCacheSpec, []string{"site:" + siteSlug, "sitemap"}, false, func() (any, string, []string, error) {
			items, etag, err := engine.GetDeliverySitemapWithInput(r.Context(), siteSlug, core.GetDeliverySitemapInput{
				AllowedPostTypes: allowedPostTypes,
			})
			if err != nil {
				return nil, "", nil, err
			}
			return map[string]any{"items": items}, etag, []string{"site:" + siteSlug, "sitemap"}, nil
		})
	})

	// --- Technical SEO & AEO (AI Visibility) Artifacts ---
	handleRobotsTxt := func(w http.ResponseWriter, r *http.Request) {
		siteSlug := httpx.ResolveSiteSlug(r, engine)
		tags := []string{"site:" + siteSlug, "robots", "visibility"}
		serveCachedText(w, r, engine, siteSlug, "text/plain; charset=utf-8", noQueryCacheSpec, tags, func() (string, string, []string, error) {
			text, etag, err := engine.RenderRobotsTxt(r.Context(), siteSlug)
			return text, etag, tags, err
		})
	}
	r.Get("/robots.txt", handleRobotsTxt)
	r.Get("/delivery/v1/robots.txt", handleRobotsTxt)

	handleSitemapXML := func(w http.ResponseWriter, r *http.Request) {
		siteSlug := httpx.ResolveSiteSlug(r, engine)
		allowedPostTypes := deliveryAllowedPostTypes(r, engine)
		tags := []string{"site:" + siteSlug, "sitemap", "visibility"}
		serveCachedText(w, r, engine, siteSlug, "application/xml; charset=utf-8", noQueryCacheSpec, tags, func() (string, string, []string, error) {
			text, etag, err := engine.RenderSitemapXML(r.Context(), siteSlug, allowedPostTypes)
			return text, etag, tags, err
		})
	}
	r.Get("/sitemap.xml", handleSitemapXML)
	r.Get("/delivery/v1/sitemap.xml", handleSitemapXML)

	handleRSSXML := func(w http.ResponseWriter, r *http.Request) {
		siteSlug := httpx.ResolveSiteSlug(r, engine)
		allowedPostTypes := deliveryAllowedPostTypes(r, engine)
		tags := []string{"site:" + siteSlug, "rss", "visibility"}
		serveCachedText(w, r, engine, siteSlug, "application/rss+xml; charset=utf-8", noQueryCacheSpec, tags, func() (string, string, []string, error) {
			text, etag, err := engine.RenderRSSXML(r.Context(), siteSlug, "", allowedPostTypes)
			return text, etag, tags, err
		})
	}
	r.Get("/rss.xml", handleRSSXML)
	r.Get("/delivery/v1/rss.xml", handleRSSXML)

	r.Get("/delivery/v1/{postType}/rss.xml", func(w http.ResponseWriter, r *http.Request) {
		siteSlug := httpx.ResolveSiteSlug(r, engine)
		postType := chi.URLParam(r, "postType")
		if err := httpx.CheckAgentPostType(r, postType, "read"); err != nil {
			httpx.WriteError(w, err)
			return
		}
		allowedPostTypes := deliveryAllowedPostTypes(r, engine)
		tags := []string{"site:" + siteSlug, "type:" + postType, "rss", "visibility"}
		serveCachedText(w, r, engine, siteSlug, "application/rss+xml; charset=utf-8", noQueryCacheSpec, tags, func() (string, string, []string, error) {
			text, etag, err := engine.RenderRSSXML(r.Context(), siteSlug, postType, allowedPostTypes)
			return text, etag, tags, err
		})
	})

	r.Get("/delivery/v1/llms.txt", func(w http.ResponseWriter, r *http.Request) {
		siteSlug := httpx.ResolveSiteSlug(r, engine)
		allowedPostTypes := deliveryAllowedPostTypes(r, engine)
		tags := []string{"site:" + siteSlug, "llms", "visibility"}
		serveCachedText(w, r, engine, siteSlug, "text/markdown; charset=utf-8", noQueryCacheSpec, tags, func() (string, string, []string, error) {
			text, etag, err := engine.RenderPublicLLMsTxt(r.Context(), siteSlug, allowedPostTypes)
			return text, etag, tags, err
		})
	})

	handleLLMsFullTxt := func(w http.ResponseWriter, r *http.Request) {
		siteSlug := httpx.ResolveSiteSlug(r, engine)
		allowedPostTypes := deliveryAllowedPostTypes(r, engine)
		tags := []string{"site:" + siteSlug, "llms", "visibility"}
		serveCachedText(w, r, engine, siteSlug, "text/markdown; charset=utf-8", noQueryCacheSpec, tags, func() (string, string, []string, error) {
			text, etag, err := engine.RenderLLMsFullTxt(r.Context(), siteSlug, allowedPostTypes)
			return text, etag, tags, err
		})
	}
	r.Get("/llms-full.txt", handleLLMsFullTxt)
	r.Get("/delivery/v1/llms-full.txt", handleLLMsFullTxt)

	r.Get("/delivery/v1/visibility", func(w http.ResponseWriter, r *http.Request) {
		siteSlug := httpx.ResolveSiteSlug(r, engine)
		tags := []string{"site:" + siteSlug, "visibility"}
		serveCachedJSON(w, r, engine, siteSlug, noQueryCacheSpec, tags, false, func() (any, string, []string, error) {
			payload, etag, err := engine.GetPublicVisibility(r.Context(), siteSlug)
			if err != nil {
				return nil, "", nil, err
			}
			return payload, etag, tags, nil
		})
	})

	r.Get("/delivery/v1/singletons/{slug}", func(w http.ResponseWriter, r *http.Request) {
		siteSlug := httpx.ResolveSiteSlug(r, engine)
		slug := chi.URLParam(r, "slug")
		if err := httpx.CheckAgentPostType(r, slug, "read"); err != nil {
			httpx.WriteError(w, err)
			return
		}
		q, err := parseDeliveryQueryStrict(r)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		depth, err := parseDeliveryDepth(q)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		previewToken := strings.TrimSpace(r.Header.Get(httpx.HeaderPreviewToken))
		allowedPostTypes := deliveryAllowedPostTypes(r, engine)

		if previewToken != "" {
			res, err := engine.GetDeliverySingleton(r.Context(), siteSlug, slug, core.DeliveryGetInput{
				Locale:           q.Get("locale"),
				Fields:           httpx.ParseCSV(q.Get("fields")),
				Expand:           httpx.ParseCSV(q.Get("expand")),
				Depth:            depth,
				Include:          httpx.ParseCSV(q.Get("include")),
				PreviewToken:     previewToken,
				AllowedPostTypes: allowedPostTypes,
			})
			if err != nil {
				httpx.WriteError(w, err)
				return
			}
			writeDeliveryPreview(w, engine, res)
			return
		}
		if includeDrafts, draftAllowed, err := authorizeDeliveryDraftPreview(r, engine, siteSlug, slug, q); err != nil {
			httpx.WriteError(w, err)
			return
		} else if includeDrafts {
			if draftAllowed != nil {
				allowedPostTypes = draftAllowed
			}
			res, err := engine.GetDeliverySingleton(r.Context(), siteSlug, slug, core.DeliveryGetInput{
				Locale:           q.Get("locale"),
				Fields:           httpx.ParseCSV(q.Get("fields")),
				Expand:           httpx.ParseCSV(q.Get("expand")),
				Depth:            depth,
				Include:          httpx.ParseCSV(q.Get("include")),
				IncludeDrafts:    true,
				AllowedPostTypes: allowedPostTypes,
			})
			if err != nil {
				httpx.WriteError(w, err)
				return
			}
			writeDeliveryDraftJSON(w, map[string]any{"entry": res.Entry, "preview": true})
			return
		}

		serveCachedJSON(w, r, engine, siteSlug, entryQueryCacheSpec, []string{"site:" + siteSlug, "type:" + slug}, true, func() (any, string, []string, error) {
			res, err := engine.GetDeliverySingleton(r.Context(), siteSlug, slug, core.DeliveryGetInput{
				Locale:           q.Get("locale"),
				Fields:           httpx.ParseCSV(q.Get("fields")),
				Expand:           httpx.ParseCSV(q.Get("expand")),
				Depth:            depth,
				Include:          httpx.ParseCSV(q.Get("include")),
				AllowedPostTypes: allowedPostTypes,
			})
			if err != nil {
				return nil, "", nil, err
			}
			return map[string]any{"entry": res.Entry}, res.ETag, res.SurrogateKeys, nil
		})
	})

	r.Get("/delivery/v1/{postType}", func(w http.ResponseWriter, r *http.Request) {
		siteSlug := httpx.ResolveSiteSlug(r, engine)
		postType := chi.URLParam(r, "postType")
		if err := httpx.CheckAgentPostType(r, postType, "read"); err != nil {
			httpx.WriteError(w, err)
			return
		}
		q, err := parseDeliveryQueryStrict(r)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}

		limit := 20
		if raw := q.Get("limit"); raw != "" {
			parsed, err := strconv.Atoi(raw)
			if err != nil || parsed <= 0 {
				httpx.WriteError(w, domain.ErrBadRequest("invalid_limit", "limit must be a positive integer"))
				return
			}
			limit = parsed
		}
		depth, err := parseDeliveryDepth(q)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		tree := false
		if raw := q.Get("tree"); raw != "" {
			parsed, err := strconv.ParseBool(raw)
			if err != nil {
				httpx.WriteError(w, domain.ErrBadRequest("invalid_tree", "tree must be a boolean"))
				return
			}
			tree = parsed
		}
		filters, err := core.ParseFilterQueryParamsStrict(q)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		allowedPostTypes := deliveryAllowedPostTypes(r, engine)
		if includeDrafts, draftAllowed, err := authorizeDeliveryDraftPreview(r, engine, siteSlug, postType, q); err != nil {
			httpx.WriteError(w, err)
			return
		} else if includeDrafts {
			if draftAllowed != nil {
				allowedPostTypes = draftAllowed
			}
			res, err := engine.ListDeliveryEntries(r.Context(), siteSlug, postType, core.DeliveryListInput{
				Locale:           q.Get("locale"),
				Filters:          filters,
				Sort:             q.Get("sort"),
				Fields:           httpx.ParseCSV(q.Get("fields")),
				Expand:           httpx.ParseCSV(q.Get("expand")),
				Depth:            depth,
				Parent:           q.Get("parent"),
				Tree:             tree,
				Include:          httpx.ParseCSV(q.Get("include")),
				Limit:            limit,
				Cursor:           q.Get("cursor"),
				IncludeDrafts:    true,
				AllowedPostTypes: allowedPostTypes,
			})
			if err != nil {
				httpx.WriteError(w, err)
				return
			}
			writeDeliveryDraftJSON(w, res.Response)
			return
		}

		serveCachedJSON(w, r, engine, siteSlug, collectionQueryCacheSpec, []string{"site:" + siteSlug, "type:" + postType}, false, func() (any, string, []string, error) {
			res, err := engine.ListDeliveryEntries(r.Context(), siteSlug, postType, core.DeliveryListInput{
				Locale:           q.Get("locale"),
				Filters:          filters,
				Sort:             q.Get("sort"),
				Fields:           httpx.ParseCSV(q.Get("fields")),
				Expand:           httpx.ParseCSV(q.Get("expand")),
				Depth:            depth,
				Parent:           q.Get("parent"),
				Tree:             tree,
				Include:          httpx.ParseCSV(q.Get("include")),
				Limit:            limit,
				Cursor:           q.Get("cursor"),
				AllowedPostTypes: allowedPostTypes,
			})
			if err != nil {
				return nil, "", nil, err
			}
			return res.Response, res.ETag, res.SurrogateKeys, nil
		})
	})

	r.Get("/delivery/v1/{postType}/{idOrSlug}", func(w http.ResponseWriter, r *http.Request) {
		siteSlug := httpx.ResolveSiteSlug(r, engine)
		postType := chi.URLParam(r, "postType")
		idOrSlug := chi.URLParam(r, "idOrSlug")
		if err := httpx.CheckAgentPostType(r, postType, "read"); err != nil {
			httpx.WriteError(w, err)
			return
		}
		q, err := parseDeliveryQueryStrict(r)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		depth, err := parseDeliveryDepth(q)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		previewToken := strings.TrimSpace(r.Header.Get(httpx.HeaderPreviewToken))
		allowedPostTypes := deliveryAllowedPostTypes(r, engine)

		if previewToken != "" {
			res, err := engine.GetDeliveryEntry(r.Context(), siteSlug, postType, idOrSlug, core.DeliveryGetInput{
				Locale:           q.Get("locale"),
				Fields:           httpx.ParseCSV(q.Get("fields")),
				Expand:           httpx.ParseCSV(q.Get("expand")),
				Depth:            depth,
				Include:          httpx.ParseCSV(q.Get("include")),
				PreviewToken:     previewToken,
				AllowedPostTypes: allowedPostTypes,
			})
			if err != nil {
				httpx.WriteError(w, err)
				return
			}
			writeDeliveryPreview(w, engine, res)
			return
		}
		if includeDrafts, draftAllowed, err := authorizeDeliveryDraftPreview(r, engine, siteSlug, postType, q); err != nil {
			httpx.WriteError(w, err)
			return
		} else if includeDrafts {
			if draftAllowed != nil {
				allowedPostTypes = draftAllowed
			}
			res, err := engine.GetDeliveryEntry(r.Context(), siteSlug, postType, idOrSlug, core.DeliveryGetInput{
				Locale:           q.Get("locale"),
				Fields:           httpx.ParseCSV(q.Get("fields")),
				Expand:           httpx.ParseCSV(q.Get("expand")),
				Depth:            depth,
				Include:          httpx.ParseCSV(q.Get("include")),
				IncludeDrafts:    true,
				AllowedPostTypes: allowedPostTypes,
			})
			if err != nil {
				httpx.WriteError(w, err)
				return
			}
			writeDeliveryDraftJSON(w, map[string]any{"entry": res.Entry, "preview": true})
			return
		}

		serveCachedJSON(w, r, engine, siteSlug, entryQueryCacheSpec, []string{"site:" + siteSlug, "type:" + postType}, true, func() (any, string, []string, error) {
			res, err := engine.GetDeliveryEntry(r.Context(), siteSlug, postType, idOrSlug, core.DeliveryGetInput{
				Locale:           q.Get("locale"),
				Fields:           httpx.ParseCSV(q.Get("fields")),
				Expand:           httpx.ParseCSV(q.Get("expand")),
				Depth:            depth,
				Include:          httpx.ParseCSV(q.Get("include")),
				AllowedPostTypes: allowedPostTypes,
			})
			if err != nil {
				return nil, "", nil, err
			}
			return map[string]any{"entry": res.Entry}, res.ETag, res.SurrogateKeys, nil
		})
	})
}

func registerDeliveryMediaRoutes(r chi.Router, engine *core.Engine) {
	maxGlobalStreams := defaultMaxMediaStreamsGlobal
	if engine != nil && engine.Config().MediaMaxConcurrentStreams > 0 {
		maxGlobalStreams = engine.Config().MediaMaxConcurrentStreams
	}
	streamLimiter := newMediaStreamLimiterWithGlobal(defaultMaxMediaStreamsPerIP, maxGlobalStreams)

	r.Get("/delivery/v1/media/{id}", func(w http.ResponseWriter, r *http.Request) {
		clientIPKey := mediaStreamClientIPKey(r, engine)
		streamHandle := streamLimiter.acquireStream(clientIPKey)
		if streamHandle == nil {
			w.Header().Set("Retry-After", "5")
			httpx.WriteError(w, domain.ErrRateLimited("too many concurrent media streams"))
			return
		}
		defer streamLimiter.releaseStream(streamHandle)
		siteSlug := httpx.ResolveSiteSlug(r, engine)
		id := chi.URLParam(r, "id")

		writeMediaHeaders := func(asset *domain.MediaAsset, etag string) {
			w.Header().Set("Content-Type", asset.MIMEType)
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Content-Security-Policy", mediaSandboxCSP)
			if shouldForceAttachment(asset) {
				fname := sanitizeAttachmentFilename(asset.Filename, asset.ID+asset.Extension)
				w.Header().Set("Content-Disposition", `attachment; filename="`+fname+`"`)
			}
			if engine.Config().DeliveryRequireAPIKey {
				w.Header().Set("Cache-Control", privateCacheControl)
				addVaryHeader(w, "Authorization")
			} else {
				w.Header().Set("Cache-Control", mediaCacheControl)
				w.Header().Set(httpx.HeaderSurrogateKey, "site:"+siteSlug+" media:"+asset.ID)
			}
			if etag != "" {
				w.Header().Set("ETag", etag)
			}
		}

		// Evaluate If-None-Match against DB metadata BEFORE opening the storage stream
		// so conditional 304 Not Modified responses avoid wasted S3 GetObject / disk reads.
		if strings.TrimSpace(r.Header.Get("If-None-Match")) != "" && engine.MediaStorage() != nil {
			meta, err := engine.GetMedia(r.Context(), siteSlug, id)
			if err != nil {
				httpx.WriteError(w, err)
				return
			}
			if meta.Status != domain.MediaStatusReady || media.ValidateSiteStorageKey(meta.SiteID, meta.StorageKey, false) != nil {
				httpx.WriteError(w, domain.ErrNotFound("media_not_found", "media asset not found"))
				return
			}
			if meta.SHA256 != "" {
				etag := `"sha256:` + meta.SHA256 + `"`
				if httpx.IfNoneMatchMatches(r.Header.Get("If-None-Match"), etag) {
					writeMediaHeaders(meta, etag)
					w.WriteHeader(http.StatusNotModified)
					return
				}
			}
		}

		if rangeHeader := strings.TrimSpace(r.Header.Get("Range")); rangeHeader != "" {
			asset, rangeObj, supported, err := engine.OpenMediaRange(r.Context(), siteSlug, id, rangeHeader)
			if supported {
				if err != nil {
					httpx.WriteError(w, err)
					return
				}
				if rangeObj.Body != nil {
					defer func() { _ = rangeObj.Body.Close() }()
				}
				etag := ""
				if asset.SHA256 != "" {
					etag = `"sha256:` + asset.SHA256 + `"`
				}
				writeMediaHeaders(asset, etag)
				w.Header().Set("Accept-Ranges", "bytes")
				if etag != "" && httpx.IfNoneMatchMatches(r.Header.Get("If-None-Match"), etag) {
					w.WriteHeader(http.StatusNotModified)
					return
				}
				if rangeObj.ContentRange != "" {
					w.Header().Set("Content-Range", rangeObj.ContentRange)
				}
				if rangeObj.StatusCode == http.StatusRequestedRangeNotSatisfiable {
					w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
					return
				}
				if rangeObj.ContentLength >= 0 {
					w.Header().Set("Content-Length", strconv.FormatInt(rangeObj.ContentLength, 10))
				}
				statusCode := rangeObj.StatusCode
				if statusCode == 0 {
					statusCode = http.StatusOK
				}
				// Clear outer write deadline while preserving server ReadTimeout so a slow
				// request body cannot pin the connection after the response finishes.
				httpx.ClearWriteDeadline(w)
				cw := newTrackedChunkDeadlineWriter(w, streamLimiter.chunkWriteTimeout, streamHandle)
				w.WriteHeader(statusCode)
				if rangeObj.Body != nil {
					_, _ = io.Copy(cw, rangeObj.Body)
				}
				return
			}
		}

		asset, rc, err := engine.OpenMediaStream(r.Context(), siteSlug, id)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		defer func() { _ = rc.Close() }()

		etag := ""
		if asset.SHA256 != "" {
			etag = `"sha256:` + asset.SHA256 + `"`
		}
		writeMediaHeaders(asset, etag)
		if etag != "" && httpx.IfNoneMatchMatches(r.Header.Get("If-None-Match"), etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		// Clear outer write deadline while preserving server ReadTimeout so a slow
		// request body cannot pin the connection after the response finishes.
		httpx.ClearWriteDeadline(w)
		cw := newTrackedChunkDeadlineWriter(w, streamLimiter.chunkWriteTimeout, streamHandle)
		if rs, ok := rc.(io.ReadSeeker); ok {
			http.ServeContent(cw, r, asset.Filename, asset.UpdatedAt, rs)
			return
		}
		if _, ok := engine.MediaStorage().(media.RangeStorage); ok {
			w.Header().Set("Accept-Ranges", "bytes")
		}
		if asset.ByteSize > 0 {
			w.Header().Set("Content-Length", strconv.FormatInt(asset.ByteSize, 10))
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.Copy(cw, rc)
	})
}

func writeDeliveryPreview(w http.ResponseWriter, engine *core.Engine, res *core.DeliveryGetResult) {
	w.Header().Set("Cache-Control", "private, no-store")
	addVaryHeader(w, httpx.HeaderPreviewToken)
	if engine.Config().DeliveryRequireAPIKey {
		addVaryHeader(w, "Authorization")
	}
	// Strictly NO Surrogate-Key header and NO L2 cache on draft previews!
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"entry":   res.Entry,
		"preview": true,
	})
}

func computePayloadETag(payload any) string {
	b, _ := json.Marshal(payload)
	sum := sha256.Sum256(b)
	return `"sha256:` + hex.EncodeToString(sum[:]) + `"`
}

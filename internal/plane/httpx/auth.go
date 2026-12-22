package httpx

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/ratelimit"
)

const (
	CookieAccessToken      = "overtcms_access"
	CookieOAuthAccessToken = "overtcms_oauth_access" //nolint:gosec // cookie name constant, not a credential
	CookieRefreshToken     = "overtcms_refresh"      //nolint:gosec // cookie name constant, not a credential
	HeaderSiteSlug         = "X-OvertCMS-Site"

	apiKeyCtxKey           ctxKey = "api_key"
	authUserCtxKey         ctxKey = "auth_user"
	clientIPCtxKey         ctxKey = "client_ip"
	trustedProxyPeerCtxKey ctxKey = "trusted_proxy_peer"
	anonymousAllowedCtxKey ctxKey = "anonymous_allowed"
)

// withAnonymousAccess marks ctx as deliberately admitted without a principal (no API key and
// no human session). Only the plane authentication middleware may set it: Admin/Agent when
// OVERTCMS_AUTH_REQUIRED=false, and Delivery when OVERTCMS_DELIVERY_REQUIRE_API_KEY=false.
func withAnonymousAccess(ctx context.Context) context.Context {
	return context.WithValue(ctx, anonymousAllowedCtxKey, true)
}

// anonymousAccessAllowed reports whether the authentication middleware explicitly admitted
// this request without a principal. Permission helpers fail closed when it is not set.
func anonymousAccessAllowed(ctx context.Context) bool {
	v, _ := ctx.Value(anonymousAllowedCtxKey).(bool)
	return v
}

// errMissingPrincipal is returned by permission helpers when a request reaches them with no
// authenticated principal and was not explicitly admitted as anonymous by plane middleware
// (for example, a protected route accidentally mounted outside the auth middleware).
func errMissingPrincipal() error {
	return domain.ErrUnauthorizedCode("unauthorized", "authentication required")
}

// ResolveSiteSlug determines the target site slug for an HTTP request.
// Precedence: chi URL param {siteSlug} -> X-OvertCMS-Site header -> ?site= query param -> engine.DefaultSiteSlug().
func ResolveSiteSlug(r *http.Request, engine *core.Engine) string {
	if r != nil {
		if s := strings.TrimSpace(chi.URLParam(r, "siteSlug")); s != "" {
			return s
		}
		if s := strings.TrimSpace(r.Header.Get(HeaderSiteSlug)); s != "" {
			return s
		}
		if s := strings.TrimSpace(r.URL.Query().Get("site")); s != "" {
			return s
		}
	}
	if engine != nil {
		return engine.DefaultSiteSlug()
	}
	return "default"
}

// APIKeyFromContext returns the authenticated APIKey on Agent or Delivery requests, or nil.
func APIKeyFromContext(ctx context.Context) *domain.APIKey {
	if k, ok := ctx.Value(apiKeyCtxKey).(*domain.APIKey); ok {
		return k
	}
	return nil
}

// AuthUserFromContext returns the authenticated human Admin user & session, or nil.
func AuthUserFromContext(ctx context.Context) *core.AuthenticatedUser {
	if u, ok := ctx.Value(authUserCtxKey).(*core.AuthenticatedUser); ok {
		return u
	}
	return nil
}

// ParseTrustedProxyPrefixes parses CIDR ranges and single IP addresses into canonical netip.Prefix values.
// When cidrs is empty, config.DefaultTrustedProxyCIDRs() is used.
func ParseTrustedProxyPrefixes(cidrs []string) []netip.Prefix {
	if len(cidrs) == 0 {
		cidrs = config.DefaultTrustedProxyCIDRs()
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, raw := range cidrs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(s); err == nil {
			addr := pfx.Addr().Unmap()
			bits := pfx.Bits()
			if pfx.Addr().Is4In6() && bits >= 96 {
				bits -= 96
			}
			out = append(out, netip.PrefixFrom(addr, bits).Masked())
			continue
		}
		if addr, err := netip.ParseAddr(s); err == nil {
			addr = addr.Unmap()
			out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return out
}

func isTrustedProxyAddr(addr netip.Addr, prefixes []netip.Prefix) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, pfx := range prefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func parseIPCandidate(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(s), "]"), "[")
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

func remotePeerIP(r *http.Request) (string, netip.Addr, bool) {
	raw := strings.TrimSpace(r.RemoteAddr)
	if addr, ok := parseIPCandidate(raw); ok {
		return addr.String(), addr, true
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		return strings.TrimPrefix(strings.TrimSuffix(host, "]"), "["), netip.Addr{}, false
	}
	return raw, netip.Addr{}, false
}

// ResolveClientIP extracts the effective client IP address.
// When trustProxy is true and the immediate TCP peer is within trustedPrefixes,
// X-Forwarded-For headers are walked right-to-left to return the rightmost untrusted client IP
// (preventing client-injected left-side spoofing), falling back to X-Real-IP when X-Forwarded-For is absent.
func ResolveClientIP(r *http.Request, trustProxy bool, trustedPrefixes []netip.Prefix) string {
	peerStr, peerAddr, peerValid := remotePeerIP(r)
	if !trustProxy || !peerValid || !isTrustedProxyAddr(peerAddr, trustedPrefixes) {
		return peerStr
	}

	var hops []string
	for _, hdr := range r.Header.Values("X-Forwarded-For") {
		for _, part := range strings.Split(hdr, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				hops = append(hops, trimmed)
			}
		}
	}
	if len(hops) > 0 {
		lastValid := ""
		for i := len(hops) - 1; i >= 0; i-- {
			addr, ok := parseIPCandidate(hops[i])
			if !ok {
				// Fail closed on malformed/spoofed XFF entries rather than trusting entries to their left.
				if lastValid != "" {
					return lastValid
				}
				return peerStr
			}
			lastValid = addr.String()
			if !isTrustedProxyAddr(addr, trustedPrefixes) {
				return lastValid
			}
		}
		if lastValid != "" {
			return lastValid
		}
		return peerStr
	}

	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if addr, ok := parseIPCandidate(xri); ok {
			return addr.String()
		}
	}
	return peerStr
}

// ClientIP returns the resolved client IP attached by RequestMetaMiddlewareWithProxy,
// or falls back to extracting the peer IP from r.RemoteAddr (stripping port).
func ClientIP(r *http.Request) string {
	if ip, ok := r.Context().Value(clientIPCtxKey).(string); ok && ip != "" {
		return ip
	}
	peerStr, _, _ := remotePeerIP(r)
	return peerStr
}

// ClientIPForConfig returns the resolved client IP from context if present, otherwise
// computes it directly using cfg.TrustProxyHeaders and cfg.TrustedProxyCIDRs.
func ClientIPForConfig(r *http.Request, cfg config.Config) string {
	if ip, ok := r.Context().Value(clientIPCtxKey).(string); ok && ip != "" {
		return ip
	}
	if !cfg.TrustProxyHeaders {
		peerStr, _, _ := remotePeerIP(r)
		return peerStr
	}
	return ResolveClientIP(r, true, ParseTrustedProxyPrefixes(cfg.TrustedProxyCIDRs))
}

// RateLimitIPKey returns the resolved client IP normalized for rate-limit bucketing:
// IPv4-mapped IPv6 addresses are unmapped to IPv4 and IPv6 addresses are grouped into
// their /64 prefix so a single IPv6 host cannot forge distinct rate-limit keys.
func RateLimitIPKey(r *http.Request, cfg config.Config) string {
	return ratelimit.NormalizeIPKey(ClientIPForConfig(r, cfg))
}

// RequestMetaMiddlewareWithProxy attaches the resolved client IP (respecting trusted proxy CIDRs
// when trustProxy is true), User-Agent, and Idempotency-Key into request context.
func RequestMetaMiddlewareWithProxy(trustProxy bool, trustedCIDRs []string) func(http.Handler) http.Handler {
	var prefixes []netip.Prefix
	if trustProxy {
		prefixes = ParseTrustedProxyPrefixes(trustedCIDRs)
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, peerAddr, peerValid := remotePeerIP(r)
			trustedPeer := trustProxy && peerValid && isTrustedProxyAddr(peerAddr, prefixes)
			ip := ResolveClientIP(r, trustProxy, prefixes)
			ctx := context.WithValue(r.Context(), clientIPCtxKey, ip)
			ctx = context.WithValue(ctx, trustedProxyPeerCtxKey, trustedPeer)
			ctx = core.WithRequestMeta(ctx, core.RequestMeta{
				IPAddress:      ip,
				UserAgent:      r.UserAgent(),
				IdempotencyKey: strings.TrimSpace(r.Header.Get(HeaderIdempotencyKey)),
			})
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func isTrustedProxyPeer(r *http.Request) bool {
	if r == nil {
		return false
	}
	trusted, _ := r.Context().Value(trustedProxyPeerCtxKey).(bool)
	return trusted
}

// RequestMetaMiddleware attaches client IP (from r.RemoteAddr only), User-Agent, and Idempotency-Key
// into request context so core services can record accurate audit logs automatically.
func RequestMetaMiddleware(next http.Handler) http.Handler {
	return RequestMetaMiddlewareWithProxy(false, nil)(next)
}

// BearerToken extracts the Bearer token from the Authorization header, if present.
func BearerToken(r *http.Request) (string, bool) {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if hdr == "" {
		return "", false
	}
	parts := strings.SplitN(hdr, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	tok := strings.TrimSpace(parts[1])
	if tok == "" {
		return "", false
	}
	return tok, true
}

// AgentActorFromRequest resolves the domain.Actor for an Agent Plane request.
func AgentActorFromRequest(r *http.Request) domain.Actor {
	if key := APIKeyFromContext(r.Context()); key != nil {
		return domain.Actor{
			Kind: domain.ActorKindAPIKey,
			ID:   key.ID,
			Name: key.Name,
		}
	}
	return domain.Actor{
		Kind: domain.ActorKindAPIKey,
		ID:   "agent-api-key",
		Name: "Agent API Key",
	}
}

// AdminActorFromRequest resolves the domain.Actor for an Admin Plane request.
func AdminActorFromRequest(r *http.Request) domain.Actor {
	if au := AuthUserFromContext(r.Context()); au != nil && au.User != nil {
		return au.Actor()
	}
	return domain.Actor{
		Kind: domain.ActorKindUser,
		ID:   "admin-user",
		Name: "Admin User",
	}
}

// --- Agent Plane Security Middleware ---

// MCPTokenRevocationChecker optionally checks whether a self-hosted MCP OAuth grant ID has been revoked.
type MCPTokenRevocationChecker func(grantID string) bool

// RequireAgentAPIKey authenticates Agent Plane requests via scoped API keys (ocms_...),
// short-lived Managed Cloud delegated bridge JWTs (ONLY when OVERTCMS_MANAGED_BRIDGE_SECRET is configured),
// or self-hosted MCP OAuth 2.1 access tokens (ONLY when OVERTCMS_MCP_OAUTH_ENABLED=true).
// Human JWTs and browser cookies are unconditionally rejected on the Agent Plane.
func RequireAgentAPIKey(engine *core.Engine) func(http.Handler) http.Handler {
	return RequireAgentAPIKeyWithOAuth(engine, nil)
}

// RequireAgentAPIKeyWithOAuth is identical to RequireAgentAPIKey with an optional revocation checker for self-hosted MCP OAuth tokens.
func RequireAgentAPIKeyWithOAuth(engine *core.Engine, isGrantRevoked MCPTokenRevocationChecker) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			cfg := engine.Config()

			// 1. Control-Plane -> Core 60s Delegated Bridge JWT (disabled by default for self-hosted).
			if cfg.ManagedBridgeSecret != "" {
				if bridgeTok := strings.TrimSpace(r.Header.Get("X-OvertCMS-Bridge-Token")); bridgeTok != "" {
					claims, err := auth.VerifyManagedBridgeToken(bridgeTok, []byte(cfg.ManagedBridgeSecret), cfg.ManagedProjectID, time.Now().UTC())
					if err != nil {
						WriteError(w, domain.ErrUnauthorizedCode("invalid_bridge_token", err.Error()))
						return
					}
					site, sErr := engine.GetSite(r.Context(), ResolveSiteSlug(r, engine))
					if sErr != nil {
						WriteError(w, sErr)
						return
					}
					actorName := strings.TrimSpace(claims.Email)
					if actorName == "" {
						actorName = claims.Subject
					}
					if c := strings.TrimSpace(claims.Client); c != "" {
						actorName = fmt.Sprintf("%s (%s)", actorName, c)
					}
					synthKey := &domain.APIKey{
						ID:     claims.Subject,
						SiteID: site.ID,
						Name:   actorName,
						Preset: "managed_bridge",
						Scopes: claims.Scopes,
					}
					actor := domain.Actor{Kind: domain.ActorKindMCP, ID: claims.Subject, Name: actorName}
					ctx := context.WithValue(r.Context(), apiKeyCtxKey, synthKey)
					ctx = core.WithAPIKey(ctx, synthKey)
					ctx = core.WithActor(ctx, actor)
					next.ServeHTTP(w, r.WithContext(ctx))
					return
				}
			}

			emitOAuthChallenge := func() {
				if cfg.MCPOAuthEnabled && (r.URL.Path == "/mcp" || strings.HasPrefix(r.URL.Path, "/mcp/")) {
					issuer := ResolveMCPOAuthIssuer(r, cfg)
					w.Header().Set("Access-Control-Allow-Origin", "*")
					w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource"`, issuer))
					w.Header().Set("Access-Control-Expose-Headers", "WWW-Authenticate, Mcp-Protocol-Version, Mcp-Session-Id")
				}
			}

			token, hasBearer := BearerToken(r)
			if !hasBearer {
				// Reject cookie-based human auth attempts even if AuthRequired is false.
				if _, err := r.Cookie(CookieAccessToken); err == nil {
					emitOAuthChallenge()
					WriteError(w, domain.ErrUnauthorizedCode("invalid_api_key", "cookies are not accepted on the Agent Plane; use Authorization: Bearer ocms_..."))
					return
				}
				if !cfg.AuthRequired {
					ctx := core.WithActor(withAnonymousAccess(r.Context()), AgentActorFromRequest(r))
					next.ServeHTTP(w, r.WithContext(ctx))
					return
				}
				emitOAuthChallenge()
				WriteError(w, domain.ErrUnauthorizedCode("invalid_api_key", "Authorization: Bearer ocms_... API key required"))
				return
			}

			// 2. Opt-in Self-Hosted MCP OAuth 2.1 Bearer token (ovt_mcp_...).
			if cfg.MCPOAuthEnabled && auth.IsSelfHostedMCPToken(token) && (r.URL.Path == "/mcp" || strings.HasPrefix(r.URL.Path, "/mcp/")) {
				expectedResource := ResolveMCPOAuthIssuer(r, cfg) + "/mcp"
				claims, err := auth.VerifySelfHostedMCPToken(token, []byte(cfg.SecretKey), expectedResource, time.Now().UTC())
				if err != nil {
					emitOAuthChallenge()
					WriteError(w, domain.ErrUnauthorizedCode("invalid_token", "invalid or expired MCP OAuth access token"))
					return
				}
				if isGrantRevoked != nil && claims.GrantID != "" && isGrantRevoked(claims.GrantID) {
					emitOAuthChallenge()
					WriteError(w, domain.ErrUnauthorizedCode("token_revoked", "MCP OAuth grant has been revoked"))
					return
				}
				site, sErr := engine.GetSite(r.Context(), ResolveSiteSlug(r, engine))
				if sErr != nil {
					WriteError(w, sErr)
					return
				}
				actorName := strings.TrimSpace(claims.Email)
				if actorName == "" {
					actorName = claims.Subject
				}
				if c := strings.TrimSpace(claims.Client); c != "" {
					actorName = fmt.Sprintf("%s (%s)", actorName, c)
				}
				synthKey := &domain.APIKey{
					ID:     claims.Subject,
					SiteID: site.ID,
					Name:   actorName,
					Preset: "mcp_oauth",
					Scopes: claims.Scopes,
				}
				actor := domain.Actor{Kind: domain.ActorKindMCP, ID: claims.Subject, Name: actorName}
				ctx := context.WithValue(r.Context(), apiKeyCtxKey, synthKey)
				ctx = core.WithAPIKey(ctx, synthKey)
				ctx = core.WithActor(ctx, actor)
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}

			// Reject human JWTs or any non-API-key Bearer token on the Agent Plane.
			if !auth.IsAPIKeyPrefix(token) {
				emitOAuthChallenge()
				WriteError(w, domain.ErrUnauthorizedCode("invalid_api_key", "Agent Plane requires a scoped API key (ocms_...); human tokens are rejected"))
				return
			}

			key, err := engine.AuthenticateAPIKey(r.Context(), token, ClientIPForConfig(r, cfg))
			if err != nil {
				emitOAuthChallenge()
				WriteError(w, err)
				return
			}
			site, sErr := engine.GetSite(r.Context(), ResolveSiteSlug(r, engine))
			if sErr != nil {
				WriteError(w, sErr)
				return
			}
			if key.SiteID != site.ID {
				WriteError(w, domain.ErrForbidden("site_not_allowed", "API key is not authorized for this site"))
				return
			}

			if retryAfter, err := engine.CheckAPIKeyRateLimit(r.Context(), key); err != nil {
				if retryAfter > 0 {
					w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
				}
				WriteError(w, err)
				return
			}

			actor := domain.Actor{Kind: domain.ActorKindAPIKey, ID: key.ID, Name: key.Name}
			ctx := context.WithValue(r.Context(), apiKeyCtxKey, key)
			ctx = core.WithAPIKey(ctx, key)
			ctx = core.WithActor(ctx, actor)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// ResolveMCPOAuthIssuer resolves the canonical public base URL for self-hosted MCP OAuth metadata and audience checks.
func ResolveMCPOAuthIssuer(r *http.Request, cfg config.Config) string {
	if s := strings.TrimRight(strings.TrimSpace(cfg.MCPOAuthIssuer), "/"); s != "" {
		return s
	}
	if s := strings.TrimRight(strings.TrimSpace(cfg.DefaultSiteBaseURL), "/"); s != "" {
		return s
	}
	scheme := "https"
	if r.TLS == nil {
		if proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")); proto != "" {
			scheme = proto
		} else if strings.HasPrefix(r.Host, "localhost") || strings.HasPrefix(r.Host, "127.0.0.1") {
			scheme = "http"
		}
	}
	return scheme + "://" + r.Host
}

// CheckAgentScope verifies that the authenticated Agent API key grants requiredScope.
// Requests without a key are refused unless plane middleware explicitly admitted them as anonymous.
func CheckAgentScope(r *http.Request, requiredScope string) error {
	key := APIKeyFromContext(r.Context())
	if key == nil {
		if anonymousAccessAllowed(r.Context()) {
			return nil
		}
		return errMissingPrincipal()
	}
	if !auth.APIKeyHasScope(key.Preset, key.Scopes, requiredScope) {
		return domain.ErrForbidden("insufficient_scope", fmt.Sprintf("API key preset %q lacks required scope %q", key.Preset, requiredScope))
	}
	return nil
}

// CheckAgentPostType verifies that the authenticated Agent API key permits access ("read" or "write") on postType.
// Requests without a key are refused unless plane middleware explicitly admitted them as anonymous.
func CheckAgentPostType(r *http.Request, postType, access string) error {
	key := APIKeyFromContext(r.Context())
	if key == nil {
		if anonymousAccessAllowed(r.Context()) {
			return nil
		}
		return errMissingPrincipal()
	}
	if !auth.APIKeyAllowsPostType(key.AllowedPostTypes, postType, access) {
		return domain.ErrForbidden("post_type_not_allowed", fmt.Sprintf("API key is not permitted %s access to post type %q", access, postType))
	}
	return nil
}

// CheckAgentWriteAllowed verifies site agent_writes_paused kill switch AND per-key daily write cap.
func CheckAgentWriteAllowed(r *http.Request, engine *core.Engine, countDailyWrite bool) error {
	site, err := engine.GetSite(r.Context(), ResolveSiteSlug(r, engine))
	if err != nil {
		return err
	}
	if site.AgentWritesPaused {
		return domain.ErrServiceUnavailableCode("agent_writes_paused", fmt.Sprintf("agent writes are currently paused for site %q", site.Slug))
	}
	if countDailyWrite {
		if key := APIKeyFromContext(r.Context()); key != nil {
			if err := engine.CheckAPIKeyDailyWrite(r.Context(), key); err != nil {
				return err
			}
		}
	}
	return nil
}

// RequireAgentScope wraps a route with API key scope enforcement.
func RequireAgentScope(scope string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := CheckAgentScope(r, scope); err != nil {
				WriteError(w, err)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireAgentPostType wraps a route with API key per-post-type allowlist enforcement.
func RequireAgentPostType(paramName, access string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			postType := chi.URLParam(r, paramName)
			if err := CheckAgentPostType(r, postType, access); err != nil {
				WriteError(w, err)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// --- Delivery Plane Security Middleware ---

// OptionalDeliveryAPIKey enforces a valid public_read (or higher) API key on Delivery Plane
// routes when OVERTCMS_DELIVERY_REQUIRE_API_KEY=true. When false, Delivery remains public read-only.
func OptionalDeliveryAPIKey(engine *core.Engine) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !engine.Config().DeliveryRequireAPIKey {
				// Public read-only Delivery: anonymous callers are admitted by design.
				next.ServeHTTP(w, r.WithContext(withAnonymousAccess(r.Context())))
				return
			}

			token, ok := BearerToken(r)
			if !ok || !auth.IsAPIKeyPrefix(token) {
				WriteError(w, domain.ErrUnauthorizedCode("invalid_api_key", "Delivery Plane requires Authorization: Bearer ocms_... API key"))
				return
			}

			key, err := engine.AuthenticateAPIKey(r.Context(), token, ClientIPForConfig(r, engine.Config()))
			if err != nil {
				WriteError(w, err)
				return
			}
			site, sErr := engine.GetSite(r.Context(), ResolveSiteSlug(r, engine))
			if sErr != nil {
				WriteError(w, sErr)
				return
			}
			if key.SiteID != site.ID {
				WriteError(w, domain.ErrForbidden("site_not_allowed", "API key is not authorized for this site"))
				return
			}
			if !auth.APIKeyHasScope(key.Preset, key.Scopes, auth.ScopeDeliveryRead) {
				WriteError(w, domain.ErrForbidden("insufficient_scope", "API key lacks delivery:read scope"))
				return
			}
			if retryAfter, err := engine.CheckAPIKeyRateLimit(r.Context(), key); err != nil {
				if retryAfter > 0 {
					w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
				}
				WriteError(w, err)
				return
			}

			ctx := context.WithValue(r.Context(), apiKeyCtxKey, key)
			ctx = core.WithAPIKey(ctx, key)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// --- Admin Plane Security Middleware ---

// RequireAdminUser authenticates Admin Plane requests via Bearer Access JWT or HttpOnly cookie
// (with Origin CSRF check for cookie-authenticated mutations). Agent API keys are unconditionally rejected.
func RequireAdminUser(engine *core.Engine) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var (
				token      string
				fromCookie bool
			)

			if bearer, ok := BearerToken(r); ok {
				if auth.IsAPIKeyPrefix(bearer) {
					WriteError(w, domain.ErrUnauthorizedCode("invalid_token", "API keys are not accepted on the Admin Plane; authenticate as a human user"))
					return
				}
				token = bearer
			} else if c, err := r.Cookie(CookieAccessToken); err == nil && strings.TrimSpace(c.Value) != "" {
				token = strings.TrimSpace(c.Value)
				fromCookie = true
			}

			if token == "" {
				if !engine.Config().AuthRequired {
					ctx := core.WithActor(withAnonymousAccess(r.Context()), AdminActorFromRequest(r))
					next.ServeHTTP(w, r.WithContext(ctx))
					return
				}
				WriteError(w, domain.ErrUnauthorizedCode("unauthorized", "Admin authentication required"))
				return
			}

			// Enforce CSRF Origin check on mutating requests authenticated via cookies.
			if fromCookie && isMutatingMethod(r.Method) {
				if err := VerifyCSRFOriginWithOptions(r, []string{engine.Config().WebAuthnRPOrigin}, engine.Config().CookieSecure); err != nil {
					WriteError(w, err)
					return
				}
			}

			au, err := engine.AuthenticateAccessToken(r.Context(), token)
			if err != nil {
				WriteError(w, err)
				return
			}

			// Enforce organization-wide MFA policy: users whose role requires MFA cannot
			// access general Admin Plane endpoints until they complete MFA enrollment.
			if !au.HasMFAEnabled {
				org, orgErr := engine.GetOrganization(r.Context())
				if orgErr != nil {
					WriteError(w, orgErr)
					return
				}
				if auth.RoleRequiresMFAUnderPolicy(org.MFAPolicy, au.User.Role) && !isAllowedWithoutMFAEnrollment(r.Method, r.URL.Path) {
					WriteError(w, domain.ErrForbidden("mfa_enrollment_required", "organization MFA policy requires enrolling 2FA before accessing this endpoint"))
					return
				}
			}

			ctx := context.WithValue(r.Context(), authUserCtxKey, au)
			ctx = core.WithActor(ctx, au.Actor())
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func isAllowedWithoutMFAEnrollment(method, path string) bool {
	p := strings.TrimSuffix(strings.TrimSpace(path), "/")
	switch p {
	case "/admin-api/v1/auth/me":
		return method == http.MethodGet
	case "/admin-api/v1/organization":
		return method == http.MethodGet
	case "/admin-api/v1/auth/logout",
		"/admin-api/v1/auth/logout-all",
		"/admin-api/v1/auth/change-password",
		"/admin-api/v1/auth/dismiss-password-prompt",
		"/admin-api/v1/auth/mfa/totp/enroll",
		"/admin-api/v1/auth/mfa/totp/confirm",
		"/admin-api/v1/auth/mfa/step-up",
		"/admin-api/v1/auth/webauthn/register/begin",
		"/admin-api/v1/auth/webauthn/register/finish":
		return method == http.MethodPost
	case "/admin-api/v1/auth/webauthn/credentials":
		return method == http.MethodGet
	default:
		return false
	}
}

// CheckAdminCapability verifies the authenticated Admin user's role grants cap.
// Requests without a user are refused unless plane middleware explicitly admitted them as anonymous.
func CheckAdminCapability(r *http.Request, cap string) error {
	au := AuthUserFromContext(r.Context())
	if au == nil || au.User == nil {
		if anonymousAccessAllowed(r.Context()) {
			return nil
		}
		return errMissingPrincipal()
	}
	if !auth.RoleHasCapability(au.User.Role, cap) {
		return domain.ErrForbidden("insufficient_permissions", fmt.Sprintf("role %q lacks required capability %q", au.User.Role, cap))
	}
	return nil
}

// CheckAdminPostType verifies the authenticated Admin user's allowedPostTypes allows postType.
// Requests without a user are refused unless plane middleware explicitly admitted them as anonymous.
func CheckAdminPostType(r *http.Request, postType string) error {
	au := AuthUserFromContext(r.Context())
	if au == nil || au.User == nil {
		if anonymousAccessAllowed(r.Context()) {
			return nil
		}
		return errMissingPrincipal()
	}
	if !auth.UserAllowedPostType(au.User.AllowedPostTypes, postType) {
		return domain.ErrForbidden("post_type_not_allowed", fmt.Sprintf("user is not permitted to access post type %q", postType))
	}
	return nil
}

// CheckAdminCanEditEntry enforces writer ownership on entry updates/restores and returns the
// exact resolved canonical entry so callers pass entry.ID (not raw slug) into mutations and
// can inspect entry.Status for publish-capability enforcement.
func CheckAdminCanEditEntry(r *http.Request, engine *core.Engine, siteSlug, postType, idOrSlug, locale string) (*domain.Entry, error) {
	au := AuthUserFromContext(r.Context())
	if (au == nil || au.User == nil) && !anonymousAccessAllowed(r.Context()) {
		return nil, errMissingPrincipal()
	}
	if au != nil && au.User != nil {
		if !auth.UserAllowedPostType(au.User.AllowedPostTypes, postType) {
			return nil, domain.ErrForbidden("post_type_not_allowed", fmt.Sprintf("user is not permitted to access post type %q", postType))
		}
		if !auth.RoleHasCapability(au.User.Role, auth.CapEntryEditAll) && !auth.RoleHasCapability(au.User.Role, auth.CapEntryEditOwn) {
			return nil, domain.ErrForbidden("insufficient_permissions", fmt.Sprintf("role %q cannot edit entries", au.User.Role))
		}
	}
	entry, err := engine.GetEntry(r.Context(), siteSlug, postType, idOrSlug, locale)
	if err != nil {
		return nil, err
	}
	if au != nil && au.User != nil && !auth.RoleHasCapability(au.User.Role, auth.CapEntryEditAll) {
		if !auth.CanUserEditEntry(au.User.Role, au.User.ID, entry.CreatedBy.ID) {
			return nil, domain.ErrForbidden("forbidden_not_owner", "writers may only edit entries they created")
		}
	}
	return entry, nil
}

// SetAuthCookies writes HttpOnly SameSite=Lax access and refresh cookies onto w.
func SetAuthCookies(w http.ResponseWriter, engine *core.Engine, accessToken, refreshToken string) {
	cfg := engine.Config()
	if accessToken != "" {
		maxAge := int(cfg.AccessTokenTTL.Seconds())
		if maxAge <= 0 {
			maxAge = 900
		}
		http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure is configurable via CookieSecure (true by default in production); HttpOnly and SameSite=Lax are enforced
			Name:     CookieAccessToken,
			Value:    accessToken,
			Path:     "/admin-api",
			HttpOnly: true,
			Secure:   cfg.CookieSecure,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   maxAge,
		})
		if cfg.MCPOAuthEnabled {
			// Scope a dedicated copy strictly to /oauth so /oauth/authorize recognizes an
			// existing Admin/Studio browser session without ever leaking the access token
			// onto /agent or /delivery paths.
			http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure is configurable via CookieSecure (true by default in production); HttpOnly and SameSite=Lax are enforced
				Name:     CookieOAuthAccessToken,
				Value:    accessToken,
				Path:     "/oauth",
				HttpOnly: true,
				Secure:   cfg.CookieSecure,
				SameSite: http.SameSiteLaxMode,
				MaxAge:   maxAge,
			})
		}
	}
	if refreshToken != "" {
		maxAge := int(cfg.RefreshTokenTTL.Seconds())
		if maxAge <= 0 {
			maxAge = 30 * 24 * 3600
		}
		http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure is configurable via CookieSecure (true by default in production); HttpOnly and SameSite=Lax are enforced
			Name:     CookieRefreshToken,
			Value:    refreshToken,
			Path:     "/admin-api/v1/auth",
			HttpOnly: true,
			Secure:   cfg.CookieSecure,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   maxAge,
		})
	}
}

// ClearAuthCookies expires the Admin HttpOnly auth cookies on logout.
func ClearAuthCookies(w http.ResponseWriter, engine *core.Engine) {
	cfg := engine.Config()
	for _, c := range []struct{ name, path string }{
		{CookieAccessToken, "/admin-api"},
		{CookieOAuthAccessToken, "/oauth"},
		{CookieRefreshToken, "/admin-api/v1/auth"},
	} {
		http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure is configurable via CookieSecure (true by default in production); HttpOnly and SameSite=Lax are enforced
			Name:     c.name,
			Value:    "",
			Path:     c.path,
			HttpOnly: true,
			Secure:   cfg.CookieSecure,
			SameSite: http.SameSiteLaxMode,
			Expires:  time.Unix(0, 0).UTC(),
			MaxAge:   -1,
		})
	}
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPatch, http.MethodPut, http.MethodDelete:
		return true
	default:
		return false
	}
}

// VerifyPublicAuthOrigin protects public state-changing auth endpoints (login, setup,
// MFA verify, invitation accept) against cross-site browser requests (Login/Setup CSRF).
// Non-browser clients without Origin/Sec-Fetch-Site headers continue to work cleanly.
func VerifyPublicAuthOrigin(r *http.Request, allowedOrigins []string, cookieSecure bool) error {
	if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); strings.EqualFold(sfs, "cross-site") {
		return domain.ErrForbidden("csrf_cross_site", "cross-site authentication requests are not allowed")
	}
	if strings.TrimSpace(r.Header.Get("Origin")) != "" {
		return VerifyCSRFOriginWithOptions(r, allowedOrigins, cookieSecure)
	}
	return nil
}

// VerifyCSRFOrigin enforces same-origin protection for cookie-authenticated mutations:
// rejects Sec-Fetch-Site: cross-site, compares canonical scheme://host (not host alone),
// and refuses to trust the default http://localhost:8080 origin on non-localhost hosts.
func VerifyCSRFOrigin(r *http.Request, allowedOrigin string) error {
	var allowed []string
	if strings.TrimSpace(allowedOrigin) != "" {
		allowed = []string{allowedOrigin}
	}
	return VerifyCSRFOriginWithOptions(r, allowed, false)
}

// VerifyCSRFOriginWithOptions enforces same-origin protection for cookie-authenticated mutations.
// When cookieSecure is true, HTTPS is strictly required for host-based origin matching even if
// TLS was terminated upstream without forwarding X-Forwarded-Proto.
func VerifyCSRFOriginWithOptions(r *http.Request, allowedOrigins []string, cookieSecure bool) error {
	if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); strings.EqualFold(sfs, "cross-site") {
		return domain.ErrForbidden("csrf_cross_site", "cross-site cookie-authenticated requests are not allowed")
	}

	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return domain.ErrForbidden("csrf_origin_missing", "Origin header is required for cookie-authenticated mutations")
	}
	originCanon, ok := canonicalOrigin(origin)
	if !ok {
		return domain.ErrForbidden("csrf_origin_mismatch", "invalid Origin header")
	}

	reqHost := strings.ToLower(strings.TrimSpace(r.Host))
	if reqHost != "" {
		reqScheme := "http"
		if r.TLS != nil || cookieSecure || (isTrustedProxyPeer(r) && strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")) {
			reqScheme = "https"
		}
		if originCanon == reqScheme+"://"+reqHost {
			return nil
		}
	}

	for _, allowedOrigin := range allowedOrigins {
		if allowedCanon, ok := canonicalOrigin(allowedOrigin); ok {
			isDefaultLocalhost := allowedCanon == strings.ToLower(config.DefaultWebAuthnRPOrigin)
			if !isDefaultLocalhost || isLocalhostHost(r.Host) {
				if originCanon == allowedCanon {
					return nil
				}
			}
		}
	}
	return domain.ErrForbidden("csrf_origin_mismatch", fmt.Sprintf("Origin %q does not match allowed origin", origin))
}

func canonicalOrigin(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "?#") {
		return "", false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return "", false
	}
	if u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	return scheme + "://" + strings.ToLower(u.Host), true
}

func isLocalhostHost(hostPort string) bool {
	raw := strings.TrimSpace(hostPort)
	if raw == "" {
		return false
	}
	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	}
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	return strings.EqualFold(host, "localhost") || host == "127.0.0.1" || host == "::1"
}

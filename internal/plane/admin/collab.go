package admin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/gorilla/websocket"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/collab"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
)

const collabTokenMintRateLimitPerMin = 60

// registerCollabWebSocketRoutes mounts the Admin Plane WebSocket endpoints OUTSIDE
// httpx.Idempotency (which buffers responses and breaks http.Hijacker) and OUTSIDE
// RequireAdminUser (because browser WebSockets authenticate via single-use ?ticket=...
// or HttpOnly session cookie with strict Origin validation).
func registerCollabWebSocketRoutes(r chi.Router, engine *core.Engine) {
	r.Get("/admin-api/v1/sites/{siteSlug}/collections/{postType}/entries/{id}/collab", func(w http.ResponseWriter, r *http.Request) {
		handleCollabWS(w, r, engine, false)
	})
	r.Get("/admin-api/v1/sites/{siteSlug}/singletons/{slug}/collab", func(w http.ResponseWriter, r *http.Request) {
		handleCollabWS(w, r, engine, true)
	})
}

// registerCollabHTTPRoutes mounts authenticated Admin Plane collaboration ticket and
// presence endpoints inside RequireAdminUser and OUTSIDE httpx.Idempotency so single-use
// tickets are never cached in idempotency receipts.
func registerCollabHTTPRoutes(authed chi.Router, engine *core.Engine) {
	authed.Post("/admin-api/v1/sites/{siteSlug}/collections/{postType}/entries/{id}/collab-token", func(w http.ResponseWriter, r *http.Request) {
		handleCollabToken(w, r, engine, false)
	})
	authed.Get("/admin-api/v1/sites/{siteSlug}/collections/{postType}/entries/{id}/presence", func(w http.ResponseWriter, r *http.Request) {
		handleCollabPresence(w, r, engine, false)
	})

	authed.Post("/admin-api/v1/sites/{siteSlug}/singletons/{slug}/collab-token", func(w http.ResponseWriter, r *http.Request) {
		handleCollabToken(w, r, engine, true)
	})
	authed.Get("/admin-api/v1/sites/{siteSlug}/singletons/{slug}/presence", func(w http.ResponseWriter, r *http.Request) {
		handleCollabPresence(w, r, engine, true)
	})
}

func resolveCollabTarget(r *http.Request, engine *core.Engine, isSingleton bool) (*domain.Site, *domain.Entry, string, error) {
	siteSlug := chi.URLParam(r, "siteSlug")
	locale := r.URL.Query().Get("locale")

	site, err := engine.GetSite(r.Context(), siteSlug)
	if err != nil {
		return nil, nil, "", err
	}
	if isSingleton {
		slug := chi.URLParam(r, "slug")
		entry, err := engine.GetSingleton(r.Context(), siteSlug, slug, locale)
		if err != nil {
			return nil, nil, "", err
		}
		return site, entry, slug, nil
	}
	postType := chi.URLParam(r, "postType")
	id := chi.URLParam(r, "id")
	entry, err := engine.GetEntry(r.Context(), siteSlug, postType, id, locale)
	if err != nil {
		return nil, nil, "", err
	}
	return site, entry, postType, nil
}

func computeCollabIdentity(au *core.AuthenticatedUser, entry *domain.Entry, isSingleton bool) collab.PeerIdentity {
	if au == nil || au.User == nil {
		return collab.PeerIdentity{
			UserID:  "admin-user",
			Name:    "Admin User",
			Role:    auth.RoleOwner,
			CanEdit: true,
		}
	}
	u := au.User
	name := strings.TrimSpace(u.DisplayName)
	if name == "" {
		name = u.Email
	}
	var canEdit bool
	if isSingleton {
		canEdit = auth.RoleHasCapability(u.Role, auth.CapEntryEditAll)
	} else {
		canEdit = auth.CanUserEditEntry(u.Role, u.ID, entry.CreatedBy.ID)
	}
	sessID := ""
	if au.Session != nil {
		sessID = au.Session.ID
	}
	return collab.PeerIdentity{
		UserID:        u.ID,
		SessionID:     sessID,
		Name:          name,
		Email:         u.Email,
		Role:          u.Role,
		AvatarAssetID: u.AvatarAssetID,
		CanEdit:       canEdit,
	}
}

func checkCollabRateLimit(w http.ResponseWriter, r *http.Request, engine *core.Engine, au *core.AuthenticatedUser, kindLabel string) bool {
	rateKey := "ip:" + httpx.ClientIPForConfig(r, engine.Config())
	if au != nil && au.User != nil && au.User.ID != "" {
		rateKey = "user:" + au.User.ID
	}
	if allowed, retryAfter := engine.CheckWindowRateLimit(r.Context(), "collab_token:"+rateKey, collabTokenMintRateLimitPerMin, time.Minute); !allowed {
		if retryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		}
		httpx.WriteError(w, domain.ErrRateLimited(fmt.Sprintf("too many collaboration %s requests; retry after %d seconds", kindLabel, retryAfter)))
		return false
	}
	return true
}

func handleCollabToken(w http.ResponseWriter, r *http.Request, engine *core.Engine, isSingleton bool) {
	setNoStoreHeaders(w)

	if err := httpx.CheckAdminCapability(r, auth.CapEntryRead); err != nil {
		httpx.WriteError(w, err)
		return
	}
	ptParam := chi.URLParam(r, "postType")
	if isSingleton {
		ptParam = chi.URLParam(r, "slug")
	}
	if err := httpx.CheckAdminPostType(r, ptParam); err != nil {
		httpx.WriteError(w, err)
		return
	}

	au := httpx.AuthUserFromContext(r.Context())
	if !checkCollabRateLimit(w, r, engine, au, "token") {
		return
	}

	site, entry, _, err := resolveCollabTarget(r, engine, isSingleton)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}

	identity := computeCollabIdentity(au, entry, isSingleton)
	ticket, err := engine.MintCollabTicketContext(r.Context(), site.ID, entry.ID, identity)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}

	var wsPath string
	if isSingleton {
		wsPath = fmt.Sprintf("/admin-api/v1/sites/%s/singletons/%s/collab",
			url.PathEscape(site.Slug),
			url.PathEscape(ptParam),
		)
		if locale := strings.TrimSpace(r.URL.Query().Get("locale")); locale != "" {
			wsPath += "?locale=" + url.QueryEscape(locale)
		}
	} else {
		wsPath = fmt.Sprintf("/admin-api/v1/sites/%s/collections/%s/entries/%s/collab",
			url.PathEscape(site.Slug),
			url.PathEscape(ptParam),
			url.PathEscape(entry.ID),
		)
	}

	httpx.WriteJSON(w, http.StatusCreated, map[string]any{
		"ticket":    ticket.Token,
		"expiresAt": ticket.ExpiresAt,
		"canEdit":   ticket.CanEdit,
		"wsPath":    wsPath,
	})
}

func handleCollabPresence(w http.ResponseWriter, r *http.Request, engine *core.Engine, isSingleton bool) {
	if err := httpx.CheckAdminCapability(r, auth.CapEntryRead); err != nil {
		httpx.WriteError(w, err)
		return
	}
	ptParam := chi.URLParam(r, "postType")
	if isSingleton {
		ptParam = chi.URLParam(r, "slug")
	}
	if err := httpx.CheckAdminPostType(r, ptParam); err != nil {
		httpx.WriteError(w, err)
		return
	}

	site, entry, _, err := resolveCollabTarget(r, engine, isSingleton)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}

	editors := engine.ListEntryPresence(site.ID, entry.ID)
	httpx.WriteJSON(w, http.StatusOK, map[string]any{
		"entryId": entry.ID,
		"editors": editors,
	})
}

func verifyLiveCollabPrincipal(
	ctx context.Context,
	engine *core.Engine,
	identity *collab.PeerIdentity,
	ptParam string,
	entry *domain.Entry,
	isSingleton bool,
) error {
	cfg := engine.Config()
	if !cfg.AuthRequired || identity == nil || identity.UserID == "" || identity.UserID == "admin-user" {
		return nil
	}
	// Verify backing session is still active (not revoked, rotated, or expired) if present.
	if identity.SessionID != "" && engine.Store() != nil && engine.Store().Users() != nil {
		sess, sErr := engine.Store().Users().GetSessionByID(ctx, identity.SessionID)
		if sErr != nil || sess == nil || sess.RevokedAt != nil || sess.RotatedAt != nil || !sess.ExpiresAt.After(engine.Now()) || sess.UserID != identity.UserID {
			return domain.ErrUnauthorizedCode("session_revoked", "session has been revoked or expired")
		}
	}
	liveUser, uErr := engine.GetUser(ctx, identity.UserID)
	if uErr != nil || liveUser == nil || liveUser.Status != domain.UserStatusActive {
		return domain.ErrUnauthorizedCode("user_disabled", "user account is not active")
	}
	if !auth.RoleHasCapability(liveUser.Role, auth.CapEntryRead) {
		return domain.ErrForbidden("insufficient_permissions", fmt.Sprintf("role %q lacks required capability %q", liveUser.Role, auth.CapEntryRead))
	}
	if !auth.UserAllowedPostType(liveUser.AllowedPostTypes, ptParam) {
		return domain.ErrForbidden("post_type_not_allowed", fmt.Sprintf("user is not permitted to access post type %q", ptParam))
	}
	identity.Role = liveUser.Role
	if isSingleton {
		identity.CanEdit = auth.RoleHasCapability(liveUser.Role, auth.CapEntryEditAll)
	} else {
		identity.CanEdit = auth.CanUserEditEntry(liveUser.Role, liveUser.ID, entry.CreatedBy.ID)
	}
	return nil
}

func handleCollabWS(w http.ResponseWriter, r *http.Request, engine *core.Engine, isSingleton bool) {
	cfg := engine.Config()

	// Reject cross-site WebSocket requests BEFORE consuming any single-use ticket or upgrading.
	if err := checkCollabOrigin(r, cfg, false); err != nil {
		httpx.WriteError(w, err)
		return
	}

	ptParam := chi.URLParam(r, "postType")
	if isSingleton {
		ptParam = chi.URLParam(r, "slug")
	}

	var (
		site     *domain.Site
		entry    *domain.Entry
		identity collab.PeerIdentity
	)

	ticketParam := strings.TrimSpace(r.URL.Query().Get("ticket"))
	if ticketParam != "" {
		// Validate ticket existence/expiry before entry lookup to prevent unauthenticated entry probing.
		if err := engine.PeekCollabTicketContext(r.Context(), ticketParam); err != nil {
			httpx.WriteError(w, domain.ErrUnauthorizedCode("invalid_collab_ticket", "collaboration ticket is invalid, expired, or already used"))
			return
		}
		var err error
		site, entry, _, err = resolveCollabTarget(r, engine, isSingleton)
		if err != nil {
			// Burn the single-use ticket and return a uniform 403 scope mismatch on missing
			// targets so a ticket bound to one entry cannot be used as a 404 vs 403 existence oracle.
			var apiErr *domain.APIError
			if errors.As(err, &apiErr) && apiErr.Status == http.StatusNotFound {
				_, burnErr := engine.ConsumeCollabTicketContext(r.Context(), ticketParam, "", "")
				if errors.Is(burnErr, collab.ErrTicketScopeMismatch) {
					httpx.WriteError(w, domain.ErrForbidden("collab_ticket_scope_mismatch", "collaboration ticket is not valid for this entry"))
					return
				}
				httpx.WriteError(w, domain.ErrUnauthorizedCode("invalid_collab_ticket", "collaboration ticket is invalid, expired, or already used"))
				return
			}
			httpx.WriteError(w, err)
			return
		}
		consumed, err := engine.ConsumeCollabTicketContext(r.Context(), ticketParam, site.ID, entry.ID)
		if err != nil {
			if errors.Is(err, collab.ErrTicketScopeMismatch) {
				httpx.WriteError(w, domain.ErrForbidden("collab_ticket_scope_mismatch", "collaboration ticket is not valid for this entry"))
				return
			}
			httpx.WriteError(w, domain.ErrUnauthorizedCode("invalid_collab_ticket", "collaboration ticket is invalid, expired, or already used"))
			return
		}
		identity = consumed.Identity
		identity.CanEdit = consumed.CanEdit
		// Re-verify live session, user status, role, and post-type access at WebSocket upgrade time.
		if err := verifyLiveCollabPrincipal(r.Context(), engine, &identity, ptParam, entry, isSingleton); err != nil {
			httpx.WriteError(w, err)
			return
		}
	} else {
		cookieTok := ""
		if c, err := r.Cookie(httpx.CookieAccessToken); err == nil {
			cookieTok = strings.TrimSpace(c.Value)
		}
		if cookieTok == "" {
			if cfg.AuthRequired {
				httpx.WriteError(w, domain.ErrUnauthorizedCode("unauthorized", "Admin authentication or collaboration ticket required"))
				return
			}
			if !checkCollabRateLimit(w, r, engine, nil, "connection") {
				return
			}
			var err error
			site, entry, _, err = resolveCollabTarget(r, engine, isSingleton)
			if err != nil {
				httpx.WriteError(w, err)
				return
			}
			identity = computeCollabIdentity(nil, entry, isSingleton)
		} else {
			// Cookie-authenticated WebSockets strictly require an allowed Origin header.
			if err := checkCollabOrigin(r, cfg, true); err != nil {
				httpx.WriteError(w, err)
				return
			}
			au, err := engine.AuthenticateAccessToken(r.Context(), cookieTok)
			if err != nil {
				httpx.WriteError(w, err)
				return
			}
			if !auth.RoleHasCapability(au.User.Role, auth.CapEntryRead) {
				httpx.WriteError(w, domain.ErrForbidden("insufficient_permissions", fmt.Sprintf("role %q lacks required capability %q", au.User.Role, auth.CapEntryRead)))
				return
			}
			if !auth.UserAllowedPostType(au.User.AllowedPostTypes, ptParam) {
				httpx.WriteError(w, domain.ErrForbidden("post_type_not_allowed", fmt.Sprintf("user is not permitted to access post type %q", ptParam)))
				return
			}
			if !checkCollabRateLimit(w, r, engine, au, "connection") {
				return
			}
			site, entry, _, err = resolveCollabTarget(r, engine, isSingleton)
			if err != nil {
				httpx.WriteError(w, err)
				return
			}
			identity = computeCollabIdentity(au, entry, isSingleton)
		}
	}

	upgrader := websocket.Upgrader{
		ReadBufferSize:  4096,
		WriteBufferSize: 4096,
		CheckOrigin: func(req *http.Request) bool {
			return checkCollabOrigin(req, cfg, false) == nil
		},
		Error: func(rw http.ResponseWriter, _ *http.Request, status int, reason error) {
			msg := "websocket upgrade failed"
			if reason != nil {
				msg = reason.Error()
			}
			switch status {
			case http.StatusForbidden:
				httpx.WriteError(rw, domain.ErrForbidden("origin_not_allowed", msg))
			case http.StatusBadRequest:
				httpx.WriteError(rw, domain.ErrBadRequest("websocket_upgrade_failed", msg))
			default:
				httpx.WriteError(rw, &domain.APIError{
					Status:  status,
					Code:    "websocket_upgrade_failed",
					Message: msg,
					Applied: false,
				})
			}
		},
	}

	// Clear any residual HTTP read/write deadlines before hijacking the connection
	// so long-lived collaboration WebSockets are never severed.
	httpx.ClearDeadlines(w)
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	// Post-join verification closes the revocation TOCTOU window between HTTP auth check
	// and Hub room registration: any revocation before join is caught here; any revocation
	// after join sees the registered peer in Hub.rooms.
	postJoinVerify := buildPostJoinCollabVerifier(r.Context(), engine, identity, ptParam, entry, isSingleton)

	_ = engine.CollabHub().ServeConnWithVerifierContext(r.Context(), conn, collab.RoomMeta{
		SiteID:       site.ID,
		EntryID:      entry.ID,
		EntryVersion: entry.Version,
		EntryETag:    entry.ETag,
		EntryStatus:  entry.Status,
	}, identity, postJoinVerify)
}

func buildPostJoinCollabVerifier(
	parentCtx context.Context,
	engine *core.Engine,
	identity collab.PeerIdentity,
	ptParam string,
	entry *domain.Entry,
	isSingleton bool,
) func() error {
	cfg := engine.Config()
	if !cfg.AuthRequired || identity.UserID == "" || identity.UserID == "admin-user" {
		return nil
	}
	detached := context.WithoutCancel(parentCtx)
	return func() error {
		idCopy := identity
		vCtx, cancel := context.WithTimeout(detached, 3*time.Second)
		defer cancel()
		if err := verifyLiveCollabPrincipal(vCtx, engine, &idCopy, ptParam, entry, isSingleton); err != nil {
			return err
		}
		if idCopy.CanEdit != identity.CanEdit || idCopy.Role != identity.Role {
			return domain.ErrForbidden("permissions_changed", "user collaboration permissions changed during connection setup")
		}
		return nil
	}
}

func isTrustedProxyPeer(r *http.Request, cfg config.Config) bool {
	if !cfg.TrustProxyHeaders {
		return false
	}
	raw := strings.TrimSpace(r.RemoteAddr)
	if raw == "" {
		return false
	}
	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	}
	host = strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(host), "]"), "[")
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	for _, pfx := range httpx.ParseTrustedProxyPrefixes(cfg.TrustedProxyCIDRs) {
		if pfx.Contains(addr) {
			return true
		}
	}
	return false
}

func checkCollabOrigin(r *http.Request, cfg config.Config, requireOrigin bool) error {
	if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); strings.EqualFold(sfs, "cross-site") {
		return domain.ErrForbidden("origin_not_allowed", "cross-site WebSocket connections are not allowed")
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		if requireOrigin {
			return domain.ErrForbidden("origin_missing", "Origin header is required for cookie-authenticated WebSocket connections")
		}
		return nil
	}
	originCanon, originHost, ok := parseCanonicalOrigin(origin)
	if !ok {
		return domain.ErrForbidden("origin_not_allowed", "invalid Origin header")
	}

	// 1. Same-host origin match. Honor X-Forwarded-Proto ONLY from trusted reverse proxies.
	reqHost := strings.ToLower(strings.TrimSpace(r.Host))
	if reqHost != "" {
		reqScheme := "http"
		forwardedHTTPS := isTrustedProxyPeer(r, cfg) && strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
		if r.TLS != nil || cfg.CookieSecure || forwardedHTTPS {
			reqScheme = "https"
		}
		if originCanon == reqScheme+"://"+reqHost {
			return nil
		}
	}

	// 2. Configured WebAuthnRPOrigin match.
	if allowedCanon, _, ok := parseCanonicalOrigin(cfg.WebAuthnRPOrigin); ok {
		isDefaultLocalhost := allowedCanon == strings.ToLower(config.DefaultWebAuthnRPOrigin)
		if !isDefaultLocalhost || isLoopbackHost(r.Host) || !cfg.CookieSecure {
			if originCanon == allowedCanon {
				return nil
			}
		}
	}

	// 3. Local development loopback origins allowed when CookieSecure is disabled.
	if !cfg.CookieSecure && isLoopbackHost(originHost) {
		return nil
	}

	return domain.ErrForbidden("origin_not_allowed", fmt.Sprintf("Origin %q is not allowed for collaboration WebSocket", origin))
}

func parseCanonicalOrigin(raw string) (canonical string, host string, ok bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, "?#") {
		return "", "", false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Host == "" {
		return "", "", false
	}
	if u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", false
	}
	lowerHost := strings.ToLower(u.Host)
	return scheme + "://" + lowerHost, lowerHost, true
}

func isLoopbackHost(hostPort string) bool {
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

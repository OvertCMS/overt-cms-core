package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/openapi"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

const (
	cookieOIDCState    = "overtcms_oidc_state"
	adminAuthRateLimit = 30
)

var previewTokenRedactRe = regexp.MustCompile(`pv_[A-Za-z0-9_-]{8,}`)

func sanitizeURLOrigin(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func sanitizeURLHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host
}

func buildRuntimeStatus(engine *core.Engine) map[string]any {
	cfg := engine.Config()
	driver := cfg.MediaDriver
	if driver == "" {
		driver = config.MediaDriverLocal
	}
	mediaInfo := map[string]any{
		"driver":            driver,
		"cdnUrlTemplate":    cfg.MediaCDNURLTemplate,
		"maxDirectBytes":    cfg.MediaMaxDirectBytes,
		"maxPresignedBytes": cfg.MediaMaxPresignedBytes,
	}
	if driver == config.MediaDriverLocal {
		mediaInfo["localDir"] = cfg.MediaLocalDir
	} else {
		mediaInfo["s3Endpoint"] = sanitizeURLOrigin(cfg.S3Endpoint)
		mediaInfo["s3Region"] = cfg.S3Region
		mediaInfo["s3Bucket"] = cfg.S3Bucket
		mediaInfo["s3ForcePathStyle"] = cfg.S3ForcePathStyle
	}
	return map[string]any{
		"version":   engine.Version(),
		"planes":    cfg.Planes,
		"splitMode": cfg.IsSplitMode(),
		"database": map[string]any{
			"driver": cfg.DBDriver,
		},
		"media": mediaInfo,
		"cache": map[string]any{
			"redisEnabled": strings.TrimSpace(cfg.RedisURL) != "",
		},
		"cdnPurge": map[string]any{
			"enabled":     strings.TrimSpace(cfg.CDNPurgeWebhookURL) != "",
			"webhookHost": sanitizeURLHost(cfg.CDNPurgeWebhookURL),
			"signed":      strings.TrimSpace(cfg.CDNPurgeSecret) != "",
		},
		"auth": map[string]any{
			"authRequired":           cfg.AuthRequired,
			"deliveryRequireApiKey":  cfg.DeliveryRequireAPIKey,
			"cookieSecure":           cfg.CookieSecure,
			"accessTokenTtlSeconds":  int(cfg.AccessTokenTTL.Seconds()),
			"refreshTokenTtlSeconds": int(cfg.RefreshTokenTTL.Seconds()),
			"stepUpMfaTtlSeconds":    int(cfg.StepUpMFATTL.Seconds()),
			"webauthnRpId":           cfg.WebAuthnRPID,
			"webauthnRpOrigin":       cfg.WebAuthnRPOrigin,
			"oidcEnabled":            strings.TrimSpace(cfg.OIDCIssuer) != "",
			"oidcIssuer":             cfg.OIDCIssuer,
		},
		"worker": map[string]any{
			"enabled":                cfg.HasPlane(config.PlaneWorker),
			"pollIntervalSeconds":    int(cfg.WorkerPollInterval.Seconds()),
			"webhookAllowPrivateIps": cfg.WebhookAllowPrivateIPs,
		},
		"collab": map[string]any{
			"enabled":  true,
			"protocol": "yjs-v1+presence",
		},
		"smtp":    buildSMTPRuntimeStatus(engine, cfg),
		"managed": engine.ManagedInfo(),
	}
}

func buildSMTPRuntimeStatus(engine *core.Engine, cfg config.Config) map[string]any {
	st := engine.SMTPStatus()
	info := map[string]any{
		"configured":   st.Configured,
		"verified":     st.Verified,
		"hasAuth":      st.HasAuth,
		"adminBaseUrl": cfg.AdminBaseURL,
	}
	if st.VerifiedAt != nil {
		info["verifiedAt"] = st.VerifiedAt
	}
	if st.LastError != "" {
		info["lastError"] = st.LastError
	}
	if st.Host != "" {
		info["host"] = st.Host
	}
	if st.Port != 0 {
		info["port"] = st.Port
	}
	if st.From != "" {
		info["from"] = st.From
	}
	if st.TLSMode != "" {
		info["tlsMode"] = st.TLSMode
	}
	return info
}

func adminSiteSlugResolver(r *http.Request) string {
	return chi.URLParam(r, "siteSlug")
}

func setNoStoreHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
}

func writeSiteExport(ctx context.Context, stageMu *sync.Mutex, w http.ResponseWriter, filename string, export func(context.Context, io.Writer) error) {
	// Serialize staged temp-file exports per router so concurrent requests cannot double-fill
	// a small RAM-backed /tmp mount before the first export is removed.
	if stageMu != nil {
		stageMu.Lock()
		defer stageMu.Unlock()
	}

	// Finish validation before committing a successful download to the client.
	archive, err := os.CreateTemp("", "overtcms-export-*.ndjson")
	if err != nil {
		httpx.WriteError(w, domain.ErrInternal("failed to stage site export", err))
		return
	}
	defer os.Remove(archive.Name())
	defer archive.Close()
	if err := export(ctx, archive); err != nil {
		httpx.WriteError(w, err)
		return
	}
	size, err := archive.Seek(0, io.SeekCurrent)
	if err == nil {
		_, err = archive.Seek(0, io.SeekStart)
	}
	if err != nil {
		httpx.WriteError(w, domain.ErrInternal("failed to read completed site export", err))
		return
	}
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	sw := &ndjsonStreamWriter{w: w, filename: filename}
	if _, err := io.Copy(sw, archive); err != nil {
		slog.Error("site_export_stream_failed", slog.String("filename", filename), slog.Any("error", err))
	}
}

type ndjsonStreamWriter struct {
	w           http.ResponseWriter
	filename    string
	wroteHeader bool
}

func (sw *ndjsonStreamWriter) ensureHeaders() {
	if !sw.wroteHeader {
		sw.w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
		sw.w.Header().Set("Content-Disposition", `attachment; filename="`+sw.filename+`"`)
		sw.w.WriteHeader(http.StatusOK)
		sw.wroteHeader = true
	}
}

func (sw *ndjsonStreamWriter) Write(p []byte) (int, error) {
	sw.ensureHeaders()
	return sw.w.Write(p)
}

func checkAdminAuthRateLimit(w http.ResponseWriter, r *http.Request, engine *core.Engine) bool {
	retryAfter, err := engine.CheckAuthRateLimit(r.Context(), "admin_auth", httpx.ClientIPForConfig(r, engine.Config()), adminAuthRateLimit)
	if err != nil {
		if retryAfter > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		}
		httpx.WriteError(w, err)
		return false
	}
	return true
}

func clearOIDCStateCookie(w http.ResponseWriter, engine *core.Engine) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure is configurable via CookieSecure (true by default in production); HttpOnly and SameSite=Lax are enforced
		Name:     cookieOIDCState,
		Value:    "",
		Path:     "/admin-api/v1/auth/oidc",
		HttpOnly: true,
		Secure:   engine.Config().CookieSecure,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Unix(0, 0).UTC(),
		MaxAge:   -1,
	})
}

func redactOperationPreviewTokens(op *domain.Operation) *domain.Operation {
	if op == nil || len(op.ResponseBody) == 0 || !bytes.Contains(op.ResponseBody, []byte("pv_")) {
		return op
	}
	cp := *op
	cp.ResponseBody = json.RawMessage(previewTokenRedactRe.ReplaceAll(op.ResponseBody, []byte("[REDACTED_PREVIEW_TOKEN]")))
	return &cp
}

func filterAdminPostTypes(r *http.Request, postTypes []schema.PostType) []schema.PostType {
	au := httpx.AuthUserFromContext(r.Context())
	if au == nil || au.User == nil || len(au.User.AllowedPostTypes) == 0 {
		return postTypes
	}
	filtered := make([]schema.PostType, 0, len(postTypes))
	for _, pt := range postTypes {
		if auth.UserAllowedPostType(au.User.AllowedPostTypes, pt.Slug) {
			filtered = append(filtered, pt)
		}
	}
	return filtered
}

func checkAdminAllowedPostTypesSubset(au *core.AuthenticatedUser, requested []string) error {
	if au == nil || au.User == nil || len(au.User.AllowedPostTypes) == 0 {
		return nil
	}
	callerAllowed := make(map[string]struct{}, len(au.User.AllowedPostTypes))
	for _, pt := range au.User.AllowedPostTypes {
		t := strings.TrimSpace(pt)
		if t == "*" {
			return nil
		}
		if t != "" {
			callerAllowed[t] = struct{}{}
		}
	}
	if len(callerAllowed) == 0 {
		return nil
	}
	cleaned := make([]string, 0, len(requested))
	for _, pt := range requested {
		t := strings.TrimSpace(pt)
		if t != "" {
			cleaned = append(cleaned, t)
		}
	}
	if len(cleaned) == 0 {
		return domain.ErrForbidden("post_type_not_allowed", "restricted users cannot assign unrestricted allowedPostTypes")
	}
	for _, pt := range cleaned {
		if pt == "*" {
			return domain.ErrForbidden("post_type_not_allowed", "restricted users cannot assign wildcard allowedPostTypes")
		}
		if _, ok := callerAllowed[pt]; !ok {
			return domain.ErrForbidden("post_type_not_allowed", "cannot assign post type outside caller's allowedPostTypes")
		}
	}
	return nil
}

func requireUnrestrictedAdmin(au *core.AuthenticatedUser) error {
	if au == nil || au.User == nil || len(au.User.AllowedPostTypes) == 0 {
		return nil
	}
	for _, pt := range au.User.AllowedPostTypes {
		if strings.TrimSpace(pt) == "*" {
			return nil
		}
	}
	return domain.ErrForbidden("post_type_not_allowed", "restricted users with scoped allowedPostTypes cannot perform site-wide operations")
}

// NewRouter builds a standalone Admin Plane router.
func NewRouter(engine *core.Engine, logger *slog.Logger) chi.Router {
	r := httpx.NewBaseRouterWithConfig("admin", engine.Config(), logger)
	httpx.RegisterHealthRoutes(r, engine)
	RegisterRoutes(r, engine)
	return r
}

// RegisterRoutes mounts strictly Admin Plane routes onto r. Each area lives in its own
// routes_*.go file; this function is the single map of what is public vs. authenticated.
func RegisterRoutes(r chi.Router, engine *core.Engine) {
	// --- Public routes (no session required) ---
	r.Group(func(pub chi.Router) {
		pub.Use(httpx.RequestTimeout(httpx.DefaultAPITimeout))

		registerPublicAuthRoutes(pub, engine) // routes_auth_public.go

		// OpenAPI 3.1 description of this plane. Public: it describes endpoint shapes only (the same
		// information is in the open-source code) and lets admin UIs and tools bootstrap clients.
		pub.Get("/admin-api/v1/openapi.json", openapi.Handler(openapi.Admin))
	})

	// Signed local-storage streaming upload target (authenticated via HMAC query token, outside Idempotency buffering).
	r.With(httpx.RequestTimeout(httpx.DefaultLongRunningTimeout)).Put("/admin-api/v1/sites/{siteSlug}/media/{id}/upload", func(w http.ResponseWriter, r *http.Request) {
		httpx.HandleMediaLocalUpload(w, r, engine, chi.URLParam(r, "siteSlug"), chi.URLParam(r, "id"))
	})

	// Real-time collaboration WebSocket endpoints (outside RequestTimeout and Idempotency buffering
	// so http.Hijacker works and long-lived connections are never severed).
	registerCollabWebSocketRoutes(r, engine) // collab.go

	// --- Authenticated routes (human JWT / cookie + RBAC) ---
	r.Group(func(authed chi.Router) {
		authed.Use(httpx.RequireAdminUser(engine))

		// Standard Admin API routes (DefaultAPITimeout).
		authed.Group(func(std chi.Router) {
			std.Use(httpx.RequestTimeout(httpx.DefaultAPITimeout))
			std.Use(httpx.IfSchemaFingerprint(engine, func(r *http.Request) string {
				return chi.URLParam(r, "siteSlug")
			}))

			registerSessionRoutes(std, engine)  // routes_auth_session.go
			registerTeamRoutes(std, engine)     // routes_team.go
			registerAuditLogRoutes(std, engine) // routes_audit.go
			registerSiteRoutes(std, engine)     // routes_sites.go
			registerSystemRoutes(std, engine)   // routes_system.go
			registerAPIKeyRoutes(std, engine)   // routes_apikeys.go
			registerSchemaRoutes(std, engine)   // routes_schema.go
			registerRedirectRoutes(std, engine) // routes_redirects.go

			// Collaboration tickets & presence (outside Idempotency).
			registerCollabHTTPRoutes(std, engine) // collab.go

			registerContentRoutes(std, engine) // routes_content.go (entries via entryapi, operations, standard media)
			registerWebhookRoutes(std, engine) // routes_webhooks.go
			registerFormRoutes(std, engine)    // routes_forms.go
		})

		// Long-running Admin routes (DefaultLongRunningTimeout): portable export/import,
		// audit NDJSON export, and media upload/sideload/complete.
		siteExportStageMu := &sync.Mutex{}
		authed.Group(func(lr chi.Router) {
			lr.Use(httpx.RequestTimeout(httpx.DefaultLongRunningTimeout))

			registerPortableRoutes(lr, engine, siteExportStageMu) // routes_portable.go
			registerAuditLogExportRoute(lr, engine)               // routes_audit.go
			registerFormExportRoute(lr, engine)                   // routes_forms.go
			registerLongRunningMediaRoutes(lr, engine)            // routes_content.go
		})
	})
}

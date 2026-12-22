package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/openapi"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
)

// registerDiscoveryRoutes mounts the public discovery document, OpenAPI document and /llms.txt.
func registerDiscoveryRoutes(r chi.Router, engine *core.Engine) {
	// Public OpenAPI 3.1 description of the Agent Plane (endpoint shapes only; no site data).
	r.Get("/agent/v1/openapi.json", openapi.Handler(openapi.Agent))

	// Public discovery document (remains public even when AuthRequired is true).
	r.Get("/.well-known/agent-cms.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Vary", httpx.HeaderSiteSlug)
		site, err := engine.GetSite(r.Context(), httpx.ResolveSiteSlug(r, engine))
		if err != nil {
			httpx.WriteError(w, err)
			return
		}

		httpx.WriteJSON(w, http.StatusOK, DiscoveryDocument{
			ProtocolVersion:   core.ProtocolVersion,
			CMS:               "overt-cms-core",
			Version:           engine.Version(),
			SchemaVersion:     site.SchemaVersion,
			SchemaFingerprint: site.SchemaFingerprint,
			AgentWritesPaused: site.AgentWritesPaused,
			Capabilities: DiscoveryCapability{
				Discovery: true,
				MCP:       true,
				Batch:     true,
				DryRun:    true,
			},
			Endpoints: DiscoveryEndpoints{
				Discovery:   "/.well-known/agent-cms.json",
				LLMsTxt:     "/llms.txt",
				Prompt:      "/agent/v1/prompt",
				MCP:         "/mcp",
				Health:      "/agent/v1/health",
				Schema:      "/agent/v1/schema",
				Site:        "/agent/v1/site",
				Visibility:  "/agent/v1/visibility",
				Redirects:   "/agent/v1/redirects",
				Collections: "/agent/v1/collections",
				Singletons:  "/agent/v1/singletons",
				Operations:  "/agent/v1/operations",
				Media:       "/agent/v1/media",
				Forms:       "/agent/v1/forms",
			},
		})
	})

	// Compact Markdown site summary for LLMs & agent discovery (gated behind Delivery API key when DeliveryRequireAPIKey=true;
	// when a caller supplies an API key Bearer token, always authenticate and filter post types by allowedPostTypes).
	r.Group(func(llms chi.Router) {
		llms.Use(httpx.OptionalDeliveryAPIKey(engine))
		llms.Get("/llms.txt", func(w http.ResponseWriter, r *http.Request) {
			key := httpx.APIKeyFromContext(r.Context())
			if key == nil {
				if token, ok := httpx.BearerToken(r); ok && auth.IsAPIKeyPrefix(token) {
					authedKey, err := engine.AuthenticateAPIKey(r.Context(), token, httpx.ClientIPForConfig(r, engine.Config()))
					if err != nil {
						httpx.WriteError(w, err)
						return
					}
					site, sErr := engine.GetSite(r.Context(), httpx.ResolveSiteSlug(r, engine))
					if sErr != nil {
						httpx.WriteError(w, sErr)
						return
					}
					if authedKey.SiteID != site.ID {
						httpx.WriteError(w, domain.ErrForbidden("site_not_allowed", "API key is not authorized for this site"))
						return
					}
					if !auth.APIKeyHasScope(authedKey.Preset, authedKey.Scopes, auth.ScopeDeliveryRead) {
						httpx.WriteError(w, domain.ErrForbidden("insufficient_scope", "API key lacks delivery:read scope"))
						return
					}
					if retryAfter, rlErr := engine.CheckAPIKeyRateLimit(r.Context(), authedKey); rlErr != nil {
						if retryAfter > 0 {
							w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
						}
						httpx.WriteError(w, rlErr)
						return
					}
					key = authedKey
				}
			}
			siteSlug := httpx.ResolveSiteSlug(r, engine)
			var (
				doc string
				err error
			)
			if key == nil && engine.Config().AuthRequired {
				doc, _, err = engine.RenderPublicLLMsTxt(r.Context(), siteSlug, nil)
			} else {
				doc, err = engine.RenderLLMsTxtForKey(r.Context(), siteSlug, key)
			}
			if err != nil {
				httpx.WriteError(w, err)
				return
			}
			sum := sha256.Sum256([]byte(doc))
			etag := `"sha256:` + hex.EncodeToString(sum[:]) + `"`
			w.Header().Set("Vary", "Authorization, "+httpx.HeaderSiteSlug)
			if key != nil {
				w.Header().Set("Cache-Control", "private, no-store")
			} else {
				w.Header().Set("Cache-Control", "public, max-age=60, stale-while-revalidate=300")
			}
			w.Header().Set("ETag", etag)
			if httpx.IfNoneMatchMatches(r.Header.Get("If-None-Match"), etag) {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(doc)) //nolint:gosec // plain-text llms.txt response with explicit text/plain Content-Type and nosniff
		})
	})
}

// registerAgentInfoRoutes mounts the key-scoped agent prompt and authenticated health check.
func registerAgentInfoRoutes(authed chi.Router, engine *core.Engine) {
	// Tailored copy-pasteable SKILL.md / system prompt scoped to the caller API key.
	authed.Get("/agent/v1/prompt", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeSchemaRead); err != nil {
			httpx.WriteError(w, err)
			return
		}
		res, err := engine.RenderAgentPrompt(r.Context(), httpx.ResolveSiteSlug(r, engine), httpx.APIKeyFromContext(r.Context()))
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		w.Header().Set(httpx.HeaderSchemaFingerprint, res.SchemaFingerprint)
		format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
		accept := strings.ToLower(r.Header.Get("Accept"))
		if format == "json" || (format == "" && strings.Contains(accept, "application/json") && !strings.Contains(accept, "text/markdown")) {
			httpx.WriteJSON(w, http.StatusOK, res)
			return
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(res.Prompt)) //nolint:gosec // markdown prompt response with explicit text/markdown Content-Type and nosniff
	})

	authed.Get("/agent/v1/health", func(w http.ResponseWriter, r *http.Request) {
		status, err := engine.Ready(r.Context())
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		site, err := engine.GetSite(r.Context(), httpx.ResolveSiteSlug(r, engine))
		if err != nil {
			httpx.WriteError(w, err)
			return
		}

		httpx.WriteJSON(w, http.StatusOK, AgentHealthResponse{
			Status:            status.Status,
			Database:          status.Database,
			Driver:            status.Driver,
			Version:           status.Version,
			AgentWritesPaused: site.AgentWritesPaused,
			SchemaVersion:     site.SchemaVersion,
			SchemaFingerprint: site.SchemaFingerprint,
		})
	})
}

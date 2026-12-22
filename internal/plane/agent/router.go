package agent

import (
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/mcp"
	"github.com/OvertCMS/overt-cms-core/internal/plane/entryapi"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
)

// DiscoveryDocument is served at GET /.well-known/agent-cms.json.
type DiscoveryDocument struct {
	ProtocolVersion   string              `json:"protocolVersion"`
	CMS               string              `json:"cms"`
	Version           string              `json:"version"`
	SchemaVersion     int                 `json:"schemaVersion"`
	SchemaFingerprint string              `json:"schemaFingerprint"`
	AgentWritesPaused bool                `json:"agentWritesPaused"`
	Capabilities      DiscoveryCapability `json:"capabilities"`
	Endpoints         DiscoveryEndpoints  `json:"endpoints"`
}

// DiscoveryCapability advertises active Agent Plane capabilities.
type DiscoveryCapability struct {
	Discovery bool `json:"discovery"`
	MCP       bool `json:"mcp"`
	Batch     bool `json:"batch"`
	DryRun    bool `json:"dryRun"`
}

// DiscoveryEndpoints advertises available Agent Plane endpoint paths.
type DiscoveryEndpoints struct {
	Discovery   string `json:"discovery"`
	LLMsTxt     string `json:"llmsTxt"`
	Prompt      string `json:"prompt"`
	MCP         string `json:"mcp"`
	Health      string `json:"health"`
	Schema      string `json:"schema"`
	Site        string `json:"site"`
	Visibility  string `json:"visibility"`
	Redirects   string `json:"redirects"`
	Collections string `json:"collections"`
	Singletons  string `json:"singletons"`
	Operations  string `json:"operations"`
	Media       string `json:"media"`
	Forms       string `json:"forms"`
}

// agentUpdateSiteInput restricts Agent Plane site updates strictly to editorial/config fields.
// Control-plane settings such as agentWritesPaused are intentionally excluded.
type agentUpdateSiteInput struct {
	Name          *string   `json:"name"`
	BaseURL       *string   `json:"baseUrl"`
	Timezone      *string   `json:"timezone"`
	DefaultLocale *string   `json:"defaultLocale"`
	Locales       *[]string `json:"locales"`
	Instruction   *string   `json:"instruction"`
	ClearFields   []string  `json:"clearFields"`
}

// AgentHealthResponse is served at GET /agent/v1/health.
type AgentHealthResponse struct {
	Status            string `json:"status"`
	Database          string `json:"database"`
	Driver            string `json:"driver"`
	Version           string `json:"version"`
	AgentWritesPaused bool   `json:"agentWritesPaused"`
	SchemaVersion     int    `json:"schemaVersion"`
	SchemaFingerprint string `json:"schemaFingerprint"`
}

// checkUnrestrictedComponentKey refuses component mutations from API keys restricted to a
// subset of post types (components are shared across all post types).
func checkUnrestrictedComponentKey(r *http.Request) error {
	if key := httpx.APIKeyFromContext(r.Context()); key != nil && len(key.AllowedPostTypes) > 0 {
		if key.AllowedPostTypes["*"] != "write" {
			return domain.ErrForbidden("post_type_not_allowed", "API key with restricted allowedPostTypes cannot mutate shared components")
		}
	}
	return nil
}

// checkUnrestrictedSiteKey refuses site-wide reads ("read") or mutations ("write") from API keys
// whose allowedPostTypes wildcard does not grant that access level.
func checkUnrestrictedSiteKey(r *http.Request, access string) error {
	if key := httpx.APIKeyFromContext(r.Context()); key != nil && len(key.AllowedPostTypes) > 0 {
		lvl := key.AllowedPostTypes["*"]
		if access == "write" {
			if lvl != "write" {
				return domain.ErrForbidden("post_type_not_allowed", "API key with restricted allowedPostTypes cannot mutate site-wide settings, visibility, or redirects")
			}
		} else if lvl != "read" && lvl != "write" {
			return domain.ErrForbidden("post_type_not_allowed", "API key with restricted allowedPostTypes cannot access site-wide artifacts or redirects")
		}
	}
	return nil
}

// NewRouter builds a standalone Agent Plane router.
func NewRouter(engine *core.Engine, logger *slog.Logger) chi.Router {
	r := httpx.NewBaseRouterWithConfig("agent", engine.Config(), logger)
	httpx.RegisterHealthRoutes(r, engine)
	RegisterRoutes(r, engine)
	return r
}

// RegisterRoutes mounts strictly Agent Plane routes onto r.
// Agent Plane accepts scoped API keys ONLY (zero cookies, zero human login, zero user/role/key issuance endpoints).
func RegisterRoutes(r chi.Router, engine *core.Engine) {
	// --- Public routes ---
	r.Group(func(pub chi.Router) {
		pub.Use(httpx.RequestTimeout(httpx.DefaultAPITimeout))
		registerDiscoveryRoutes(pub, engine) // routes_discovery.go
	})

	// Signed local-storage streaming upload target (authenticated via HMAC query token, outside Bearer/Idempotency middleware).
	r.With(httpx.RequestTimeout(httpx.DefaultLongRunningTimeout)).Put("/agent/v1/media/{id}/upload", func(w http.ResponseWriter, r *http.Request) {
		httpx.HandleMediaLocalUpload(w, r, engine, httpx.ResolveSiteSlug(r, engine), chi.URLParam(r, "id"))
	})

	mcpServer := mcp.NewServer(engine, func(req *http.Request) *domain.APIKey {
		return httpx.APIKeyFromContext(req.Context())
	})

	// Optional Self-Hosted OAuth 2.1 for /mcp (disabled by default; enable via OVERTCMS_MCP_OAUTH_ENABLED=true).
	var shOAuth *mcp.SelfHostedOAuth
	var revokeCheck httpx.MCPTokenRevocationChecker
	if engine != nil && engine.Config().MCPOAuthEnabled {
		shOAuth = mcp.NewSelfHostedOAuth(engine)
		revokeCheck = shOAuth.IsGrantRevoked
		shOAuth.RegisterRoutes(r)
	}

	// Stateless Streamable HTTP CORS preflight on /mcp (public so browser MCP clients can negotiate headers).
	r.Options("/mcp", mcpServer.ServeHTTP)

	// Authenticated Agent API routes (/agent/v1/... and /mcp).
	r.Group(func(authed chi.Router) {
		authed.Use(httpx.RequireAgentAPIKeyWithOAuth(engine, revokeCheck))

		// Standard Agent API routes (DefaultAPITimeout).
		authed.Group(func(std chi.Router) {
			std.Use(httpx.RequestTimeout(httpx.DefaultAPITimeout))

			// Native 14-Tool Streamable HTTP MCP Server (same API key auth, bridge JWT, or opt-in OAuth 2.1).
			std.Post("/mcp", mcpServer.ServeHTTP)
			std.Delete("/mcp", mcpServer.ServeHTTP)

			registerAgentInfoRoutes(std, engine)  // routes_discovery.go
			registerSchemaReadRoutes(std, engine) // routes_schema.go
			registerSiteReadRoutes(std, engine)   // routes_site.go
			registerFormReadRoutes(std, engine)   // routes_forms.go

			// Site and schema mutations.
			std.Group(func(sw chi.Router) {
				sw.Use(httpx.Idempotency(engine, nil, httpx.AgentActorFromRequest))
				sw.Use(httpx.IfSchemaFingerprint(engine, nil))

				registerSiteWriteRoutes(sw, engine)   // routes_site.go
				registerSchemaWriteRoutes(sw, engine) // routes_schema.go
				registerFormWriteRoutes(sw, engine)   // routes_forms.go
			})

			// Entry, Reference Options, Batch, Singleton, Operations, and standard Media routes with
			// Idempotency-Key BEFORE If-Schema-Fingerprint so replays survive breaking schema drift.
			std.Group(func(ar chi.Router) {
				ar.Use(httpx.Idempotency(engine, nil, httpx.AgentActorFromRequest))
				ar.Use(httpx.IfSchemaFingerprint(engine, nil))

				// Entries, lifecycle, versions, reference options, preview tokens and singletons are
				// shared with the Admin Plane; entryPolicy supplies the API-key scope/allowlist checks.
				entryapi.Mount(ar, "/agent/v1", engine, &entryPolicy{engine: engine})

				registerOperationAndMediaRoutes(ar, engine) // routes_media.go
			})
		})

		// Long-running Agent media upload/sideload/complete routes (DefaultLongRunningTimeout).
		authed.Group(func(lr chi.Router) {
			lr.Use(httpx.RequestTimeout(httpx.DefaultLongRunningTimeout))
			lr.Use(httpx.Idempotency(engine, nil, httpx.AgentActorFromRequest))
			lr.Use(httpx.IfSchemaFingerprint(engine, nil))

			registerLongRunningMediaRoutes(lr, engine) // routes_media.go
		})
	})
}

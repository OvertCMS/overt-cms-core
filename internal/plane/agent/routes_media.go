package agent

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
)

// registerOperationAndMediaRoutes mounts own-actor operation lookups and standard media metadata routes.
func registerOperationAndMediaRoutes(ar chi.Router, engine *core.Engine) {
	// Operations lookup (strictly own actor only)
	ar.Get("/agent/v1/operations/{idempotencyKey}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeEntriesRead); err != nil {
			httpx.WriteError(w, err)
			return
		}
		siteSlug := httpx.ResolveSiteSlug(r, engine)
		key := chi.URLParam(r, "idempotencyKey")
		op, err := engine.GetOperationForActor(r.Context(), siteSlug, key, httpx.AgentActorFromRequest(r), false)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"operation": op})
	})

	// Media metadata & intent routes
	ar.Post("/agent/v1/media/upload-intent", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeMediaWrite); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := httpx.CheckAgentWriteAllowed(r, engine, true); err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.HandleMediaUploadIntent(w, r, engine, httpx.ResolveSiteSlug(r, engine), "/agent/v1/media", httpx.AgentActorFromRequest(r))
	})
	ar.Get("/agent/v1/media", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeMediaRead); err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.HandleMediaList(w, r, engine, httpx.ResolveSiteSlug(r, engine))
	})
	ar.Get("/agent/v1/media/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeMediaRead); err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.HandleMediaGet(w, r, engine, httpx.ResolveSiteSlug(r, engine), chi.URLParam(r, "id"))
	})
	ar.Patch("/agent/v1/media/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeMediaWrite); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := httpx.CheckAgentWriteAllowed(r, engine, true); err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.HandleMediaPatch(w, r, engine, httpx.ResolveSiteSlug(r, engine), chi.URLParam(r, "id"), httpx.AgentActorFromRequest(r))
	})
	ar.Delete("/agent/v1/media/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeMediaDelete); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := httpx.CheckAgentWriteAllowed(r, engine, true); err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.HandleMediaDelete(w, r, engine, httpx.ResolveSiteSlug(r, engine), chi.URLParam(r, "id"), httpx.AgentActorFromRequest(r), false)
	})
}

// registerLongRunningMediaRoutes mounts direct media upload/sideload and upload completion routes
// under the long-running request/write timeout.
func registerLongRunningMediaRoutes(ar chi.Router, engine *core.Engine) {
	ar.Post("/agent/v1/media", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeMediaWrite); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := httpx.CheckAgentWriteAllowed(r, engine, true); err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.HandleMediaUpload(w, r, engine, httpx.ResolveSiteSlug(r, engine), httpx.AgentActorFromRequest(r))
	})
	ar.Post("/agent/v1/media/{id}/complete", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeMediaWrite); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := httpx.CheckAgentWriteAllowed(r, engine, false); err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.HandleMediaComplete(w, r, engine, httpx.ResolveSiteSlug(r, engine), chi.URLParam(r, "id"), httpx.AgentActorFromRequest(r))
	})
}

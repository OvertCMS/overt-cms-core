package agent

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
)

// registerSiteReadRoutes mounts site settings, visibility and redirect reads (site:read).
func registerSiteReadRoutes(authed chi.Router, engine *core.Engine) {
	// Site Settings, SEO/AEO Visibility, and Redirects (Read: site:read)
	authed.Get("/agent/v1/site", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeSiteRead); err != nil {
			httpx.WriteError(w, err)
			return
		}
		site, err := engine.GetSite(r.Context(), httpx.ResolveSiteSlug(r, engine))
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		w.Header().Set(httpx.HeaderSchemaFingerprint, site.SchemaFingerprint)
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"site": site})
	})

	authed.Get("/agent/v1/visibility", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeSiteRead); err != nil {
			httpx.WriteError(w, err)
			return
		}
		view, err := engine.GetSiteVisibility(r.Context(), httpx.ResolveSiteSlug(r, engine))
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		out := *view
		if key := httpx.APIKeyFromContext(r.Context()); key != nil && len(key.AllowedPostTypes) > 0 {
			filtered := make([]core.ModelVisibilityOverview, 0, len(view.Models))
			for _, m := range view.Models {
				if auth.APIKeyAllowsPostType(key.AllowedPostTypes, m.Slug, "read") {
					filtered = append(filtered, m)
				}
			}
			out.Models = filtered
		}
		httpx.WriteJSON(w, http.StatusOK, &out)
	})

	authed.Get("/agent/v1/visibility/preview/{artifact}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeSiteRead); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := checkUnrestrictedSiteKey(r, "read"); err != nil {
			httpx.WriteError(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		res, err := engine.PreviewVisibilityArtifact(r.Context(), httpx.ResolveSiteSlug(r, engine), chi.URLParam(r, "artifact"))
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, res)
	})

	authed.Get("/agent/v1/redirects", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeSiteRead); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := checkUnrestrictedSiteKey(r, "read"); err != nil {
			httpx.WriteError(w, err)
			return
		}
		redirects, err := engine.ListRedirects(r.Context(), httpx.ResolveSiteSlug(r, engine))
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"redirects": redirects})
	})
}

// registerSiteWriteRoutes mounts site settings, visibility and redirect mutations
// (site:write + active agent writes).
func registerSiteWriteRoutes(sw chi.Router, engine *core.Engine) {
	// Site Settings, SEO/AEO Visibility, and Redirects (Write: site:write + active agent writes)
	sw.Patch("/agent/v1/site", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeSiteWrite); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := checkUnrestrictedSiteKey(r, "write"); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := httpx.CheckAgentWriteAllowed(r, engine, true); err != nil {
			httpx.WriteError(w, err)
			return
		}
		var input agentUpdateSiteInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		site, err := engine.UpdateSite(core.WithActor(r.Context(), httpx.AgentActorFromRequest(r)), httpx.ResolveSiteSlug(r, engine), core.UpdateSiteInput{
			Name:          input.Name,
			BaseURL:       input.BaseURL,
			Timezone:      input.Timezone,
			DefaultLocale: input.DefaultLocale,
			Locales:       input.Locales,
			Instruction:   input.Instruction,
			ClearFields:   input.ClearFields,
		})
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		w.Header().Set(httpx.HeaderSchemaFingerprint, site.SchemaFingerprint)
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"site": site})
	})

	sw.Patch("/agent/v1/visibility", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeSiteWrite); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := checkUnrestrictedSiteKey(r, "write"); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := httpx.CheckAgentWriteAllowed(r, engine, true); err != nil {
			httpx.WriteError(w, err)
			return
		}
		var input core.UpdateSiteVisibilityInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		view, err := engine.UpdateSiteVisibility(r.Context(), httpx.ResolveSiteSlug(r, engine), httpx.AgentActorFromRequest(r), input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, view)
	})

	sw.Post("/agent/v1/redirects", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeSiteWrite); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := checkUnrestrictedSiteKey(r, "write"); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := httpx.CheckAgentWriteAllowed(r, engine, true); err != nil {
			httpx.WriteError(w, err)
			return
		}
		var input core.UpsertRedirectInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		red, err := engine.CreateRedirect(r.Context(), httpx.ResolveSiteSlug(r, engine), httpx.AgentActorFromRequest(r), input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusCreated, map[string]any{"redirect": red})
	})

	sw.Delete("/agent/v1/redirects/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeSiteWrite); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := checkUnrestrictedSiteKey(r, "write"); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := httpx.CheckAgentWriteAllowed(r, engine, true); err != nil {
			httpx.WriteError(w, err)
			return
		}
		id := chi.URLParam(r, "id")
		if err := engine.DeleteRedirect(r.Context(), httpx.ResolveSiteSlug(r, engine), id, httpx.AgentActorFromRequest(r)); err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})
	})
}

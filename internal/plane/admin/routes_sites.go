package admin

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
)

// registerSiteRoutes mounts site settings, SEO/AEO visibility and the agent-writes kill switch.
func registerSiteRoutes(authed chi.Router, engine *core.Engine) {
	// --- Sites & Agent Kill Switch ---
	authed.Get("/admin-api/v1/sites", func(w http.ResponseWriter, r *http.Request) {
		sites, err := engine.ListSites(r.Context())
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{
			"sites":           sites,
			"defaultSiteSlug": engine.DefaultSiteSlug(),
			"maxSites":        engine.MaxSites(),
		})
	})

	authed.Post("/admin-api/v1/sites", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSiteManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		var input core.CreateSiteInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		ctx := core.WithActor(r.Context(), httpx.AdminActorFromRequest(r))
		site, err := engine.CreateSite(ctx, input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusCreated, map[string]any{"site": site})
	})

	authed.Get("/admin-api/v1/sites/trash", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSiteManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		sites, err := engine.ListDeletedSites(r.Context())
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"sites": sites})
	})

	authed.Get("/admin-api/v1/sites/{siteSlug}", func(w http.ResponseWriter, r *http.Request) {
		slug := chi.URLParam(r, "siteSlug")
		site, err := engine.GetSite(r.Context(), slug)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"site": site})
	})

	authed.Delete("/admin-api/v1/sites/{siteSlug}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSiteManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		slug := chi.URLParam(r, "siteSlug")
		ctx := core.WithActor(r.Context(), httpx.AdminActorFromRequest(r))
		if r.URL.Query().Get("permanent") == "true" {
			if err := engine.PurgeSite(ctx, slug); err != nil {
				httpx.WriteError(w, err)
				return
			}
			httpx.WriteJSON(w, http.StatusOK, map[string]any{"purged": true, "slug": slug})
			return
		}
		site, err := engine.TrashSite(ctx, slug)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"site": site})
	})

	authed.Post("/admin-api/v1/sites/{siteSlug}/restore", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSiteManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		slug := chi.URLParam(r, "siteSlug")
		ctx := core.WithActor(r.Context(), httpx.AdminActorFromRequest(r))
		site, err := engine.RestoreSite(ctx, slug)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"site": site})
	})

	authed.Patch("/admin-api/v1/sites/{siteSlug}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSiteManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		slug := chi.URLParam(r, "siteSlug")
		var input core.UpdateSiteInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if input.AgentWritesPaused != nil && !*input.AgentWritesPaused {
			if err := engine.VerifyStepUpMFA(r.Context(), httpx.AuthUserFromContext(r.Context())); err != nil {
				httpx.WriteError(w, err)
				return
			}
		}
		site, err := engine.UpdateSite(r.Context(), slug, input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"site": site})
	})

	// --- Site Visibility (SEO & AEO) ---
	authed.Get("/admin-api/v1/sites/{siteSlug}/visibility", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSiteManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		view, err := engine.GetSiteVisibility(r.Context(), chi.URLParam(r, "siteSlug"))
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, view)
	})

	authed.Patch("/admin-api/v1/sites/{siteSlug}/visibility", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSiteManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		var input core.UpdateSiteVisibilityInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		view, err := engine.UpdateSiteVisibility(r.Context(), chi.URLParam(r, "siteSlug"), httpx.AdminActorFromRequest(r), input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, view)
	})

	authed.Get("/admin-api/v1/sites/{siteSlug}/visibility/preview/{artifact}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSiteManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		setNoStoreHeaders(w)
		res, err := engine.PreviewVisibilityArtifact(r.Context(), chi.URLParam(r, "siteSlug"), chi.URLParam(r, "artifact"))
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, res)
	})

	authed.Post("/admin-api/v1/sites/{siteSlug}/agent-writes/pause", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSiteManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		site, err := engine.SetAgentWritesPaused(r.Context(), chi.URLParam(r, "siteSlug"), httpx.AdminActorFromRequest(r), true)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"site": site})
	})

	authed.Post("/admin-api/v1/sites/{siteSlug}/agent-writes/resume", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSiteManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := engine.VerifyStepUpMFA(r.Context(), httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		site, err := engine.SetAgentWritesPaused(r.Context(), chi.URLParam(r, "siteSlug"), httpx.AdminActorFromRequest(r), false)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"site": site})
	})
}

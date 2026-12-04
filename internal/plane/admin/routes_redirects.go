package admin

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
)

// registerRedirectRoutes mounts site redirect management.
func registerRedirectRoutes(authed chi.Router, engine *core.Engine) {
	// --- Redirects ---
	authed.Get("/admin-api/v1/sites/{siteSlug}/redirects", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapEntryRead); err != nil {
			httpx.WriteError(w, err)
			return
		}
		siteSlug := chi.URLParam(r, "siteSlug")
		redirects, err := engine.ListRedirects(r.Context(), siteSlug)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"redirects": redirects})
	})

	authed.Post("/admin-api/v1/sites/{siteSlug}/redirects", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSiteManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		var input core.UpsertRedirectInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		red, err := engine.CreateRedirect(r.Context(), chi.URLParam(r, "siteSlug"), httpx.AdminActorFromRequest(r), input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusCreated, map[string]any{"redirect": red})
	})

	authed.Delete("/admin-api/v1/sites/{siteSlug}/redirects/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSiteManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		id := chi.URLParam(r, "id")
		if err := engine.DeleteRedirect(r.Context(), chi.URLParam(r, "siteSlug"), id, httpx.AdminActorFromRequest(r)); err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})
	})
}

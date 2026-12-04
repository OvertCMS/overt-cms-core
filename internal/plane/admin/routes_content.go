package admin

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/plane/entryapi"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
)

// registerContentRoutes mounts the idempotent content group: shared entry routes
// (see entryapi), operation lookups, and standard media metadata routes.
func registerContentRoutes(authed chi.Router, engine *core.Engine) {
	// --- Entries, Lifecycle, Versions, Reference Options, Singletons, Operations, Media ---
	authed.Group(func(sr chi.Router) {
		sr.Use(httpx.Idempotency(engine, adminSiteSlugResolver, httpx.AdminActorFromRequest))

		// Entries, lifecycle, versions, reference options, preview tokens and singletons are
		// shared with the Agent Plane; entryPolicy supplies the role/ownership checks.
		entryapi.Mount(sr, "/admin-api/v1/sites/{siteSlug}", engine, &entryPolicy{engine: engine})

		sr.Get("/admin-api/v1/sites/{siteSlug}/operations/{idempotencyKey}", func(w http.ResponseWriter, r *http.Request) {
			if err := httpx.CheckAdminCapability(r, auth.CapEntryRead); err != nil {
				httpx.WriteError(w, err)
				return
			}
			siteSlug := chi.URLParam(r, "siteSlug")
			key := chi.URLParam(r, "idempotencyKey")
			allowAny := httpx.CheckAdminCapability(r, auth.CapAuditRead) == nil && requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())) == nil
			op, err := engine.GetOperationForActor(r.Context(), siteSlug, key, httpx.AdminActorFromRequest(r), allowAny)
			if err != nil {
				httpx.WriteError(w, err)
				return
			}
			httpx.WriteJSON(w, http.StatusOK, map[string]any{"operation": redactOperationPreviewTokens(op)})
		})

		// --- Media metadata & intent ---
		sr.Post("/admin-api/v1/sites/{siteSlug}/media/upload-intent", func(w http.ResponseWriter, r *http.Request) {
			if err := httpx.CheckAdminCapability(r, auth.CapMediaUpload); err != nil {
				httpx.WriteError(w, err)
				return
			}
			siteSlug := chi.URLParam(r, "siteSlug")
			httpx.HandleMediaUploadIntent(w, r, engine, siteSlug, "/admin-api/v1/sites/"+siteSlug+"/media", httpx.AdminActorFromRequest(r))
		})
		sr.Get("/admin-api/v1/sites/{siteSlug}/media", func(w http.ResponseWriter, r *http.Request) {
			if err := httpx.CheckAdminCapability(r, auth.CapMediaRead); err != nil {
				httpx.WriteError(w, err)
				return
			}
			httpx.HandleMediaList(w, r, engine, chi.URLParam(r, "siteSlug"))
		})
		sr.Get("/admin-api/v1/sites/{siteSlug}/media/{id}", func(w http.ResponseWriter, r *http.Request) {
			if err := httpx.CheckAdminCapability(r, auth.CapMediaRead); err != nil {
				httpx.WriteError(w, err)
				return
			}
			httpx.HandleMediaGet(w, r, engine, chi.URLParam(r, "siteSlug"), chi.URLParam(r, "id"))
		})
		sr.Patch("/admin-api/v1/sites/{siteSlug}/media/{id}", func(w http.ResponseWriter, r *http.Request) {
			if err := httpx.CheckAdminCapability(r, auth.CapMediaUpload); err != nil {
				httpx.WriteError(w, err)
				return
			}
			httpx.HandleMediaPatch(w, r, engine, chi.URLParam(r, "siteSlug"), chi.URLParam(r, "id"), httpx.AdminActorFromRequest(r))
		})
		sr.Delete("/admin-api/v1/sites/{siteSlug}/media/{id}", func(w http.ResponseWriter, r *http.Request) {
			if err := httpx.CheckAdminCapability(r, auth.CapMediaDelete); err != nil {
				httpx.WriteError(w, err)
				return
			}
			httpx.HandleMediaDelete(w, r, engine, chi.URLParam(r, "siteSlug"), chi.URLParam(r, "id"), httpx.AdminActorFromRequest(r), true)
		})
	})
}

// registerLongRunningMediaRoutes mounts direct media upload/sideload and upload completion routes
// under the long-running request/write timeout.
func registerLongRunningMediaRoutes(authed chi.Router, engine *core.Engine) {
	authed.Group(func(sr chi.Router) {
		sr.Use(httpx.Idempotency(engine, adminSiteSlugResolver, httpx.AdminActorFromRequest))

		sr.Post("/admin-api/v1/sites/{siteSlug}/media", func(w http.ResponseWriter, r *http.Request) {
			if err := httpx.CheckAdminCapability(r, auth.CapMediaUpload); err != nil {
				httpx.WriteError(w, err)
				return
			}
			httpx.HandleMediaUpload(w, r, engine, chi.URLParam(r, "siteSlug"), httpx.AdminActorFromRequest(r))
		})
		sr.Post("/admin-api/v1/sites/{siteSlug}/media/{id}/complete", func(w http.ResponseWriter, r *http.Request) {
			if err := httpx.CheckAdminCapability(r, auth.CapMediaUpload); err != nil {
				httpx.WriteError(w, err)
				return
			}
			httpx.HandleMediaComplete(w, r, engine, chi.URLParam(r, "siteSlug"), chi.URLParam(r, "id"), httpx.AdminActorFromRequest(r))
		})
	})
}

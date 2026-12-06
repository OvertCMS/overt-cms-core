package admin

import (
	"errors"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

// registerSchemaRoutes mounts reusable components, post types, schema version history
// and the site schema overview.
func registerSchemaRoutes(authed chi.Router, engine *core.Engine) {
	// --- Components ---
	authed.Get("/admin-api/v1/sites/{siteSlug}/components", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSchemaRead); err != nil {
			httpx.WriteError(w, err)
			return
		}
		siteSlug := chi.URLParam(r, "siteSlug")
		components, err := engine.ListComponents(r.Context(), siteSlug)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"components": components})
	})

	authed.Post("/admin-api/v1/sites/{siteSlug}/components", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSchemaManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		siteSlug := chi.URLParam(r, "siteSlug")
		var input core.CreateComponentInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		comp, err := engine.CreateComponent(r.Context(), siteSlug, input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusCreated, map[string]any{"component": comp})
	})

	authed.Get("/admin-api/v1/sites/{siteSlug}/components/{componentSlug}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSchemaRead); err != nil {
			httpx.WriteError(w, err)
			return
		}
		siteSlug := chi.URLParam(r, "siteSlug")
		componentSlug := chi.URLParam(r, "componentSlug")
		comp, err := engine.GetComponent(r.Context(), siteSlug, componentSlug)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"component": comp})
	})

	authed.Patch("/admin-api/v1/sites/{siteSlug}/components/{componentSlug}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSchemaManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		siteSlug := chi.URLParam(r, "siteSlug")
		componentSlug := chi.URLParam(r, "componentSlug")
		var input core.UpdateComponentInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		confirm, _, err := httpx.ParseOptionalBoolQuery(r, "confirmBreakingChange")
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		if confirm {
			input.ConfirmBreakingChange = true
		}
		comp, err := engine.UpdateComponent(r.Context(), siteSlug, componentSlug, input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"component": comp})
	})

	authed.Delete("/admin-api/v1/sites/{siteSlug}/components/{componentSlug}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSchemaManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		siteSlug := chi.URLParam(r, "siteSlug")
		componentSlug := chi.URLParam(r, "componentSlug")
		if err := engine.DeleteComponent(r.Context(), siteSlug, componentSlug); err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"deleted": true, "slug": componentSlug})
	})

	// --- Post Types ---
	authed.Get("/admin-api/v1/sites/{siteSlug}/post-types", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSchemaRead); err != nil {
			httpx.WriteError(w, err)
			return
		}
		siteSlug := chi.URLParam(r, "siteSlug")
		postTypes, err := engine.ListPostTypes(r.Context(), siteSlug)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"postTypes": filterAdminPostTypes(r, postTypes)})
	})

	authed.Post("/admin-api/v1/sites/{siteSlug}/post-types", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSchemaManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		siteSlug := chi.URLParam(r, "siteSlug")
		var input core.CreatePostTypeInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := httpx.CheckAdminPostType(r, strings.TrimSpace(input.Slug)); err != nil {
			httpx.WriteError(w, err)
			return
		}
		pt, err := engine.CreatePostType(r.Context(), siteSlug, input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusCreated, map[string]any{"postType": pt})
	})

	authed.Get("/admin-api/v1/sites/{siteSlug}/post-types/{postTypeSlug}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSchemaRead); err != nil {
			httpx.WriteError(w, err)
			return
		}
		siteSlug := chi.URLParam(r, "siteSlug")
		postTypeSlug := chi.URLParam(r, "postTypeSlug")
		if err := httpx.CheckAdminPostType(r, postTypeSlug); err != nil {
			httpx.WriteError(w, err)
			return
		}
		pt, err := engine.GetPostType(r.Context(), siteSlug, postTypeSlug)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"postType": pt})
	})

	authed.Patch("/admin-api/v1/sites/{siteSlug}/post-types/{postTypeSlug}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSchemaManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		siteSlug := chi.URLParam(r, "siteSlug")
		postTypeSlug := chi.URLParam(r, "postTypeSlug")
		if err := httpx.CheckAdminPostType(r, postTypeSlug); err != nil {
			httpx.WriteError(w, err)
			return
		}
		var input core.UpdatePostTypeInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		confirm, _, err := httpx.ParseOptionalBoolQuery(r, "confirmBreakingChange")
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		if confirm {
			input.ConfirmBreakingChange = true
		}
		pt, drift, err := engine.UpdatePostType(r.Context(), siteSlug, postTypeSlug, input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"postType": pt, "drift": drift})
	})

	authed.Delete("/admin-api/v1/sites/{siteSlug}/post-types/{postTypeSlug}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSchemaManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		siteSlug := chi.URLParam(r, "siteSlug")
		postTypeSlug := chi.URLParam(r, "postTypeSlug")
		if err := httpx.CheckAdminPostType(r, postTypeSlug); err != nil {
			httpx.WriteError(w, err)
			return
		}
		// Deleting a post type is a destructive schema operation requiring fresh step-up MFA.
		if err := engine.VerifyStepUpMFA(r.Context(), httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}

		confirm, _, err := httpx.ParseOptionalBoolQuery(r, "confirmBreakingChange")
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		if r.Body != nil && r.ContentLength != 0 {
			var input core.DeletePostTypeInput
			if err := httpx.DecodeJSON(w, r, &input); err != nil {
				var apiErr *domain.APIError
				if !errors.As(err, &apiErr) || apiErr.Code != "empty_body" {
					httpx.WriteError(w, err)
					return
				}
			} else if input.ConfirmBreakingChange {
				confirm = true
			}
		}

		if err := engine.DeletePostType(r.Context(), siteSlug, postTypeSlug, confirm); err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"deleted": true, "slug": postTypeSlug})
	})

	authed.Get("/admin-api/v1/sites/{siteSlug}/post-types/{postTypeSlug}/schema-versions", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSchemaRead); err != nil {
			httpx.WriteError(w, err)
			return
		}
		siteSlug := chi.URLParam(r, "siteSlug")
		postTypeSlug := chi.URLParam(r, "postTypeSlug")
		if err := httpx.CheckAdminPostType(r, postTypeSlug); err != nil {
			httpx.WriteError(w, err)
			return
		}
		versions, err := engine.ListPostTypeSchemaVersions(r.Context(), siteSlug, postTypeSlug)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"schemaVersions": versions})
	})

	// --- Site Schema Overview ---
	authed.Get("/admin-api/v1/sites/{siteSlug}/schema", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSchemaRead); err != nil {
			httpx.WriteError(w, err)
			return
		}
		siteSlug := chi.URLParam(r, "siteSlug")
		contract, err := engine.GetSiteSchema(r.Context(), siteSlug)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		out := *contract
		au := httpx.AuthUserFromContext(r.Context())
		if requireUnrestrictedAdmin(au) != nil {
			out.PostTypes = filterAdminPostTypes(r, contract.PostTypes)
			pseudoAllowed := make(map[string]string, len(au.User.AllowedPostTypes))
			for _, pt := range au.User.AllowedPostTypes {
				if t := strings.TrimSpace(pt); t != "" {
					pseudoAllowed[t] = "read"
				}
			}
			out.Components = core.FilterComponentsForAccessiblePostTypes(contract.Components, out.PostTypes, &domain.APIKey{
				AllowedPostTypes: pseudoAllowed,
			})
			if out.Components == nil {
				out.Components = []schema.Component{}
			}
			out.InstructionCoverage = schema.ComputeInstructionCoverage(
				domain.Site{Instruction: contract.Site.Instruction},
				out.Components,
				out.PostTypes,
			)
		}
		w.Header().Set(httpx.HeaderSchemaFingerprint, out.SchemaFingerprint)
		httpx.WriteJSON(w, http.StatusOK, &out)
	})
}

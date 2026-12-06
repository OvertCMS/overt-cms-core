package agent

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

// registerSchemaReadRoutes mounts schema reads (schema:read).
func registerSchemaReadRoutes(authed chi.Router, engine *core.Engine) {
	// Schema Read
	authed.Get("/agent/v1/schema", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeSchemaRead); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if strings.EqualFold(strings.TrimSpace(r.Header.Get("If-Schema-Fingerprint-Mode")), "exact") {
			w.Header().Set("X-Schema-Fingerprint-Mode", "exact")
		}
		contract, err := engine.GetSiteSchema(r.Context(), httpx.ResolveSiteSlug(r, engine))
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		out := *contract
		if key := httpx.APIKeyFromContext(r.Context()); key != nil && len(key.AllowedPostTypes) > 0 {
			filtered := make([]schema.PostType, 0, len(contract.PostTypes))
			for _, pt := range contract.PostTypes {
				if auth.APIKeyAllowsPostType(key.AllowedPostTypes, pt.Slug, "read") {
					filtered = append(filtered, pt)
				}
			}
			out.PostTypes = filtered
			out.Components = core.FilterComponentsForAccessiblePostTypes(contract.Components, filtered, key)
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

	authed.Get("/agent/v1/schema/{postTypeSlug}", func(w http.ResponseWriter, r *http.Request) {
		postTypeSlug := chi.URLParam(r, "postTypeSlug")
		if err := httpx.CheckAgentScope(r, auth.ScopeSchemaRead); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := httpx.CheckAgentPostType(r, postTypeSlug, "read"); err != nil {
			httpx.WriteError(w, err)
			return
		}
		contract, err := engine.GetPostTypeSchema(r.Context(), httpx.ResolveSiteSlug(r, engine), postTypeSlug)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		w.Header().Set(httpx.HeaderSchemaFingerprint, contract.SchemaFingerprint)
		httpx.WriteJSON(w, http.StatusOK, contract)
	})
}

// registerSchemaWriteRoutes mounts component and post-type mutations
// (schema:write + active agent writes).
func registerSchemaWriteRoutes(sw chi.Router, engine *core.Engine) {
	sw.Post("/agent/v1/schema/components", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeSchemaWrite); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := checkUnrestrictedComponentKey(r); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := httpx.CheckAgentWriteAllowed(r, engine, true); err != nil {
			httpx.WriteError(w, err)
			return
		}
		var input core.CreateComponentInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		var nextFP string
		comp, err := engine.CreateComponent(core.WithSchemaFingerprintOut(r.Context(), &nextFP), httpx.ResolveSiteSlug(r, engine), input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		if nextFP != "" {
			w.Header().Set(httpx.HeaderSchemaFingerprint, nextFP)
		}
		httpx.WriteJSON(w, http.StatusCreated, map[string]any{"component": comp})
	})

	sw.Patch("/agent/v1/schema/components/{componentSlug}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeSchemaWrite); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := checkUnrestrictedComponentKey(r); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := httpx.CheckAgentWriteAllowed(r, engine, true); err != nil {
			httpx.WriteError(w, err)
			return
		}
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
		var nextFP string
		comp, err := engine.UpdateComponent(core.WithSchemaFingerprintOut(r.Context(), &nextFP), httpx.ResolveSiteSlug(r, engine), chi.URLParam(r, "componentSlug"), input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		if nextFP != "" {
			w.Header().Set(httpx.HeaderSchemaFingerprint, nextFP)
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"component": comp})
	})

	sw.Delete("/agent/v1/schema/components/{componentSlug}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeSchemaWrite); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := checkUnrestrictedComponentKey(r); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := httpx.CheckAgentWriteAllowed(r, engine, true); err != nil {
			httpx.WriteError(w, err)
			return
		}
		slug := chi.URLParam(r, "componentSlug")
		var nextFP string
		if err := engine.DeleteComponent(core.WithSchemaFingerprintOut(r.Context(), &nextFP), httpx.ResolveSiteSlug(r, engine), slug); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if nextFP != "" {
			w.Header().Set(httpx.HeaderSchemaFingerprint, nextFP)
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"deleted": true, "slug": slug})
	})

	sw.Post("/agent/v1/schema/post-types", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeSchemaWrite); err != nil {
			httpx.WriteError(w, err)
			return
		}
		var input core.CreatePostTypeInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := httpx.CheckAgentPostType(r, strings.TrimSpace(input.Slug), "write"); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := httpx.CheckAgentWriteAllowed(r, engine, true); err != nil {
			httpx.WriteError(w, err)
			return
		}
		var nextFP string
		pt, err := engine.CreatePostType(core.WithSchemaFingerprintOut(r.Context(), &nextFP), httpx.ResolveSiteSlug(r, engine), input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		if nextFP != "" {
			w.Header().Set(httpx.HeaderSchemaFingerprint, nextFP)
		}
		httpx.WriteJSON(w, http.StatusCreated, map[string]any{"postType": pt})
	})

	sw.Patch("/agent/v1/schema/post-types/{postTypeSlug}", func(w http.ResponseWriter, r *http.Request) {
		postTypeSlug := chi.URLParam(r, "postTypeSlug")
		if err := httpx.CheckAgentScope(r, auth.ScopeSchemaWrite); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := httpx.CheckAgentPostType(r, postTypeSlug, "write"); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := httpx.CheckAgentWriteAllowed(r, engine, true); err != nil {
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
		var nextFP string
		pt, drift, err := engine.UpdatePostType(core.WithSchemaFingerprintOut(r.Context(), &nextFP), httpx.ResolveSiteSlug(r, engine), postTypeSlug, input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		if nextFP != "" {
			w.Header().Set(httpx.HeaderSchemaFingerprint, nextFP)
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"postType": pt, "drift": drift})
	})

	sw.Delete("/agent/v1/schema/post-types/{postTypeSlug}", func(w http.ResponseWriter, r *http.Request) {
		slug := chi.URLParam(r, "postTypeSlug")
		if err := httpx.CheckAgentScope(r, auth.ScopeSchemaWrite); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := httpx.CheckAgentPostType(r, slug, "write"); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := httpx.CheckAgentWriteAllowed(r, engine, true); err != nil {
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
		var nextFP string
		if err := engine.DeletePostType(core.WithSchemaFingerprintOut(r.Context(), &nextFP), httpx.ResolveSiteSlug(r, engine), slug, confirm); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if nextFP != "" {
			w.Header().Set(httpx.HeaderSchemaFingerprint, nextFP)
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"deleted": true, "slug": slug})
	})
}

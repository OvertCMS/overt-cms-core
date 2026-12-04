package admin

import (
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
)

// registerAPIKeyRoutes mounts scoped Agent API key listing, issuance and revocation.
func registerAPIKeyRoutes(authed chi.Router, engine *core.Engine) {
	// --- Scoped API Keys ---
	authed.Get("/admin-api/v1/sites/{siteSlug}/api-keys", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if err := httpx.CheckAdminCapability(r, auth.CapAPIKeyManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		keys, err := engine.ListAPIKeys(r.Context(), chi.URLParam(r, "siteSlug"))
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"apiKeys": keys})
	})

	authed.Post("/admin-api/v1/sites/{siteSlug}/api-keys", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if err := httpx.CheckAdminCapability(r, auth.CapAPIKeyManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		var input core.CreateAPIKeyInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		input.Preset = strings.TrimSpace(input.Preset)
		for i := range input.Scopes {
			input.Scopes[i] = strings.TrimSpace(input.Scopes[i])
		}
		// Issuing any programmatic API key requires fresh step-up MFA.
		au := httpx.AuthUserFromContext(r.Context())
		if err := engine.VerifyStepUpMFA(r.Context(), au); err != nil {
			httpx.WriteError(w, err)
			return
		}
		// A restricted Admin cannot mint unrestricted API keys, keys for forbidden post types, or schema:write/site:write keys.
		if requireUnrestrictedAdmin(au) != nil {
			if auth.APIKeyHasScope(input.Preset, input.Scopes, auth.ScopeSchemaWrite) || auth.APIKeyHasScope(input.Preset, input.Scopes, auth.ScopeSiteWrite) {
				httpx.WriteError(w, domain.ErrForbidden("post_type_not_allowed", "restricted users cannot mint API keys with schema:write or site:write scope"))
				return
			}
			requestedPTs := make([]string, 0, len(input.AllowedPostTypes))
			for pt := range input.AllowedPostTypes {
				requestedPTs = append(requestedPTs, pt)
			}
			if err := checkAdminAllowedPostTypesSubset(au, requestedPTs); err != nil {
				httpx.WriteError(w, err)
				return
			}
		}
		res, err := engine.CreateAPIKey(r.Context(), chi.URLParam(r, "siteSlug"), httpx.AdminActorFromRequest(r), input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusCreated, res)
	})

	authed.Delete("/admin-api/v1/sites/{siteSlug}/api-keys/{id}", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if err := httpx.CheckAdminCapability(r, auth.CapAPIKeyManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		au := httpx.AuthUserFromContext(r.Context())
		if err := engine.VerifyStepUpMFA(r.Context(), au); err != nil {
			httpx.WriteError(w, err)
			return
		}
		siteSlug := chi.URLParam(r, "siteSlug")
		keyID := chi.URLParam(r, "id")
		// A restricted Admin cannot revoke API keys with schema:write scope or post types outside their allowedPostTypes.
		if requireUnrestrictedAdmin(au) != nil {
			keys, err := engine.ListAPIKeys(r.Context(), siteSlug)
			if err != nil {
				httpx.WriteError(w, err)
				return
			}
			for i := range keys {
				if keys[i].ID == keyID {
					targetKey := keys[i]
					if auth.APIKeyHasScope(targetKey.Preset, targetKey.Scopes, auth.ScopeSchemaWrite) || auth.APIKeyHasScope(targetKey.Preset, targetKey.Scopes, auth.ScopeSiteWrite) {
						httpx.WriteError(w, domain.ErrForbidden("post_type_not_allowed", "restricted users cannot revoke API keys with schema:write or site:write scope"))
						return
					}
					keyPTs := make([]string, 0, len(targetKey.AllowedPostTypes))
					for pt := range targetKey.AllowedPostTypes {
						keyPTs = append(keyPTs, pt)
					}
					if err := checkAdminAllowedPostTypesSubset(au, keyPTs); err != nil {
						httpx.WriteError(w, err)
						return
					}
					break
				}
			}
		}
		if err := engine.RevokeAPIKey(r.Context(), siteSlug, keyID, httpx.AdminActorFromRequest(r)); err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"revoked": true, "id": keyID})
	})
}

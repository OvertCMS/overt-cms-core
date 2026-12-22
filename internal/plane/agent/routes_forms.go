package agent

import (
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
)

// registerFormReadRoutes mounts Agent Plane read-only form listing & submission inspection routes.
func registerFormReadRoutes(std chi.Router, engine *core.Engine) {
	std.Get("/agent/v1/forms", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeFormsRead); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := checkUnrestrictedSiteKey(r, "read"); err != nil {
			httpx.WriteError(w, err)
			return
		}
		forms, err := engine.ListForms(r.Context(), httpx.ResolveSiteSlug(r, engine))
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"forms": forms})
	})

	std.Get("/agent/v1/forms/{slug}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeFormsRead); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := checkUnrestrictedSiteKey(r, "read"); err != nil {
			httpx.WriteError(w, err)
			return
		}
		form, err := engine.GetForm(r.Context(), httpx.ResolveSiteSlug(r, engine), chi.URLParam(r, "slug"))
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"form": form})
	})

	std.Get("/agent/v1/forms/{slug}/submissions", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeFormSubmissionsRead); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := checkUnrestrictedSiteKey(r, "read"); err != nil {
			httpx.WriteError(w, err)
			return
		}
		limit, _, err := httpx.ParseOptionalPositiveIntQuery(r, "limit")
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		q := r.URL.Query()
		var starred *bool
		if raw := strings.TrimSpace(strings.ToLower(q.Get("starred"))); raw != "" {
			switch raw {
			case "true", "1":
				v := true
				starred = &v
			case "false", "0":
				v := false
				starred = &v
			default:
				httpx.WriteError(w, domain.ErrBadRequest("invalid_query", "starred must be true or false"))
				return
			}
		}
		res, err := engine.ListFormSubmissions(r.Context(), httpx.ResolveSiteSlug(r, engine), chi.URLParam(r, "slug"), core.FormSubmissionsFilter{
			Status:  strings.TrimSpace(q.Get("status")),
			Starred: starred,
			Query:   strings.TrimSpace(q.Get("q")),
			Limit:   limit,
			Cursor:  strings.TrimSpace(q.Get("cursor")),
		})
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, res)
	})
}

// registerFormWriteRoutes mounts Agent Plane form CRUD routes (requires forms:write scope).
func registerFormWriteRoutes(sw chi.Router, engine *core.Engine) {
	sw.Post("/agent/v1/forms", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeFormsWrite); err != nil {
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
		var input core.CreateFormInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		form, err := engine.CreateForm(r.Context(), httpx.ResolveSiteSlug(r, engine), httpx.AgentActorFromRequest(r), input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusCreated, map[string]any{"form": form})
	})

	sw.Patch("/agent/v1/forms/{slug}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeFormsWrite); err != nil {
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
		var input core.UpdateFormInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		form, err := engine.UpdateForm(r.Context(), httpx.ResolveSiteSlug(r, engine), chi.URLParam(r, "slug"), httpx.AgentActorFromRequest(r), input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"form": form})
	})

	sw.Delete("/agent/v1/forms/{slug}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAgentScope(r, auth.ScopeFormsWrite); err != nil {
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
		slug := chi.URLParam(r, "slug")
		if err := engine.DeleteForm(r.Context(), httpx.ResolveSiteSlug(r, engine), slug, httpx.AgentActorFromRequest(r)); err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"deleted": true, "slug": slug})
	})
}

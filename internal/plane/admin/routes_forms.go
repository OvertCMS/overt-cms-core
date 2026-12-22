package admin

import (
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
)

// registerFormRoutes mounts Admin Plane form bucket CRUD and submissions inbox routes.
// Forms are site-wide resources (like webhooks), so users restricted to specific post types are denied.
func registerFormRoutes(authed chi.Router, engine *core.Engine) {
	authed.Get("/admin-api/v1/sites/{siteSlug}/forms", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapFormRead); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		forms, err := engine.ListForms(r.Context(), chi.URLParam(r, "siteSlug"))
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"forms": forms})
	})

	authed.Post("/admin-api/v1/sites/{siteSlug}/forms", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapFormManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		var input core.CreateFormInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		form, err := engine.CreateForm(r.Context(), chi.URLParam(r, "siteSlug"), httpx.AdminActorFromRequest(r), input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusCreated, map[string]any{"form": form})
	})

	authed.Get("/admin-api/v1/sites/{siteSlug}/forms/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapFormRead); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		form, err := engine.GetForm(r.Context(), chi.URLParam(r, "siteSlug"), chi.URLParam(r, "id"))
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"form": form})
	})

	authed.Patch("/admin-api/v1/sites/{siteSlug}/forms/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapFormManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		var input core.UpdateFormInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		form, err := engine.UpdateForm(r.Context(), chi.URLParam(r, "siteSlug"), chi.URLParam(r, "id"), httpx.AdminActorFromRequest(r), input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"form": form})
	})

	authed.Delete("/admin-api/v1/sites/{siteSlug}/forms/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapFormManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		id := chi.URLParam(r, "id")
		if err := engine.DeleteForm(r.Context(), chi.URLParam(r, "siteSlug"), id, httpx.AdminActorFromRequest(r)); err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})
	})

	authed.Get("/admin-api/v1/sites/{siteSlug}/forms/{id}/submissions", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapFormSubmissionRead); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		filter, err := parseFormSubmissionsFilter(r)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		res, err := engine.ListFormSubmissions(r.Context(), chi.URLParam(r, "siteSlug"), chi.URLParam(r, "id"), filter)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, res)
	})

	authed.Get("/admin-api/v1/sites/{siteSlug}/forms/{id}/submissions/{submissionId}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapFormSubmissionRead); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		sub, err := engine.GetFormSubmission(r.Context(), chi.URLParam(r, "siteSlug"), chi.URLParam(r, "id"), chi.URLParam(r, "submissionId"))
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"submission": sub})
	})

	authed.Patch("/admin-api/v1/sites/{siteSlug}/forms/{id}/submissions/{submissionId}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapFormSubmissionManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		var input core.UpdateFormSubmissionInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		sub, err := engine.UpdateFormSubmission(r.Context(), chi.URLParam(r, "siteSlug"), chi.URLParam(r, "id"), chi.URLParam(r, "submissionId"), httpx.AdminActorFromRequest(r), input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"submission": sub})
	})

	authed.Delete("/admin-api/v1/sites/{siteSlug}/forms/{id}/submissions/{submissionId}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapFormSubmissionManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		subID := chi.URLParam(r, "submissionId")
		if err := engine.DeleteFormSubmission(r.Context(), chi.URLParam(r, "siteSlug"), chi.URLParam(r, "id"), subID, httpx.AdminActorFromRequest(r)); err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": subID})
	})

	authed.Post("/admin-api/v1/sites/{siteSlug}/forms/{id}/submissions/bulk", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapFormSubmissionManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		var input core.BulkFormSubmissionsInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		affected, err := engine.BulkUpdateFormSubmissions(r.Context(), chi.URLParam(r, "siteSlug"), chi.URLParam(r, "id"), httpx.AdminActorFromRequest(r), input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"affected": affected, "action": input.Action})
	})
}

// registerFormExportRoute mounts the long-running streaming submission export endpoint (CSV/JSON/NDJSON).
func registerFormExportRoute(lr chi.Router, engine *core.Engine) {
	lr.Get("/admin-api/v1/sites/{siteSlug}/forms/{id}/submissions/export", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapFormSubmissionRead); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		siteSlug := chi.URLParam(r, "siteSlug")
		formIDOrSlug := chi.URLParam(r, "id")
		filter, err := parseFormSubmissionsFilter(r)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		// Validate form, format, and status filter BEFORE writing HTTP 200 headers.
		form, format, err := engine.ValidateFormExport(r.Context(), siteSlug, formIDOrSlug, r.URL.Query().Get("format"), filter)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}

		setNoStoreHeaders(w)
		filename := fmt.Sprintf("%s-submissions.%s", form.Slug, format)
		switch format {
		case "csv":
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		case "json":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
		case "ndjson":
			w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
		}
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
		w.WriteHeader(http.StatusOK)

		ctx := core.WithActor(r.Context(), httpx.AdminActorFromRequest(r))
		if err := engine.ExportFormSubmissions(ctx, siteSlug, form.ID, format, filter, w); err != nil {
			slog.Default().Error("form submission export stream failed", "site", siteSlug, "form", form.Slug, "format", format, "error", err)
			// Abort the chunked HTTP response cleanly so clients never mistake a truncated stream for a complete 200.
			panic(http.ErrAbortHandler)
		}
	})
}

func parseFormSubmissionsFilter(r *http.Request) (core.FormSubmissionsFilter, error) {
	q := r.URL.Query()
	limit, _, err := httpx.ParseOptionalPositiveIntQuery(r, "limit")
	if err != nil {
		return core.FormSubmissionsFilter{}, err
	}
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
			return core.FormSubmissionsFilter{}, domain.ErrBadRequest("invalid_query", "starred must be true or false")
		}
	}
	var fromPtr, toPtr *time.Time
	if raw := strings.TrimSpace(q.Get("from")); raw != "" {
		t, err := parseFlexibleQueryTime(raw, false)
		if err != nil {
			return core.FormSubmissionsFilter{}, domain.ErrBadRequest("invalid_query", "from must be RFC3339 or YYYY-MM-DD")
		}
		fromPtr = &t
	}
	if raw := strings.TrimSpace(q.Get("to")); raw != "" {
		t, err := parseFlexibleQueryTime(raw, true)
		if err != nil {
			return core.FormSubmissionsFilter{}, domain.ErrBadRequest("invalid_query", "to must be RFC3339 or YYYY-MM-DD")
		}
		toPtr = &t
	}
	return core.FormSubmissionsFilter{
		Status:  strings.TrimSpace(q.Get("status")),
		Starred: starred,
		Query:   strings.TrimSpace(q.Get("q")),
		From:    fromPtr,
		To:      toPtr,
		Limit:   limit,
		Cursor:  strings.TrimSpace(q.Get("cursor")),
	}, nil
}

func parseFlexibleQueryTime(raw string, endOfDay bool) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse("2006-01-02", raw); err == nil {
		if endOfDay {
			return t.UTC().Add(24*time.Hour - time.Microsecond), nil
		}
		return t.UTC(), nil
	}
	return time.Time{}, fmt.Errorf("invalid timestamp")
}

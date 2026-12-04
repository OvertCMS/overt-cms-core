package admin

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
)

// registerPortableRoutes mounts secret-free NDJSON site export and import.
func registerPortableRoutes(authed chi.Router, engine *core.Engine, stageMu *sync.Mutex) {
	// --- Portable Site Export & Import (NDJSON, Secret-Free) ---
	authed.Get("/admin-api/v1/sites/{siteSlug}/export", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSiteManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		siteSlug := chi.URLParam(r, "siteSlug")
		site, err := engine.GetSite(r.Context(), siteSlug)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		setNoStoreHeaders(w)
		exportCtx := core.WithActor(r.Context(), httpx.AdminActorFromRequest(r))
		writeSiteExport(exportCtx, stageMu, w, site.Slug+"-export.ndjson", func(ctx context.Context, dst io.Writer) error {
			_, err := engine.ExportSiteNDJSON(ctx, site.Slug, dst)
			return err
		})
	})

	authed.Post("/admin-api/v1/sites/{siteSlug}/import", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSiteManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		siteSlug := chi.URLParam(r, "siteSlug")
		dryRun, _, err := httpx.ParseOptionalBoolQuery(r, "dryRun")
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := engine.VerifyStepUpMFA(r.Context(), httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}

		var reader io.Reader = http.MaxBytesReader(w, r.Body, core.MaxPortableArchiveBytes)
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type"))), "multipart/form-data") {
			r.Body = http.MaxBytesReader(w, r.Body, core.MaxPortableArchiveBytes+(1<<20))
			if err := r.ParseMultipartForm(8 << 20); err != nil { //nolint:gosec // request body is strictly bounded by http.MaxBytesReader above
				httpx.WriteError(w, domain.ErrBadRequest("invalid_multipart", "failed to parse multipart form: "+err.Error()))
				return
			}
			if r.MultipartForm != nil {
				defer func() { _ = r.MultipartForm.RemoveAll() }()
			}
			file, _, err := r.FormFile("file")
			if err != nil {
				httpx.WriteError(w, domain.ErrBadRequest("missing_file", "multipart form must include a 'file' field"))
				return
			}
			defer func() { _ = file.Close() }()
			reader = file
		}

		importCtx := core.WithActor(r.Context(), httpx.AdminActorFromRequest(r))
		summary, importErr := engine.ImportSiteNDJSON(importCtx, siteSlug, reader, dryRun)
		if dryRun {
			if summary != nil {
				httpx.WriteJSON(w, http.StatusOK, map[string]any{
					"valid":   importErr == nil && len(summary.Errors) == 0,
					"summary": summary,
				})
				return
			}
			httpx.WriteError(w, importErr)
			return
		}
		if importErr != nil {
			if summary != nil {
				var apiErr *domain.APIError
				if errors.As(importErr, &apiErr) {
					cp := *apiErr
					cp.Details = map[string]any{"summary": summary}
					httpx.WriteError(w, &cp)
					return
				}
			}
			httpx.WriteError(w, importErr)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{
			"valid":   true,
			"summary": summary,
		})
	})
}

package admin

import (
	"log/slog"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
)

// registerAuditLogRoutes mounts immutable audit log listing.
func registerAuditLogRoutes(authed chi.Router, engine *core.Engine) {
	// --- Immutable Audit Logs ---
	authed.Get("/admin-api/v1/audit-logs", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if err := httpx.CheckAdminCapability(r, auth.CapAuditRead); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		q := r.URL.Query()
		limit, _, err := httpx.ParseOptionalPositiveIntQuery(r, "limit")
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		res, err := engine.ListAuditLogs(r.Context(), core.ListAuditLogsInput{
			SiteID:       q.Get("siteId"),
			Action:       q.Get("action"),
			ActorID:      q.Get("actorId"),
			ResourceType: q.Get("resourceType"),
			ResourceID:   q.Get("resourceId"),
			Limit:        limit,
			Cursor:       q.Get("cursor"),
		})
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, res)
	})
}

// registerAuditLogExportRoute mounts immutable audit log NDJSON streaming export
// under the long-running request/write timeout.
func registerAuditLogExportRoute(authed chi.Router, engine *core.Engine) {
	authed.Get("/admin-api/v1/audit-logs/export", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if err := httpx.CheckAdminCapability(r, auth.CapAuditRead); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		q := r.URL.Query()
		if _, _, err := httpx.ParseOptionalPositiveIntQuery(r, "limit"); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if _, err := engine.GetOrganization(r.Context()); err != nil {
			httpx.WriteError(w, err)
			return
		}
		sw := &ndjsonStreamWriter{w: w, filename: "audit-logs.ndjson"}
		if err := engine.ExportAuditLogsNDJSON(r.Context(), sw, core.ListAuditLogsInput{
			SiteID:       q.Get("siteId"),
			Action:       q.Get("action"),
			ActorID:      q.Get("actorId"),
			ResourceType: q.Get("resourceType"),
			ResourceID:   q.Get("resourceId"),
		}); err != nil {
			if !sw.wroteHeader {
				httpx.WriteError(w, err)
				return
			}
			slog.Error("audit_log_export_stream_failed",
				slog.String("request_id", httpx.RequestIDFromContext(r.Context())),
				slog.Any("error", err),
			)
			return
		}
		sw.ensureHeaders()
	})
}

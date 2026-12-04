package admin

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
)

// registerSystemRoutes mounts read-only runtime status and SMTP verification.
func registerSystemRoutes(authed chi.Router, engine *core.Engine) {
	// --- Read-Only Runtime / Infrastructure Status (Strictly Non-Secret) ---
	authed.Get("/admin-api/v1/system/runtime", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSiteManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		setNoStoreHeaders(w)
		httpx.WriteJSON(w, http.StatusOK, map[string]any{
			"runtime": buildRuntimeStatus(engine),
		})
	})

	authed.Post("/admin-api/v1/system/smtp/verify", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSiteManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		setNoStoreHeaders(w)
		var body struct {
			TestEmail string `json:"testEmail"`
		}
		if err := httpx.DecodeOptionalJSON(w, r, &body); err != nil {
			httpx.WriteError(w, err)
			return
		}
		status, testEmailSent, err := engine.VerifySMTP(r.Context(), httpx.AdminActorFromRequest(r), body.TestEmail)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{
			"verified":      status.Verified,
			"testEmailSent": testEmailSent,
			"smtp":          status,
		})
	})
}

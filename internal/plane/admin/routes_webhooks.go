package admin

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
)

// registerWebhookRoutes mounts outbound HMAC webhooks, delivery logs and DLQ replay.
func registerWebhookRoutes(authed chi.Router, engine *core.Engine) {
	// --- Outbound HMAC Webhooks & Delivery Logs / DLQ Replay ---
	authed.Get("/admin-api/v1/sites/{siteSlug}/webhooks", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSiteManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		hooks, err := engine.ListWebhooks(r.Context(), chi.URLParam(r, "siteSlug"))
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"webhooks": hooks})
	})

	authed.Post("/admin-api/v1/sites/{siteSlug}/webhooks", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSiteManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := engine.VerifyStepUpMFA(r.Context(), httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		var input core.CreateWebhookInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		res, err := engine.CreateWebhook(r.Context(), chi.URLParam(r, "siteSlug"), httpx.AdminActorFromRequest(r), input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusCreated, res)
	})

	authed.Get("/admin-api/v1/sites/{siteSlug}/webhooks/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSiteManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		wh, err := engine.GetWebhook(r.Context(), chi.URLParam(r, "siteSlug"), chi.URLParam(r, "id"))
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"webhook": wh})
	})

	authed.Patch("/admin-api/v1/sites/{siteSlug}/webhooks/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSiteManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := engine.VerifyStepUpMFA(r.Context(), httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		var input core.UpdateWebhookInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		res, err := engine.UpdateWebhook(r.Context(), chi.URLParam(r, "siteSlug"), chi.URLParam(r, "id"), httpx.AdminActorFromRequest(r), input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, res)
	})

	authed.Delete("/admin-api/v1/sites/{siteSlug}/webhooks/{id}", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSiteManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := engine.VerifyStepUpMFA(r.Context(), httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		id := chi.URLParam(r, "id")
		if err := engine.DeleteWebhook(r.Context(), chi.URLParam(r, "siteSlug"), id, httpx.AdminActorFromRequest(r)); err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})
	})

	authed.Post("/admin-api/v1/sites/{siteSlug}/webhooks/{id}/test", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSiteManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		d, err := engine.TestWebhook(r.Context(), chi.URLParam(r, "siteSlug"), chi.URLParam(r, "id"), httpx.AdminActorFromRequest(r))
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"delivery": d})
	})

	authed.Get("/admin-api/v1/sites/{siteSlug}/webhooks/{id}/deliveries", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSiteManage); err != nil {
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
		res, err := engine.ListWebhookDeliveries(r.Context(), chi.URLParam(r, "siteSlug"), chi.URLParam(r, "id"), q.Get("status"), limit, q.Get("cursor"))
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, res)
	})

	authed.Post("/admin-api/v1/sites/{siteSlug}/webhooks/{id}/deliveries/{deliveryId}/replay", func(w http.ResponseWriter, r *http.Request) {
		if err := httpx.CheckAdminCapability(r, auth.CapSiteManage); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if err := requireUnrestrictedAdmin(httpx.AuthUserFromContext(r.Context())); err != nil {
			httpx.WriteError(w, err)
			return
		}
		d, err := engine.ReplayWebhookDelivery(r.Context(), chi.URLParam(r, "siteSlug"), chi.URLParam(r, "id"), chi.URLParam(r, "deliveryId"), httpx.AdminActorFromRequest(r))
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"delivery": d})
	})
}

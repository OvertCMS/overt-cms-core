package admin

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
)

// registerSessionRoutes mounts authenticated routes for the current session: profile,
// password change, logout, step-up MFA, TOTP enrollment and WebAuthn credentials.
func registerSessionRoutes(authed chi.Router, engine *core.Engine) {
	// --- Current Session, Logout, Password, Step-Up MFA, 2FA TOTP & WebAuthn ---
	authed.Get("/admin-api/v1/auth/me", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		au := httpx.AuthUserFromContext(r.Context())
		if au == nil {
			httpx.WriteJSON(w, http.StatusOK, map[string]any{"user": nil, "managed": engine.ManagedInfo()})
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{
			"user":          au.User,
			"session":       au.Session,
			"hasMfaEnabled": au.HasMFAEnabled,
			"mfaVerifiedAt": au.MFAVerifiedAt,
			"managed":       engine.ManagedInfo(),
		})
	})

	authed.Post("/admin-api/v1/auth/change-password", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if !checkAdminAuthRateLimit(w, r, engine) {
			return
		}
		var input core.ChangePasswordInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		input.IPAddress = httpx.ClientIPForConfig(r, engine.Config())
		input.UserAgent = r.UserAgent()
		usr, err := engine.ChangePassword(r.Context(), httpx.AuthUserFromContext(r.Context()), input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{
			"user":            usr,
			"passwordChanged": true,
		})
	})

	authed.Post("/admin-api/v1/auth/dismiss-password-prompt", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		usr, err := engine.DismissPasswordChangePrompt(r.Context(), httpx.AuthUserFromContext(r.Context()))
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{
			"user":      usr,
			"dismissed": true,
		})
	})

	authed.Post("/admin-api/v1/auth/logout", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		au := httpx.AuthUserFromContext(r.Context())
		if au != nil && au.Session != nil {
			if err := engine.Logout(r.Context(), au.Session.ID, au.Actor()); err != nil {
				httpx.WriteError(w, err)
				return
			}
		}
		httpx.ClearAuthCookies(w, engine)
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"loggedOut": true})
	})

	authed.Post("/admin-api/v1/auth/logout-all", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		au := httpx.AuthUserFromContext(r.Context())
		if au != nil && au.User != nil {
			if err := engine.RevokeAllUserSessions(r.Context(), au.User.ID, au.Actor()); err != nil {
				httpx.WriteError(w, err)
				return
			}
		}
		httpx.ClearAuthCookies(w, engine)
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"loggedOutAll": true})
	})

	authed.Post("/admin-api/v1/auth/mfa/step-up", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if !checkAdminAuthRateLimit(w, r, engine) {
			return
		}
		var input core.StepUpMFAInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		res, err := engine.PerformStepUpMFA(r.Context(), httpx.AuthUserFromContext(r.Context()), input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.SetAuthCookies(w, engine, res.AccessToken, "")
		httpx.WriteJSON(w, http.StatusOK, res)
	})

	authed.Post("/admin-api/v1/auth/mfa/totp/enroll", func(w http.ResponseWriter, r *http.Request) {
		res, err := engine.BeginTOTPEnrollment(r.Context(), httpx.AuthUserFromContext(r.Context()))
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, res)
	})

	authed.Post("/admin-api/v1/auth/mfa/totp/confirm", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if !checkAdminAuthRateLimit(w, r, engine) {
			return
		}
		var body struct {
			Code string `json:"code"`
		}
		if err := httpx.DecodeJSON(w, r, &body); err != nil {
			httpx.WriteError(w, err)
			return
		}
		res, err := engine.ConfirmTOTPEnrollment(r.Context(), httpx.AuthUserFromContext(r.Context()), body.Code)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, res)
	})

	authed.Post("/admin-api/v1/auth/webauthn/register/begin", func(w http.ResponseWriter, r *http.Request) {
		res, err := engine.BeginWebAuthnRegistration(r.Context(), httpx.AuthUserFromContext(r.Context()))
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, res)
	})

	authed.Post("/admin-api/v1/auth/webauthn/register/finish", func(w http.ResponseWriter, r *http.Request) {
		var input core.FinishWebAuthnRegistrationInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		cred, err := engine.FinishWebAuthnRegistration(r.Context(), httpx.AuthUserFromContext(r.Context()), input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusCreated, map[string]any{"credential": cred})
	})

	authed.Get("/admin-api/v1/auth/webauthn/credentials", func(w http.ResponseWriter, r *http.Request) {
		au := httpx.AuthUserFromContext(r.Context())
		if au == nil || au.User == nil {
			httpx.WriteError(w, domain.ErrUnauthorized("authentication required"))
			return
		}
		creds, err := engine.ListWebAuthnCredentials(r.Context(), au.User.ID)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"credentials": creds})
	})

	authed.Delete("/admin-api/v1/auth/webauthn/credentials/{id}", func(w http.ResponseWriter, r *http.Request) {
		credID := chi.URLParam(r, "id")
		if err := engine.DeleteWebAuthnCredential(r.Context(), httpx.AuthUserFromContext(r.Context()), credID); err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": credID})
	})
}

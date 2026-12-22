package admin

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
)

func writeCookieAuthJSON(w http.ResponseWriter, engine *core.Engine, status int, res *core.AuthResult) {
	if res == nil {
		httpx.WriteJSON(w, status, res)
		return
	}
	if !res.MFARequired {
		httpx.SetAuthCookies(w, engine, res.AccessToken, res.RefreshToken)
		// Strip the long-lived refresh token from the JSON body whenever HttpOnly cookies
		// are set so XSS cannot exfiltrate it from JavaScript.
		respBody := *res
		respBody.RefreshToken = ""
		httpx.WriteJSON(w, status, &respBody)
		return
	}
	httpx.WriteJSON(w, status, res)
}

// registerPublicAuthRoutes mounts unauthenticated Admin auth and bootstrap routes:
// status, first-run setup, login, password recovery, MFA/WebAuthn login, token
// refresh, OIDC SSO and invitation acceptance.
func registerPublicAuthRoutes(r chi.Router, engine *core.Engine) {
	r.Get("/admin-api/v1/auth/status", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		status, err := engine.GetAuthStatus(r.Context())
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, status)
	})

	r.Post("/admin-api/v1/auth/setup", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if err := httpx.VerifyPublicAuthOrigin(r, []string{engine.Config().WebAuthnRPOrigin}, engine.Config().CookieSecure); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if !checkAdminAuthRateLimit(w, r, engine) {
			return
		}
		var input core.SetupOwnerInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		input.IPAddress = httpx.ClientIPForConfig(r, engine.Config())
		input.UserAgent = r.UserAgent()
		res, err := engine.SetupInitialOwner(r.Context(), input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		writeCookieAuthJSON(w, engine, http.StatusCreated, res)
	})

	r.Post("/admin-api/v1/auth/login", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if err := httpx.VerifyPublicAuthOrigin(r, []string{engine.Config().WebAuthnRPOrigin}, engine.Config().CookieSecure); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if !checkAdminAuthRateLimit(w, r, engine) {
			return
		}
		var input core.LoginInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		input.IPAddress = httpx.ClientIPForConfig(r, engine.Config())
		input.UserAgent = r.UserAgent()
		res, err := engine.Login(r.Context(), input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		writeCookieAuthJSON(w, engine, http.StatusOK, res)
	})

	r.Post("/admin-api/v1/auth/forgot-password", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if err := httpx.VerifyPublicAuthOrigin(r, []string{engine.Config().WebAuthnRPOrigin}, engine.Config().CookieSecure); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if !checkAdminAuthRateLimit(w, r, engine) {
			return
		}
		var input core.RequestPasswordResetInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		input.IPAddress = httpx.ClientIPForConfig(r, engine.Config())
		input.UserAgent = r.UserAgent()
		if err := engine.RequestPasswordReset(r.Context(), input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"sent": true})
	})

	r.Post("/admin-api/v1/auth/reset-password", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if err := httpx.VerifyPublicAuthOrigin(r, []string{engine.Config().WebAuthnRPOrigin}, engine.Config().CookieSecure); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if !checkAdminAuthRateLimit(w, r, engine) {
			return
		}
		var input core.ConfirmPasswordResetInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		input.IPAddress = httpx.ClientIPForConfig(r, engine.Config())
		input.UserAgent = r.UserAgent()
		if err := engine.ConfirmPasswordReset(r.Context(), input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.ClearAuthCookies(w, engine)
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"reset": true})
	})

	r.Post("/admin-api/v1/auth/mfa/verify", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if err := httpx.VerifyPublicAuthOrigin(r, []string{engine.Config().WebAuthnRPOrigin}, engine.Config().CookieSecure); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if !checkAdminAuthRateLimit(w, r, engine) {
			return
		}
		var input core.VerifyMFAChallengeInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		input.IPAddress = httpx.ClientIPForConfig(r, engine.Config())
		input.UserAgent = r.UserAgent()
		res, err := engine.VerifyMFAChallenge(r.Context(), input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		writeCookieAuthJSON(w, engine, http.StatusOK, res)
	})

	r.Post("/admin-api/v1/auth/webauthn/login/begin", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if err := httpx.VerifyPublicAuthOrigin(r, []string{engine.Config().WebAuthnRPOrigin}, engine.Config().CookieSecure); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if !checkAdminAuthRateLimit(w, r, engine) {
			return
		}
		var body struct {
			MFAChallengeToken string `json:"mfaChallengeToken"`
		}
		if err := httpx.DecodeOptionalJSON(w, r, &body); err != nil {
			httpx.WriteError(w, err)
			return
		}
		var au *core.AuthenticatedUser
		if body.MFAChallengeToken == "" {
			if tok, ok := httpx.BearerToken(r); ok && !auth.IsAPIKeyPrefix(tok) {
				au, _ = engine.AuthenticateAccessToken(r.Context(), tok)
			} else if c, err := r.Cookie(httpx.CookieAccessToken); err == nil && strings.TrimSpace(c.Value) != "" {
				if err := httpx.VerifyCSRFOriginWithOptions(r, []string{engine.Config().WebAuthnRPOrigin}, engine.Config().CookieSecure); err != nil {
					httpx.WriteError(w, err)
					return
				}
				au, _ = engine.AuthenticateAccessToken(r.Context(), strings.TrimSpace(c.Value))
			}
		}
		res, err := engine.BeginWebAuthnAssertion(r.Context(), body.MFAChallengeToken, au)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, res)
	})

	r.Post("/admin-api/v1/auth/refresh", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if !checkAdminAuthRateLimit(w, r, engine) {
			return
		}
		var body struct {
			RefreshToken string `json:"refreshToken"`
		}
		if err := httpx.DecodeOptionalJSON(w, r, &body); err != nil {
			httpx.WriteError(w, err)
			return
		}
		refreshToken := strings.TrimSpace(body.RefreshToken)
		fromCookie := false
		if refreshToken == "" {
			if c, err := r.Cookie(httpx.CookieRefreshToken); err == nil {
				refreshToken = strings.TrimSpace(c.Value)
				if refreshToken != "" {
					fromCookie = true
				}
			}
		}
		if fromCookie {
			if err := httpx.VerifyCSRFOriginWithOptions(r, []string{engine.Config().WebAuthnRPOrigin}, engine.Config().CookieSecure); err != nil {
				httpx.WriteError(w, err)
				return
			}
		}
		res, err := engine.RefreshSession(r.Context(), refreshToken, httpx.ClientIPForConfig(r, engine.Config()), r.UserAgent())
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.SetAuthCookies(w, engine, res.AccessToken, res.RefreshToken)
		if fromCookie {
			// Do not expose the rotated 30-day refresh token to JavaScript when the
			// caller authenticated exclusively via the HttpOnly refresh cookie.
			respBody := *res
			respBody.RefreshToken = ""
			httpx.WriteJSON(w, http.StatusOK, &respBody)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, res)
	})

	r.Get("/admin-api/v1/auth/oidc/login", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if !checkAdminAuthRateLimit(w, r, engine) {
			return
		}
		res, err := engine.StartOIDCLoginStateless(r.Context())
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		http.SetCookie(w, &http.Cookie{ //nolint:gosec // Secure is configurable via CookieSecure (true by default in production); HttpOnly and SameSite=Lax are enforced
			Name:     cookieOIDCState,
			Value:    res.SealedState,
			Path:     "/admin-api/v1/auth/oidc",
			HttpOnly: true,
			Secure:   engine.Config().CookieSecure,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   600,
		})
		httpx.WriteJSON(w, http.StatusOK, res)
	})

	r.Get("/admin-api/v1/auth/oidc/callback", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if !checkAdminAuthRateLimit(w, r, engine) {
			return
		}
		clearOIDCStateCookie(w, engine)

		q := r.URL.Query()
		stateParam := strings.TrimSpace(q.Get("state"))
		stateCookie, err := r.Cookie(cookieOIDCState)
		if err != nil || stateParam == "" || strings.TrimSpace(stateCookie.Value) == "" {
			httpx.WriteError(w, domain.ErrUnauthorizedCode("invalid_oidc_state", "missing or mismatched OIDC state cookie"))
			return
		}

		res, err := engine.CompleteOIDCCallbackStateless(r.Context(), stateCookie.Value, stateParam, q.Get("code"), httpx.ClientIPForConfig(r, engine.Config()), r.UserAgent())
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		writeCookieAuthJSON(w, engine, http.StatusOK, res)
	})

	r.Get("/admin-api/v1/auth/managed-sso", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		w.Header().Set("Referrer-Policy", "no-referrer")
		if !engine.Config().ManagedMode {
			httpx.WriteError(w, domain.ErrNotFound("managed_sso_disabled", "managed cloud SSO is not enabled on this instance"))
			return
		}
		if !checkAdminAuthRateLimit(w, r, engine) {
			return
		}

		underAdmin := isManagedSSOAdminMount(r.URL.Query().Get("next"))
		res, err := engine.CompleteManagedSSOLogin(
			r.Context(),
			r.URL.Query().Get("token"),
			httpx.ClientIPForConfig(r, engine.Config()),
			r.UserAgent(),
		)
		if err != nil {
			accept := strings.ToLower(r.Header.Get("Accept"))
			if strings.Contains(accept, "application/json") && !strings.Contains(accept, "text/html") {
				httpx.WriteError(w, err)
				return
			}
			loginPath := "/login"
			if underAdmin {
				loginPath = "/admin/login"
			}
			errCode := "invalid_token"
			var apiErr *domain.APIError
			if errors.As(err, &apiErr) && apiErr.Code != "" {
				errCode = apiErr.Code
			}
			http.Redirect(w, r, loginPath+"?sso_error="+url.QueryEscape(errCode), http.StatusSeeOther)
			return
		}

		httpx.SetAuthCookies(w, engine, res.AccessToken, res.RefreshToken)
		if underAdmin {
			http.Redirect(w, r, "/admin", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})

	r.Post("/admin-api/v1/auth/managed-sso/revoke", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if !engine.Config().ManagedMode {
			httpx.WriteError(w, domain.ErrNotFound("managed_sso_disabled", "managed cloud SSO is not enabled on this instance"))
			return
		}
		var body struct {
			Token string `json:"token"`
		}
		if err := httpx.DecodeJSON(w, r, &body); err != nil {
			httpx.WriteError(w, err)
			return
		}
		revoked, err := engine.RevokeManagedSSOSessions(r.Context(), body.Token)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"revoked": revoked})
	})

	r.Post("/admin-api/v1/invitations/accept", func(w http.ResponseWriter, r *http.Request) {
		setNoStoreHeaders(w)
		if err := httpx.VerifyPublicAuthOrigin(r, []string{engine.Config().WebAuthnRPOrigin}, engine.Config().CookieSecure); err != nil {
			httpx.WriteError(w, err)
			return
		}
		if !checkAdminAuthRateLimit(w, r, engine) {
			return
		}
		var input core.AcceptInvitationInput
		if err := httpx.DecodeJSON(w, r, &input); err != nil {
			httpx.WriteError(w, err)
			return
		}
		input.IPAddress = httpx.ClientIPForConfig(r, engine.Config())
		input.UserAgent = r.UserAgent()
		res, err := engine.AcceptInvitation(r.Context(), input)
		if err != nil {
			httpx.WriteError(w, err)
			return
		}
		writeCookieAuthJSON(w, engine, http.StatusCreated, res)
	})
}

func isManagedSSOAdminMount(raw string) bool {
	p := strings.TrimSpace(raw)
	return p == "/admin" || p == "/admin/"
}

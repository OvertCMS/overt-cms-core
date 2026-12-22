package delivery

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
	"github.com/OvertCMS/overt-cms-core/internal/ratelimit"
)

// registerDeliveryFormRoutes mounts public headless form discovery and submission endpoints.
// These endpoints stay public for active forms even when DeliveryRequireAPIKey is enabled for
// content reads; individual forms may still opt into requireApiKey for server-side proxy usage.
func registerDeliveryFormRoutes(r chi.Router, engine *core.Engine) {
	r.Group(func(fr chi.Router) {
		fr.Use(deliverySiteVaryMiddleware)
		fr.Use(httpx.RequestTimeout(httpx.DefaultDeliveryTimeout))

		fr.Options("/delivery/v1/forms/{slug}", func(w http.ResponseWriter, req *http.Request) {
			handleFormCORSPreflight(w, req, engine, chi.URLParam(req, "slug"))
		})
		fr.Options("/delivery/v1/forms/{slug}/submissions", func(w http.ResponseWriter, req *http.Request) {
			handleFormCORSPreflight(w, req, engine, chi.URLParam(req, "slug"))
		})

		fr.Get("/delivery/v1/forms/{slug}", func(w http.ResponseWriter, req *http.Request) {
			siteSlug := httpx.ResolveSiteSlug(req, engine)
			clientIP := httpx.ClientIPForConfig(req, engine.Config())
			pub, form, err := engine.GetPublicForm(req.Context(), siteSlug, chi.URLParam(req, "slug"), clientIP)
			if err != nil {
				if origin := strings.TrimSpace(req.Header.Get("Origin")); origin != "" {
					if _, ok := core.NormalizeFormOrigin(origin); ok {
						w.Header().Set("Access-Control-Allow-Origin", origin)
						ensureVaryHeader(w, "Origin")
					}
				} else {
					w.Header().Set("Access-Control-Allow-Origin", "*")
				}
				w.Header().Set("Access-Control-Expose-Headers", "Retry-After")
				writeFormError(w, req, err, false)
				return
			}
			if !applyFormCORSHeaders(w, req, form) {
				httpx.WriteError(w, domain.ErrForbidden("origin_not_allowed", "request origin is not allowed for this form"))
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			httpx.WriteJSON(w, http.StatusOK, map[string]any{"form": pub})
		})

		fr.Post("/delivery/v1/forms/{slug}/submissions", func(w http.ResponseWriter, req *http.Request) {
			siteSlug := httpx.ResolveSiteSlug(req, engine)
			formSlug := chi.URLParam(req, "slug")
			clientIP := httpx.ClientIPForConfig(req, engine.Config())

			// Fast O(1) lookup (no stats scan) to enforce per-form CORS before reading the body.
			formMeta, _ := engine.GetFormConfig(req.Context(), siteSlug, formSlug)
			if formMeta != nil {
				if !applyFormCORSHeaders(w, req, formMeta) {
					httpx.WriteError(w, domain.ErrForbidden("origin_not_allowed", "request origin is not allowed for this form"))
					return
				}
			}

			// Optional Bearer API key authentication (validated for site & scope inside engine.SubmitForm).
			var apiKey *domain.APIKey
			if authHeader := strings.TrimSpace(req.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
				token := strings.TrimSpace(authHeader[7:])
				if token != "" {
					if key, err := engine.AuthenticateAPIKey(req.Context(), token, clientIP); err == nil {
						apiKey = key
					}
				}
			}

			data, source, contentType, err := decodePublicFormBody(w, req)
			if err != nil {
				writeFormError(w, req, err, source == "form")
				return
			}

			res, form, err := engine.SubmitForm(req.Context(), siteSlug, formSlug, core.SubmitFormInput{
				Data:           data,
				Origin:         req.Header.Get("Origin"),
				Referer:        req.Header.Get("Referer"),
				UserAgent:      req.Header.Get("User-Agent"),
				ClientIP:       clientIP,
				VisitorIP:      strings.TrimSpace(req.Header.Get("X-OvertCMS-Visitor-IP")),
				ContentType:    contentType,
				Source:         source,
				IdempotencyKey: req.Header.Get("Idempotency-Key"),
				APIKey:         apiKey,
			})
			if err != nil {
				if form != nil {
					applyFormCORSHeaders(w, req, form)
				}
				writeFormError(w, req, err, source == "form")
				return
			}

			if form != nil {
				applyFormCORSHeaders(w, req, form)
			}
			w.Header().Set("Cache-Control", "no-store")

			// Native HTML <form> posts with a configured redirectUrl redirect cleanly with 303 See Other.
			if source == "form" && res.RedirectURL != "" && prefersHTMLResponse(req.Header.Get("Accept")) {
				http.Redirect(w, req, res.RedirectURL, http.StatusSeeOther) //nolint:gosec // G710: redirectUrl is validated admin-configured form setting, never user input
				return
			}

			status := http.StatusCreated
			if res.Duplicate {
				status = http.StatusOK
			}
			body := map[string]any{
				"submission": map[string]any{
					"id":        res.Submission.ID,
					"formSlug":  res.Submission.FormSlug,
					"createdAt": res.Submission.CreatedAt,
				},
				"message":   res.Message,
				"duplicate": res.Duplicate,
			}
			if res.RedirectURL != "" {
				body["redirectUrl"] = res.RedirectURL
			}
			httpx.WriteJSON(w, status, body)
		})
	})
}

func handleFormCORSPreflight(w http.ResponseWriter, req *http.Request, engine *core.Engine, formSlug string) {
	// Lightweight per-IP rate limit on preflight to prevent unthrottled DB hits.
	normIP := ratelimit.NormalizeIPKey(httpx.ClientIPForConfig(req, engine.Config()))
	if normIP != "" {
		allowed, retryAfter := engine.CheckWindowRateLimit(req.Context(), "form-opt:"+normIP, 120, time.Minute)
		if !allowed {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			w.Header().Set("Access-Control-Expose-Headers", "Retry-After")
			httpx.WriteError(w, domain.ErrRateLimited(fmt.Sprintf("too many requests; try again in %d seconds", retryAfter)))
			return
		}
	}

	// Browsers do not include custom header values (like X-OvertCMS-Site) on CORS preflight requests;
	// they only declare the header name in Access-Control-Request-Headers. Allow the preflight so the
	// actual GET/POST carrying X-OvertCMS-Site reaches the exact site and enforces per-form allowedOrigins.
	reqHeaders := strings.ToLower(req.Header.Get("Access-Control-Request-Headers"))
	hasSiteQuery := strings.TrimSpace(req.URL.Query().Get("site")) != ""
	hasSiteHeader := strings.TrimSpace(req.Header.Get(httpx.HeaderSiteSlug)) != ""
	if !hasSiteQuery && !hasSiteHeader && strings.Contains(reqHeaders, strings.ToLower(httpx.HeaderSiteSlug)) {
		origin := strings.TrimSpace(req.Header.Get("Origin"))
		if origin != "" {
			if _, ok := core.NormalizeFormOrigin(origin); ok {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				ensureVaryHeader(w, "Origin")
			}
		} else {
			w.Header().Set("Access-Control-Allow-Origin", "*")
		}
		writeFormPreflightHeaders(w)
		w.WriteHeader(http.StatusNoContent)
		return
	}

	siteSlug := httpx.ResolveSiteSlug(req, engine)
	form, err := engine.GetFormConfig(req.Context(), siteSlug, formSlug)
	if err != nil {
		httpx.WriteError(w, err)
		return
	}
	if !applyFormCORSHeaders(w, req, form) {
		httpx.WriteError(w, domain.ErrForbidden("origin_not_allowed", "request origin is not allowed for this form"))
		return
	}
	writeFormPreflightHeaders(w)
	w.WriteHeader(http.StatusNoContent)
}

func writeFormPreflightHeaders(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, Idempotency-Key, X-OvertCMS-Site, X-OvertCMS-Visitor-IP")
	w.Header().Set("Access-Control-Expose-Headers", "Retry-After")
	w.Header().Set("Access-Control-Max-Age", "600")
}

func ensureVaryHeader(w http.ResponseWriter, token string) {
	for _, existing := range w.Header().Values("Vary") {
		for _, part := range strings.Split(existing, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return
			}
		}
	}
	w.Header().Add("Vary", token)
}

func applyFormCORSHeaders(w http.ResponseWriter, req *http.Request, form *domain.Form) bool {
	origin := strings.TrimSpace(req.Header.Get("Origin"))
	if form == nil {
		return true
	}
	w.Header().Set("Access-Control-Expose-Headers", "Retry-After")
	allowed := form.Settings.AllowedOrigins
	if len(allowed) == 0 {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		return true
	}
	ensureVaryHeader(w, "Origin")
	if origin == "" {
		return true
	}
	normOrigin, ok := core.NormalizeFormOrigin(origin)
	if !ok {
		return false
	}
	for _, a := range allowed {
		if a == "*" {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			return true
		}
		if normAllowed, aOK := core.NormalizeFormOrigin(a); aOK && normAllowed == normOrigin {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			return true
		}
	}
	return false
}

func writeFormError(w http.ResponseWriter, req *http.Request, err error, isHTMLForm bool) {
	var apiErr *domain.APIError
	if errors.As(err, &apiErr) {
		if apiErr.Status == http.StatusTooManyRequests && apiErr.Details != nil {
			if secs, ok := apiErr.Details["retryAfterSeconds"].(int); ok && secs > 0 {
				w.Header().Set("Retry-After", strconv.Itoa(secs))
				w.Header().Set("Access-Control-Expose-Headers", "Retry-After")
			}
		}
		if isHTMLForm && prefersHTMLResponse(req.Header.Get("Accept")) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(apiErr.Status)
			_, _ = fmt.Fprintf(w,
				"<!doctype html><html><head><meta charset=\"utf-8\"><title>Form Submission Error</title></head><body><h1>Form submission could not be completed</h1><p>%s</p></body></html>",
				html.EscapeString(apiErr.Message),
			)
			return
		}
	}
	httpx.WriteError(w, err)
}

func decodePublicFormBody(w http.ResponseWriter, req *http.Request) (map[string]any, string, string, error) {
	req.Body = http.MaxBytesReader(w, req.Body, core.MaxFormSubmissionBodyBytes)
	rawCT := strings.TrimSpace(req.Header.Get("Content-Type"))
	mediaType := ""
	if rawCT != "" {
		if mt, _, err := mime.ParseMediaType(rawCT); err == nil {
			mediaType = strings.ToLower(mt)
		}
	}

	switch mediaType {
	case "", "application/json":
		body, err := io.ReadAll(req.Body)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				return nil, "json", mediaType, &domain.APIError{
					Status:  http.StatusRequestEntityTooLarge,
					Code:    "payload_too_large",
					Message: "form submission exceeds maximum allowed size of 64 KiB",
				}
			}
			return nil, "json", mediaType, domain.ErrBadRequest("invalid_body", "failed to read request body")
		}
		if len(strings.TrimSpace(string(body))) == 0 {
			return map[string]any{}, "json", "application/json", nil
		}
		dec := json.NewDecoder(strings.NewReader(string(body)))
		dec.UseNumber()
		var payload map[string]any
		if err := dec.Decode(&payload); err != nil {
			return nil, "json", "application/json", domain.ErrBadRequest("invalid_json", "request body must be a valid JSON object")
		}
		if len(payload) == 1 {
			if inner, ok := payload["data"].(map[string]any); ok {
				return inner, "json", "application/json", nil
			}
		}
		return payload, "json", "application/json", nil

	case "application/x-www-form-urlencoded":
		body, err := io.ReadAll(req.Body)
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				return nil, "form", mediaType, &domain.APIError{
					Status:  http.StatusRequestEntityTooLarge,
					Code:    "payload_too_large",
					Message: "form submission exceeds maximum allowed size of 64 KiB",
				}
			}
			return nil, "form", mediaType, domain.ErrBadRequest("invalid_body", "failed to read form body")
		}
		vals, err := url.ParseQuery(string(body))
		if err != nil {
			return nil, "form", mediaType, domain.ErrBadRequest("invalid_form_body", "malformed form-urlencoded body")
		}
		return urlValuesToMap(vals), "form", mediaType, nil

	case "multipart/form-data":
		if err := req.ParseMultipartForm(core.MaxFormSubmissionBodyBytes); err != nil { //nolint:gosec // G120: req.Body is already bounded by http.MaxBytesReader to 64 KiB
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				return nil, "form", mediaType, &domain.APIError{
					Status:  http.StatusRequestEntityTooLarge,
					Code:    "payload_too_large",
					Message: "form submission exceeds maximum allowed size of 64 KiB",
				}
			}
			return nil, "form", mediaType, domain.ErrBadRequest("invalid_multipart", "failed to parse multipart form data")
		}
		if req.MultipartForm != nil {
			defer func() { _ = req.MultipartForm.RemoveAll() }()
			if len(req.MultipartForm.File) > 0 {
				return nil, "form", mediaType, &domain.APIError{
					Status:  http.StatusUnprocessableEntity,
					Code:    "file_uploads_not_supported",
					Message: "unauthenticated binary file uploads are not supported on public form endpoints",
				}
			}
			return urlValuesToMap(req.MultipartForm.Value), "form", mediaType, nil
		}
		return map[string]any{}, "form", mediaType, nil

	default:
		return nil, "", mediaType, &domain.APIError{
			Status:  http.StatusUnsupportedMediaType,
			Code:    "unsupported_media_type",
			Message: "Content-Type must be application/json, application/x-www-form-urlencoded, or multipart/form-data",
		}
	}
}

func urlValuesToMap(vals url.Values) map[string]any {
	out := make(map[string]any, len(vals))
	for k, list := range vals {
		if len(list) == 1 {
			out[k] = list[0]
		} else if len(list) > 1 {
			out[k] = append([]string(nil), list...)
		}
	}
	return out
}

func prefersHTMLResponse(accept string) bool {
	low := strings.ToLower(accept)
	if low == "" {
		return false
	}
	if strings.Contains(low, "application/json") && !strings.Contains(low, "text/html") {
		return false
	}
	return strings.Contains(low, "text/html")
}

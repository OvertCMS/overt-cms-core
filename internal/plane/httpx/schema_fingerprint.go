package httpx

import (
	"context"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
)

const (
	// HeaderIfSchemaFingerprint is the optional precondition header carrying a caller's cached schema fingerprint.
	HeaderIfSchemaFingerprint = "If-Schema-Fingerprint"
	// HeaderIfSchemaFingerprintMode selects precondition semantics ("exact" rejects any drift, including capability gains).
	HeaderIfSchemaFingerprintMode = "If-Schema-Fingerprint-Mode"
	// HeaderSchemaFingerprintMode echoes the enforced precondition mode ("exact") on responses.
	HeaderSchemaFingerprintMode = "X-Schema-Fingerprint-Mode"
	// HeaderSchemaFingerprint returns the active schema fingerprint on responses.
	HeaderSchemaFingerprint = "X-Schema-Fingerprint"
	// HeaderSchemaWarning signals non-breaking schema drift (capability gain) to callers.
	HeaderSchemaWarning = "X-Schema-Warning"
)

const schemaWarningsKey ctxKey = "schema_warnings"

// SchemaWarningsFromContext retrieves non-breaking schema warnings attached by IfSchemaFingerprint middleware.
func SchemaWarningsFromContext(ctx context.Context) []core.SchemaWarning {
	if v, ok := ctx.Value(schemaWarningsKey).([]core.SchemaWarning); ok {
		return v
	}
	return nil
}

// resolvePostTypeSlugFromRequest extracts the target post-type slug from chi URL params
// or (when middleware runs prior to chi route matching) from canonical path segments.
func resolvePostTypeSlugFromRequest(r *http.Request) string {
	if r == nil {
		return ""
	}
	if pt := strings.TrimSpace(chi.URLParam(r, "postType")); pt != "" {
		return pt
	}
	if pt := strings.TrimSpace(chi.URLParam(r, "postTypeSlug")); pt != "" {
		return pt
	}
	p := strings.Trim(strings.TrimSpace(r.URL.Path), "/")
	if p == "" {
		return ""
	}
	parts := strings.Split(p, "/")
	switch {
	case len(parts) >= 4 && parts[0] == "agent" && parts[1] == "v1":
		switch parts[2] {
		case "collections", "singletons", "post-types":
			return strings.TrimSpace(parts[3])
		case "schema":
			if len(parts) >= 5 && parts[3] == "post-types" {
				return strings.TrimSpace(parts[4])
			}
		}
	case len(parts) >= 6 && parts[0] == "admin-api" && parts[1] == "v1" && parts[2] == "sites" && strings.TrimSpace(parts[3]) != "":
		switch parts[4] {
		case "collections", "singletons", "post-types":
			return strings.TrimSpace(parts[5])
		}
	}
	return ""
}

// IfSchemaFingerprint returns reusable HTTP middleware enforcing the If-Schema-Fingerprint
// precondition header against the site resolved by siteSlugResolver (defaulting to the
// engine's default site when resolver is nil or returns empty) and scoped to the target
// post type when present in the request route.
//
//   - Absent header or exact fingerprint match: proceeds transparently.
//   - Non-breaking capability gain: attaches warnings to request context + sets X-Schema-Warning
//     and X-Schema-Fingerprint response headers, and proceeds.
//   - Breaking drift, cross-post-type mismatch, or unknown fingerprint: short-circuits with 409 schema_drift_detected.
func IfSchemaFingerprint(engine *core.Engine, siteSlugResolver func(*http.Request) string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// If-Schema-Fingerprint is a write precondition; ignore on read-only methods so
			// read-only keys cannot trigger historical schema drift classification on GET routes.
			if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
				next.ServeHTTP(w, r)
				return
			}
			headerExact, modeErr := parseSchemaFingerprintMode(r.Header.Values(HeaderIfSchemaFingerprintMode))
			if modeErr != nil {
				WriteError(w, modeErr)
				return
			}
			var queryModeVals []string
			for k, vals := range r.URL.Query() {
				if strings.EqualFold(k, "schemaFingerprintMode") {
					queryModeVals = append(queryModeVals, vals...)
				}
			}
			queryExact, qModeErr := parseSchemaFingerprintMode(queryModeVals)
			if qModeErr != nil {
				WriteError(w, qModeErr)
				return
			}
			exactMode := headerExact || queryExact
			expected := strings.TrimSpace(r.Header.Get(HeaderIfSchemaFingerprint))
			if expected == "" {
				if exactMode {
					WriteError(w, domain.ErrBadRequest("missing_schema_fingerprint",
						"If-Schema-Fingerprint header is required when If-Schema-Fingerprint-Mode is exact"))
					return
				}
				next.ServeHTTP(w, r)
				return
			}

			siteSlug := ""
			if siteSlugResolver != nil {
				siteSlug = strings.TrimSpace(siteSlugResolver(r))
			}
			if siteSlug == "" {
				siteSlug = ResolveSiteSlug(r, engine)
			}
			if exactMode {
				// Exact-match mode: reject any mismatch immediately (including capability gains)
				// against the live computed schema fingerprint and propagate into request context
				// so RunSchemaMutationTx re-verifies it atomically under the site schema lock.
				contract, err := engine.GetSiteSchema(r.Context(), siteSlug)
				if err != nil {
					WriteError(w, err)
					return
				}
				if contract.SchemaFingerprint != expected {
					WriteError(w, domain.ErrConflictWithDetails(
						"schema_fingerprint_mismatch",
						"site schema was concurrently modified; exact If-Schema-Fingerprint precondition failed",
						map[string]any{
							"expectedFingerprint": expected,
							"currentFingerprint":  contract.SchemaFingerprint,
						},
					))
					return
				}
				// Only echo X-Schema-Fingerprint-Mode: exact on routes that enforce exact
				// schema fingerprinting atomically inside RunSchemaMutationTx (not visibility/redirects).
				if routeEnforcesExactSchemaTx(r) {
					w.Header().Set(HeaderSchemaFingerprintMode, "exact")
				}
				ctx := core.WithExactSchemaFingerprint(r.Context(), expected)
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}

			postTypeSlug := resolvePostTypeSlugFromRequest(r)
			warnings, err := engine.CheckSchemaFingerprintForPostType(r.Context(), siteSlug, postTypeSlug, expected)
			if err != nil {
				WriteError(w, err)
				return
			}

			ctx := r.Context()
			if len(warnings) > 0 {
				w.Header().Set(HeaderSchemaWarning, warnings[0].Code)
				if warnings[0].CurrentFingerprint != "" {
					w.Header().Set(HeaderSchemaFingerprint, warnings[0].CurrentFingerprint)
				}
				ctx = context.WithValue(ctx, schemaWarningsKey, warnings)
			}

			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// routeEnforcesExactSchemaTx returns true only for exact route patterns whose handlers
// enforce the exact schema fingerprint atomically inside RunSchemaMutationTx.
// Matching path segments structurally avoids false negatives when user-chosen post-type
// or component slugs contain words like "visibility" or "redirects", and avoids falsely
// echoing X-Schema-Fingerprint-Mode: exact on entry/singleton/visibility/redirect routes.
func routeEnforcesExactSchemaTx(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	p := strings.Trim(strings.TrimSpace(r.URL.Path), "/")
	if p == "" {
		return false
	}
	parts := strings.Split(p, "/")
	switch {
	case len(parts) == 3 && parts[0] == "agent" && parts[1] == "v1" && (parts[2] == "site" || parts[2] == "visibility"):
		return r.Method == http.MethodPatch
	case (len(parts) == 4 || len(parts) == 5) && parts[0] == "agent" && parts[1] == "v1" && parts[2] == "schema" &&
		(parts[3] == "components" || parts[3] == "post-types"):
		if len(parts) == 4 {
			return r.Method == http.MethodPost
		}
		return parts[4] != "" && (r.Method == http.MethodPatch || r.Method == http.MethodDelete)
	case len(parts) == 4 && parts[0] == "admin-api" && parts[1] == "v1" && parts[2] == "sites" && parts[3] != "":
		return r.Method == http.MethodPatch
	case len(parts) == 5 && parts[0] == "admin-api" && parts[1] == "v1" && parts[2] == "sites" && parts[3] != "" && parts[4] == "visibility":
		return r.Method == http.MethodPatch
	case (len(parts) == 5 || len(parts) == 6) && parts[0] == "admin-api" && parts[1] == "v1" && parts[2] == "sites" && parts[3] != "" &&
		(parts[4] == "components" || parts[4] == "post-types"):
		if len(parts) == 5 {
			return r.Method == http.MethodPost
		}
		return parts[5] != "" && (r.Method == http.MethodPatch || r.Method == http.MethodDelete)
	default:
		return false
	}
}

func parseSchemaFingerprintMode(values []string) (bool, error) {
	seenExact := false
	for _, raw := range values {
		for _, part := range strings.Split(raw, ",") {
			tok := strings.TrimSpace(part)
			if tok == "" {
				continue
			}
			if strings.EqualFold(tok, "exact") {
				seenExact = true
				continue
			}
			return false, domain.ErrBadRequest("invalid_schema_fingerprint_mode", "If-Schema-Fingerprint-Mode must be \"exact\" when provided")
		}
	}
	return seenExact, nil
}

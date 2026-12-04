package httpx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
)

const (
	HeaderIdempotencyKey      = "Idempotency-Key"
	HeaderIdempotencyReplayed = "Idempotency-Replayed"
	HeaderNullSemantics       = "X-Null-Semantics"
	HeaderIfMatch             = "If-Match"
	HeaderPreviewToken        = "X-Preview-Token"
	HeaderSurrogateKey        = "Surrogate-Key"

	maxIdempotentLiveResponseBytes = 16 << 20 // 16 MiB cap for live first-caller response buffering
)

type responseRecorder struct {
	header      http.Header
	body        bytes.Buffer
	status      int
	wroteHeader bool
	truncated   bool
	logMeta     errorLogMeta
}

func newResponseRecorder(parent http.ResponseWriter) *responseRecorder {
	return &responseRecorder{
		header:  make(http.Header),
		status:  http.StatusOK,
		logMeta: findErrorLogMeta(parent),
	}
}

func (rr *responseRecorder) errorLogMetadata() (*slog.Logger, string, string, string, string) {
	if rr.logMeta == nil {
		return nil, "", "", "", ""
	}
	return rr.logMeta.errorLogMetadata()
}

func (rr *responseRecorder) Header() http.Header {
	return rr.header
}

func (rr *responseRecorder) WriteHeader(code int) {
	if rr.wroteHeader {
		return
	}
	rr.wroteHeader = true
	rr.status = code
}

func (rr *responseRecorder) Write(b []byte) (int, error) {
	if !rr.wroteHeader {
		rr.WriteHeader(http.StatusOK)
	}
	remaining := maxIdempotentLiveResponseBytes - rr.body.Len()
	if remaining <= 0 {
		rr.truncated = true
		return len(b), nil
	}
	if len(b) > remaining {
		_, _ = rr.body.Write(b[:remaining])
		rr.truncated = true
		return len(b), nil
	}
	return rr.body.Write(b)
}

func isDryRunQuery(r *http.Request) bool {
	if raw := strings.TrimSpace(r.URL.Query().Get("dryRun")); raw != "" {
		if parsed, err := strconv.ParseBool(raw); err == nil && parsed {
			return true
		}
	}
	return false
}

func isDryRunJSONBody(bodyBytes []byte) bool {
	if len(bytes.TrimSpace(bodyBytes)) == 0 {
		return false
	}
	var probe struct {
		DryRun bool `json:"dryRun"`
	}
	return json.Unmarshal(bodyBytes, &probe) == nil && probe.DryRun
}

// routeSupportsDryRun reports whether the matched route genuinely supports dry-run execution
// via query param and/or JSON body. Routes that ignore dryRun (PATCH, DELETE, publish,
// unpublish, archive, trash, restore, batch, media, etc.) MUST NEVER skip idempotency.
func routeSupportsDryRun(r *http.Request) (supportsQuery bool, supportsJSONBody bool) {
	if r == nil || r.Method != http.MethodPost {
		return false, false
	}
	p := strings.Trim(strings.TrimSpace(r.URL.Path), "/")
	if p == "" {
		return false, false
	}
	parts := strings.Split(p, "/")
	// POST /agent/v1/collections/{postType}/entries
	if len(parts) == 5 &&
		parts[0] == "agent" && parts[1] == "v1" && parts[2] == "collections" && parts[3] != "" && parts[4] == "entries" {
		return true, true
	}
	// POST /admin-api/v1/sites/{siteSlug}/collections/{postType}/entries
	if len(parts) == 7 &&
		parts[0] == "admin-api" && parts[1] == "v1" && parts[2] == "sites" && parts[3] != "" &&
		parts[4] == "collections" && parts[5] != "" && parts[6] == "entries" {
		return true, true
	}
	// POST /admin-api/v1/sites/{siteSlug}/import
	if len(parts) == 5 &&
		parts[0] == "admin-api" && parts[1] == "v1" && parts[2] == "sites" && parts[3] != "" && parts[4] == "import" {
		return true, false
	}
	return false, false
}

type canonicalMultipartPart struct {
	name     string
	filename string
	headers  string
	bodyHash string
	body     []byte
}

// canonicalizeMultipartForHash parses a multipart/form-data body and builds a deterministic
// representation of all parts (names, filenames, normalized part headers, and contents)
// completely independent of the random client-generated MIME boundary string.
func canonicalizeMultipartForHash(contentType string, bodyBytes []byte) ([]byte, bool) {
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil || !strings.EqualFold(mediaType, "multipart/form-data") {
		return nil, false
	}
	boundary := params["boundary"]
	if boundary == "" {
		return nil, false
	}

	mr := multipart.NewReader(bytes.NewReader(bodyBytes), boundary)
	parts := make([]canonicalMultipartPart, 0, 4)
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, false
		}
		partBody, readErr := io.ReadAll(part)
		_ = part.Close()
		if readErr != nil {
			return nil, false
		}

		headerKeys := make([]string, 0, len(part.Header))
		for k := range part.Header {
			headerKeys = append(headerKeys, k)
		}
		sort.Strings(headerKeys)
		var hdrBuf strings.Builder
		for _, k := range headerKeys {
			vals := append([]string(nil), part.Header[k]...)
			sort.Strings(vals)
			for _, v := range vals {
				hdrBuf.WriteString(strings.ToLower(k))
				hdrBuf.WriteByte(':')
				hdrBuf.WriteString(strings.TrimSpace(v))
				hdrBuf.WriteByte('\n')
			}
		}

		sum := sha256.Sum256(partBody)
		parts = append(parts, canonicalMultipartPart{
			name:     part.FormName(),
			filename: part.FileName(),
			headers:  hdrBuf.String(),
			bodyHash: hex.EncodeToString(sum[:]),
			body:     partBody,
		})
	}

	sort.Slice(parts, func(i, j int) bool {
		if parts[i].name != parts[j].name {
			return parts[i].name < parts[j].name
		}
		if parts[i].filename != parts[j].filename {
			return parts[i].filename < parts[j].filename
		}
		if parts[i].headers != parts[j].headers {
			return parts[i].headers < parts[j].headers
		}
		return parts[i].bodyHash < parts[j].bodyHash
	})

	var out bytes.Buffer
	out.WriteString("multipart/form-data-canonical-v1\n")
	for _, p := range parts {
		out.WriteString("--part--\n")
		out.WriteString("name=")
		out.WriteString(p.name)
		out.WriteString("\nfilename=")
		out.WriteString(p.filename)
		out.WriteString("\nheaders:\n")
		out.WriteString(p.headers)
		out.WriteString("body:")
		out.WriteString(strconv.Itoa(len(p.body)))
		out.WriteByte(':')
		out.Write(p.body)
		out.WriteByte('\n')
	}
	return out.Bytes(), true
}

func extractCriticalHeaders(h http.Header) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string)
	for _, key := range []string{
		"ETag",
		"Cache-Control",
		"Pragma",
		"Location",
		"Content-Type",
		HeaderSchemaWarning,
		HeaderSchemaFingerprint,
	} {
		if v := strings.TrimSpace(h.Get(key)); v != "" {
			out[key] = v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func extractEntryETagFromJSON(body []byte) string {
	var probe struct {
		Entry *struct {
			ETag string `json:"etag"`
		} `json:"entry"`
	}
	if err := json.Unmarshal(body, &probe); err == nil && probe.Entry != nil && strings.TrimSpace(probe.Entry.ETag) != "" {
		return strings.TrimSpace(probe.Entry.ETag)
	}
	return ""
}

// Idempotency returns HTTP middleware implementing atomic Idempotency-Key deduplication
// on mutating HTTP methods (POST, PATCH, PUT, DELETE).
func Idempotency(
	engine *core.Engine,
	siteSlugResolver func(*http.Request) string,
	actorResolver func(*http.Request) domain.Actor,
) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost && r.Method != http.MethodPatch && r.Method != http.MethodPut && r.Method != http.MethodDelete {
				next.ServeHTTP(w, r)
				return
			}

			key := strings.TrimSpace(r.Header.Get(HeaderIdempotencyKey))
			if key == "" {
				next.ServeHTTP(w, r)
				return
			}

			supportsDryRunQuery, supportsDryRunBody := routeSupportsDryRun(r)

			// Dry runs must NEVER write to operations — ONLY on routes that genuinely support dryRun.
			if supportsDryRunQuery && isDryRunQuery(r) {
				next.ServeHTTP(w, r)
				return
			}

			// Reject streaming or large (>1 MiB) multipart/form-data uploads when Idempotency-Key is set
			// so clients never suffer silent duplicate writes.
			contentType := r.Header.Get("Content-Type")
			isMultipart := strings.HasPrefix(strings.ToLower(strings.TrimSpace(contentType)), "multipart/form-data")
			if isMultipart && (r.ContentLength < 0 || r.ContentLength > MaxJSONBodyBytes) {
				WriteError(w, domain.ErrBadRequest("idempotency_body_too_large", "Idempotency-Key is not supported for streaming or multipart bodies exceeding 1 MiB; omit Idempotency-Key or use a presigned upload"))
				return
			}

			r.Body = http.MaxBytesReader(w, r.Body, MaxJSONBodyBytes)
			bodyBytes, err := io.ReadAll(r.Body)
			if err != nil {
				var maxBytesErr *http.MaxBytesError
				if errors.As(err, &maxBytesErr) {
					if isMultipart {
						WriteError(w, domain.ErrBadRequest("idempotency_body_too_large", "Idempotency-Key is not supported for multipart bodies exceeding 1 MiB; omit Idempotency-Key or use a presigned upload"))
						return
					}
					WriteError(w, domain.ErrBadRequest("body_too_large", "request body exceeds maximum allowed size"))
					return
				}
				WriteError(w, domain.ErrBadRequest("invalid_body", "failed to read request body"))
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(bodyBytes))

			// Dry runs indicated in JSON body must NEVER write to operations either (only on dryRun-capable routes).
			if supportsDryRunBody && !isMultipart && isDryRunJSONBody(bodyBytes) {
				next.ServeHTTP(w, r)
				return
			}

			hashBody := bodyBytes
			if isMultipart {
				if canon, ok := canonicalizeMultipartForHash(contentType, bodyBytes); ok {
					hashBody = canon
				}
			}

			siteSlug := ""
			if siteSlugResolver != nil {
				siteSlug = strings.TrimSpace(siteSlugResolver(r))
			}
			if siteSlug == "" {
				siteSlug = ResolveSiteSlug(r, engine)
			}

			actor := domain.Actor{Kind: domain.ActorKindAPIKey, ID: "agent", Name: "Agent"}
			if actorResolver != nil {
				actor = actorResolver(r)
			}

			// Bind semantically significant mutation headers into the idempotency request hash
			// so replaying the same Idempotency-Key with different X-Null-Semantics or If-Match conflicts.
			nullSem := strings.ToLower(strings.TrimSpace(r.Header.Get(HeaderNullSemantics)))
			ifMatch := core.NormalizeETag(r.Header.Get(HeaderIfMatch))
			execCtx := r.Context()
			if nullSem != "" || ifMatch != "" {
				execCtx = core.WithIdempotencyHeaderSalt(execCtx, "null="+nullSem+"|if_match="+ifMatch)
			}

			var capturedHeaders http.Header
			res, execErr := engine.ExecuteIdempotent(
				execCtx,
				siteSlug,
				actor,
				key,
				r.Method,
				r.URL.RequestURI(),
				hashBody,
				func(ctx context.Context) (int, any) {
					rec := newResponseRecorder(w)
					reqCopy := r.WithContext(ctx)
					reqCopy.Body = io.NopCloser(bytes.NewReader(bodyBytes))
					next.ServeHTTP(rec, reqCopy)
					capturedHeaders = rec.header

					critHeaders := extractCriticalHeaders(rec.header)
					if rec.truncated {
						return rec.status, core.IdempotentPayload{
							Headers: critHeaders,
							Body: map[string]any{
								"truncated": true,
								"message":   "idempotent response body exceeded buffer limit",
							},
						}
					}
					raw := rec.body.Bytes()
					if rec.status == http.StatusNoContent || rec.status == http.StatusNotModified || len(raw) == 0 {
						return rec.status, core.IdempotentPayload{
							Headers:   critHeaders,
							EmptyBody: true,
						}
					}
					return rec.status, core.IdempotentPayload{
						Headers: critHeaders,
						RawBody: append([]byte(nil), raw...),
					}
				},
			)
			if execErr != nil {
				if res.RetryAfter > 0 {
					w.Header().Set("Retry-After", strconv.Itoa(res.RetryAfter))
				}
				WriteError(w, execErr)
				return
			}

			if res.Replayed {
				w.Header().Set(HeaderIdempotencyReplayed, "true")
				for k, v := range res.Headers {
					if strings.EqualFold(k, "Content-Length") || v == "" {
						continue
					}
					w.Header().Set(k, v)
				}
				if w.Header().Get("ETag") == "" && len(res.Body) > 0 {
					if etag := extractEntryETagFromJSON(res.Body); etag != "" {
						w.Header().Set("ETag", `"`+etag+`"`)
					}
				}
				if strings.Contains(string(res.Body), "[REDACTED_PREVIEW_TOKEN]") {
					if w.Header().Get("Cache-Control") == "" {
						w.Header().Set("Cache-Control", "no-store")
					}
					if w.Header().Get("Pragma") == "" {
						w.Header().Set("Pragma", "no-cache")
					}
				}
			} else {
				for k, vals := range capturedHeaders {
					if strings.EqualFold(k, "Content-Length") {
						continue
					}
					for _, v := range vals {
						w.Header().Add(k, v)
					}
				}
			}

			if res.EmptyBody || res.Status == http.StatusNoContent || res.Status == http.StatusNotModified {
				w.WriteHeader(res.Status)
				return
			}
			if w.Header().Get("Content-Type") == "" {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
			}
			w.WriteHeader(res.Status)
			if len(res.Body) > 0 {
				_, _ = w.Write(res.Body)
			}
		})
	}
}

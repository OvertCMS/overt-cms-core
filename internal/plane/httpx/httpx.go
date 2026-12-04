package httpx

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
)

const (
	// HeaderRequestID is the canonical request correlation header.
	HeaderRequestID = "X-Request-ID"
	// MaxJSONBodyBytes limits request JSON payloads for control-plane endpoints.
	MaxJSONBodyBytes int64 = 1 << 20 // 1 MiB
)

type ctxKey string

const requestIDKey ctxKey = "request_id"

// RequestIDFromContext returns the request ID stored by RequestID middleware.
func RequestIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(requestIDKey).(string); ok {
		return v
	}
	return ""
}

// NewBaseRouter builds a chi.Router configured with request ID, structured slog
// request logging, panic recovery, and canonical JSON 404/405 handlers.
func NewBaseRouter(plane string, logger *slog.Logger) chi.Router {
	return NewBaseRouterWithConfig(plane, config.Config{}, logger)
}

// NewBaseRouterWithConfig builds a chi.Router configured with request ID, trusted-proxy-aware
// request metadata, structured slog request logging, panic recovery, and canonical JSON 404/405 handlers.
func NewBaseRouterWithConfig(plane string, cfg config.Config, logger *slog.Logger) chi.Router {
	if logger == nil {
		logger = slog.Default()
	}
	r := chi.NewRouter()
	r.Use(RequestID)
	r.Use(RequestMetaMiddlewareWithProxy(cfg.TrustProxyHeaders, cfg.TrustedProxyCIDRs))
	r.Use(SlogLogger(plane, logger))
	r.Use(Recoverer(plane, logger))

	r.NotFound(func(w http.ResponseWriter, r *http.Request) {
		WriteError(w, domain.ErrNotFound("not_found", fmt.Sprintf("route %s %s not found", r.Method, r.URL.Path)))
	})
	r.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
		WriteError(w, domain.ErrMethodNotAllowed(fmt.Sprintf("method %s not allowed on %s", r.Method, r.URL.Path)))
	})

	return r
}

// RegisterHealthRoutes mounts /healthz and /readyz on r.
func RegisterHealthRoutes(r chi.Router, engine *core.Engine) {
	r.Get("/healthz", func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, engine.Health(r.Context()))
	})
	r.Get("/readyz", func(w http.ResponseWriter, r *http.Request) {
		status, err := engine.Ready(r.Context())
		if err != nil {
			WriteError(w, err)
			return
		}
		WriteJSON(w, http.StatusOK, status)
	})
}

// RequestID propagates or generates an X-Request-ID header for every request.
func RequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := strings.TrimSpace(r.Header.Get(HeaderRequestID))
		if !isSafeRequestID(reqID) {
			reqID = uuid.NewString()
		}
		w.Header().Set(HeaderRequestID, reqID)
		ctx := context.WithValue(r.Context(), requestIDKey, reqID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func isSafeRequestID(v string) bool {
	if v == "" || len(v) > 128 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

type statusWriter struct {
	http.ResponseWriter
	status      int
	bytes       int
	wroteHeader bool

	logger    *slog.Logger
	plane     string
	requestID string
	method    string
	path      string
}

func (sw *statusWriter) errorLogMetadata() (*slog.Logger, string, string, string, string) {
	return sw.logger, sw.plane, sw.requestID, sw.method, sw.path
}

func (sw *statusWriter) WriteHeader(code int) {
	if !sw.wroteHeader {
		sw.status = code
		sw.wroteHeader = true
		sw.ResponseWriter.WriteHeader(code)
	}
}

func (sw *statusWriter) Write(b []byte) (int, error) {
	if !sw.wroteHeader {
		sw.WriteHeader(http.StatusOK)
	}
	n, err := sw.ResponseWriter.Write(b)
	sw.bytes += n
	return n, err
}

func (sw *statusWriter) Unwrap() http.ResponseWriter {
	return sw.ResponseWriter
}

func (sw *statusWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := sw.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("response writer does not implement http.Hijacker")
	}
	return h.Hijack()
}

func (sw *statusWriter) Flush() {
	if f, ok := sw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// SlogLogger logs every HTTP request with structured attributes and attaches
// request-scoped metadata for WriteError 5xx cause logging.
func SlogLogger(plane string, logger *slog.Logger) func(http.Handler) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			reqID := RequestIDFromContext(r.Context())
			sw := &statusWriter{
				ResponseWriter: w,
				status:         http.StatusOK,
				logger:         logger,
				plane:          plane,
				requestID:      reqID,
				method:         r.Method,
				path:           r.URL.Path,
			}
			next.ServeHTTP(sw, r)

			logger.Info("http_request",
				slog.String("plane", plane),
				slog.String("method", r.Method),
				slog.String("path", r.URL.Path),
				slog.Int("status", sw.status),
				slog.Int("bytes", sw.bytes),
				slog.Float64("duration_ms", float64(time.Since(start).Microseconds())/1000.0),
				slog.String("request_id", reqID),
				slog.String("remote_addr", r.RemoteAddr),
				slog.String("client_ip", ClientIP(r)),
			)
		})
	}
}

// Recoverer catches panics in handlers, logs the stack trace, and responds with
// the canonical JSON internal error envelope (re-panicking http.ErrAbortHandler and
// avoiding double-writes if headers were already sent).
func Recoverer(plane string, logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tw := &headerTrackWriter{ResponseWriter: w}
			defer func(ctx context.Context) {
				if rec := recover(); rec != nil {
					if rec == http.ErrAbortHandler {
						panic(rec)
					}
					if logger != nil {
						logger.Error("http_panic_recovered",
							slog.String("plane", plane),
							slog.String("method", r.Method),
							slog.String("path", r.URL.Path),
							slog.String("request_id", RequestIDFromContext(ctx)),
							slog.Any("panic", rec),
							slog.String("stack", string(debug.Stack())),
						)
					}
					if !tw.wroteHeader {
						WriteError(w, domain.ErrInternal("internal server error", nil))
					}
				}
			}(r.Context())
			next.ServeHTTP(tw, r)
		})
	}
}

type headerTrackWriter struct {
	http.ResponseWriter
	wroteHeader bool
}

func (tw *headerTrackWriter) WriteHeader(code int) {
	tw.wroteHeader = true
	tw.ResponseWriter.WriteHeader(code)
}

func (tw *headerTrackWriter) Write(b []byte) (int, error) {
	tw.wroteHeader = true
	return tw.ResponseWriter.Write(b)
}

func (tw *headerTrackWriter) Unwrap() http.ResponseWriter {
	return tw.ResponseWriter
}

func (tw *headerTrackWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := tw.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("response writer does not implement http.Hijacker")
	}
	tw.wroteHeader = true
	return h.Hijack()
}

func (tw *headerTrackWriter) Flush() {
	if f, ok := tw.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// DecodeJSON strictly decodes a bounded JSON request body into dst, preserving json.Number precision.
// Rejects non-JSON Content-Type headers (such as text/plain or application/x-www-form-urlencoded),
// and rejects missing/empty Content-Type on browser requests (carrying Cookie, Origin, or Sec-Fetch-Site)
// to prevent typeless-Blob and form CSRF against JSON endpoints while preserving non-browser CLI compatibility.
func DecodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" {
		if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
			return domain.ErrBadRequest("empty_body", "request body must not be empty")
		}
		if strings.TrimSpace(r.Header.Get("Cookie")) != "" ||
			strings.TrimSpace(r.Header.Get("Origin")) != "" ||
			strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")) != "" {
			return &domain.APIError{
				Status:  http.StatusUnsupportedMediaType,
				Code:    "unsupported_media_type",
				Message: "Content-Type must be application/json",
				Applied: false,
			}
		}
	} else {
		mediaType, _, err := mime.ParseMediaType(ct)
		if err != nil || (!strings.EqualFold(mediaType, "application/json") && !strings.HasSuffix(strings.ToLower(mediaType), "+json")) {
			return &domain.APIError{
				Status:  http.StatusUnsupportedMediaType,
				Code:    "unsupported_media_type",
				Message: "Content-Type must be application/json",
				Applied: false,
			}
		}
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	dec.UseNumber()

	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return domain.ErrBadRequest("empty_body", "request body must not be empty")
		}
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return domain.ErrBadRequest("body_too_large", "request body exceeds maximum allowed size")
		}
		return domain.ErrBadRequest("invalid_json", fmt.Sprintf("invalid JSON body: %v", err))
	}

	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return domain.ErrBadRequest("invalid_json", "request body must contain a single JSON object")
	}
	return nil
}

// ParseOptionalBoolQuery parses an optional boolean query parameter, returning 400 invalid_query_param on malformed values.
func ParseOptionalBoolQuery(r *http.Request, name string) (bool, bool, error) {
	raw := strings.TrimSpace(r.URL.Query().Get(name))
	if raw == "" {
		return false, false, nil
	}
	parsed, err := strconv.ParseBool(raw)
	if err != nil {
		return false, true, domain.ErrBadRequest("invalid_query_param", fmt.Sprintf("query parameter %q must be a boolean", name))
	}
	return parsed, true, nil
}

// ParseOptionalPositiveIntQuery parses an optional positive integer query parameter, returning 400 invalid_query_param on malformed values.
func ParseOptionalPositiveIntQuery(r *http.Request, name string) (int, bool, error) {
	raw := strings.TrimSpace(r.URL.Query().Get(name))
	if raw == "" {
		return 0, false, nil
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil || parsed <= 0 {
		return 0, true, domain.ErrBadRequest("invalid_query_param", fmt.Sprintf("query parameter %q must be a positive integer", name))
	}
	return parsed, true, nil
}

// DecodeOptionalJSON decodes a JSON request body into dst when present, returning nil on empty body.
func DecodeOptionalJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil || r.Body == http.NoBody || r.ContentLength == 0 {
		return nil
	}
	err := DecodeJSON(w, r, dst)
	if err != nil {
		var apiErr *domain.APIError
		if errors.As(err, &apiErr) && apiErr.Code == "empty_body" {
			return nil
		}
		return err
	}
	return nil
}

// ParseCSV splits a comma-separated query parameter into trimmed non-empty strings.
func ParseCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// IfNoneMatchMatches checks whether an HTTP If-None-Match header matches etag.
func IfNoneMatchMatches(headerVal, etag string) bool {
	headerVal = strings.TrimSpace(headerVal)
	etag = core.NormalizeETag(etag)
	if headerVal == "" || etag == "" {
		return false
	}
	if headerVal == "*" {
		return true
	}
	for _, part := range strings.Split(headerVal, ",") {
		if core.NormalizeETag(part) == etag {
			return true
		}
	}
	return false
}

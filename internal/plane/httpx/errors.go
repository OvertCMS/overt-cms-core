package httpx

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/store"
)

// errorLogMeta is implemented by response-writer wrappers (such as statusWriter
// created by SlogLogger) to expose request-scoped logging context to WriteError
// without changing the WriteError(w, err) call signature.
type errorLogMeta interface {
	errorLogMetadata() (logger *slog.Logger, plane, requestID, method, path string)
}

type responseWriterUnwrapper interface {
	Unwrap() http.ResponseWriter
}

func findErrorLogMeta(w http.ResponseWriter) errorLogMeta {
	for cur := w; cur != nil; {
		if m, ok := cur.(errorLogMeta); ok {
			return m
		}
		u, ok := cur.(responseWriterUnwrapper)
		if !ok {
			return nil
		}
		next := u.Unwrap()
		if next == cur {
			return nil
		}
		cur = next
	}
	return nil
}

func logServerError(w http.ResponseWriter, status int, code string, cause, rawErr error) {
	errToLog := cause
	if errToLog == nil {
		errToLog = rawErr
	}

	var (
		logger    *slog.Logger
		plane     string
		requestID string
		method    string
		path      string
	)
	if m := findErrorLogMeta(w); m != nil {
		logger, plane, requestID, method, path = m.errorLogMetadata()
	}
	if logger == nil {
		logger = slog.Default()
	}
	if requestID == "" && w != nil {
		requestID = strings.TrimSpace(w.Header().Get(HeaderRequestID))
	}

	logger.Error("http_server_error",
		slog.String("plane", plane),
		slog.String("method", method),
		slog.String("path", path),
		slog.String("request_id", requestID),
		slog.Int("status", status),
		slog.String("code", code),
		slog.Any("error", errToLog),
	)
}

// WriteJSON encodes payload as JSON and writes it with the canonical content type.
func WriteJSON(w http.ResponseWriter, status int, payload any) {
	body, err := json.Marshal(payload)
	if err != nil {
		logServerError(w, http.StatusInternalServerError, "internal_error", err, err)
		fallback := domain.ErrorEnvelope{
			Error: domain.ErrInternal("failed to encode json response", err),
		}
		body, _ = json.Marshal(fallback)
		status = http.StatusInternalServerError
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// WriteError writes err as the canonical ErrorEnvelope JSON response.
// Every 4xx response guarantees Applied is false.
// Every 5xx response logs the underlying Cause (or raw err) at ERROR level so server
// failure causes are never silently swallowed.
func WriteError(w http.ResponseWriter, err error) {
	var apiErr *domain.APIError
	if !errors.As(err, &apiErr) || apiErr == nil {
		if errors.Is(err, store.ErrSerializationFailure) {
			apiErr = domain.ErrServiceUnavailableCode("serialization_conflict", "concurrent database serialization conflict; retry the request")
		} else {
			apiErr = domain.ErrInternal("internal server error", err)
		}
	} else if apiErr.Status == http.StatusInternalServerError && errors.Is(err, store.ErrSerializationFailure) {
		apiErr = domain.ErrServiceUnavailableCode("serialization_conflict", "concurrent database serialization conflict; retry the request")
	}

	out := *apiErr
	if out.Status == 0 {
		out.Status = http.StatusInternalServerError
	}
	if out.Code == "" {
		out.Code = "internal_error"
	}
	if out.Status >= 400 && out.Status < 500 {
		out.Applied = false
	}
	if out.Status >= http.StatusInternalServerError {
		raw := err
		if raw == nil {
			raw = &out
		}
		logServerError(w, out.Status, out.Code, out.Cause, raw)
	}

	if out.Status == http.StatusServiceUnavailable && out.Retryable && w.Header().Get("Retry-After") == "" {
		w.Header().Set("Retry-After", "1")
	}

	WriteJSON(w, out.Status, domain.ErrorEnvelope{Error: &out})
}

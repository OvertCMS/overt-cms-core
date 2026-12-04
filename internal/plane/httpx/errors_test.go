package httpx_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
)

func TestWriteErrorConstructorsAndEnvelope(t *testing.T) {
	cases := []struct {
		name      string
		err       *domain.APIError
		status    int
		retryable bool
	}{
		{"bad_request", domain.ErrBadRequest("", "bad"), http.StatusBadRequest, false},
		{"unauthorized", domain.ErrUnauthorized("unauth"), http.StatusUnauthorized, false},
		{"forbidden", domain.ErrForbidden("", "nope"), http.StatusForbidden, false},
		{"not_found", domain.ErrNotFound("", "missing"), http.StatusNotFound, false},
		{"conflict", domain.ErrConflict("", "dup"), http.StatusConflict, false},
		{"validation", domain.ErrValidation("invalid", domain.ValidationIssue{
			Field:          "timezone",
			Label:          "Timezone",
			Code:           "invalid_timezone",
			Message:        "bad timezone",
			Constraint:     map[string]any{"format": "IANA"},
			Instruction:    "Use an IANA timezone like UTC",
			SearchEndpoint: "/admin-api/v1/timezones",
		}), http.StatusUnprocessableEntity, false},
		{"rate_limited", domain.ErrRateLimited("slow down"), http.StatusTooManyRequests, true},
		{"internal", domain.ErrInternal("boom", errors.New("db password leaked")), http.StatusInternalServerError, true},
		{"unavailable", domain.ErrServiceUnavailable("down"), http.StatusServiceUnavailable, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			httpx.WriteError(rec, tc.err)

			if rec.Code != tc.status {
				t.Fatalf("expected status %d, got %d", tc.status, rec.Code)
			}
			if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
				t.Fatalf("unexpected content-type %q", ct)
			}

			var raw map[string]map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
				t.Fatalf("unmarshal envelope: %v", err)
			}
			errObj, ok := raw["error"]
			if !ok {
				t.Fatalf("expected top-level error key, got %v", raw)
			}
			applied, hasApplied := errObj["applied"]
			if !hasApplied || applied != false {
				t.Fatalf("expected applied:false, got %v (present=%v)", applied, hasApplied)
			}
			retryable, hasRetry := errObj["retryable"]
			if !hasRetry || retryable != tc.retryable {
				t.Fatalf("expected retryable:%v, got %v", tc.retryable, retryable)
			}
			if strings.Contains(rec.Body.String(), "db password leaked") {
				t.Fatal("internal error cause leaked into HTTP response body")
			}
		})
	}
}

func TestWriteErrorEnforcesAppliedFalseOn4xxAndHidesPlainErrorCause(t *testing.T) {
	// Even if a caller constructs a 4xx APIError with Applied: true, WriteError forces false.
	rec := httptest.NewRecorder()
	httpx.WriteError(rec, &domain.APIError{
		Status:  http.StatusBadRequest,
		Code:    "bad",
		Message: "bad input",
		Applied: true,
	})
	var env domain.ErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if env.Error.Applied {
		t.Fatal("expected WriteError to enforce applied=false for 4xx")
	}

	// Plain Go errors must not leak internal text to HTTP clients.
	rec2 := httptest.NewRecorder()
	httpx.WriteError(rec2, errors.New("sensitive sql detail"))
	if rec2.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d", rec2.Code)
	}
	if body := rec2.Body.String(); body == "" || json.Unmarshal(rec2.Body.Bytes(), &env) != nil {
		t.Fatalf("expected valid JSON error, got %q", body)
	}
	if env.Error.Message == "sensitive sql detail" || strings.Contains(rec2.Body.String(), "sensitive sql detail") {
		t.Fatal("plain internal error leaked into response message")
	}
}

type customUnwrapWriter struct {
	http.ResponseWriter
}

func (cw *customUnwrapWriter) Unwrap() http.ResponseWriter {
	return cw.ResponseWriter
}

func parseJSONLogLines(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var records []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal log line %q: %v", line, err)
		}
		records = append(records, rec)
	}
	return records
}

func TestWriteErrorLogs5xxCausesWithRequestIDThroughWrappers(t *testing.T) {
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	r := httpx.NewBaseRouter("admin", logger)
	// Add an extra ResponseWriter wrapper inside Recoverer (which already adds headerTrackWriter)
	// to prove WriteError unwraps through arbitrary wrapper chains to statusWriter.
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(&customUnwrapWriter{ResponseWriter: w}, req)
		})
	})

	r.Get("/internal-cause", func(w http.ResponseWriter, req *http.Request) {
		httpx.WriteError(w, domain.ErrInternal("something broke", errors.New("sqlite busy: database is locked")))
	})
	r.Post("/plain-err", func(w http.ResponseWriter, req *http.Request) {
		httpx.WriteError(w, errors.New("raw postgres credential failure"))
	})
	r.Get("/unavailable", func(w http.ResponseWriter, req *http.Request) {
		httpx.WriteError(w, domain.ErrServiceUnavailable("maintenance mode"))
	})
	r.Get("/bad-request", func(w http.ResponseWriter, req *http.Request) {
		httpx.WriteError(w, domain.ErrBadRequest("invalid_input", "bad field"))
	})
	r.Get("/bad-json", func(w http.ResponseWriter, req *http.Request) {
		httpx.WriteJSON(w, http.StatusOK, map[string]any{"bad": make(chan int)})
	})

	t.Run("logs_api_error_cause_at_error_level", func(t *testing.T) {
		logBuf.Reset()
		req := httptest.NewRequest(http.MethodGet, "/internal-cause", nil)
		req.Header.Set(httpx.HeaderRequestID, "req-5xx-cause-1")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500, got %d", rec.Code)
		}
		if strings.Contains(rec.Body.String(), "sqlite busy") {
			t.Fatal("cause leaked into response body")
		}

		records := parseJSONLogLines(t, &logBuf)
		var errRec map[string]any
		for _, rec := range records {
			if rec["level"] == "ERROR" && rec["msg"] == "http_server_error" {
				errRec = rec
				break
			}
		}
		if errRec == nil {
			t.Fatalf("expected ERROR http_server_error log entry, got %v", records)
		}
		if errRec["plane"] != "admin" {
			t.Fatalf("expected plane=admin, got %v", errRec["plane"])
		}
		if errRec["method"] != "GET" {
			t.Fatalf("expected method=GET, got %v", errRec["method"])
		}
		if errRec["path"] != "/internal-cause" {
			t.Fatalf("expected path=/internal-cause, got %v", errRec["path"])
		}
		if errRec["request_id"] != "req-5xx-cause-1" {
			t.Fatalf("expected request_id=req-5xx-cause-1, got %v", errRec["request_id"])
		}
		if errRec["code"] != "internal_error" {
			t.Fatalf("expected code=internal_error, got %v", errRec["code"])
		}
		if gotErr, _ := errRec["error"].(string); !strings.Contains(gotErr, "sqlite busy: database is locked") {
			t.Fatalf("expected underlying cause in log error field, got %v", errRec["error"])
		}
	})

	t.Run("logs_raw_error_at_error_level", func(t *testing.T) {
		logBuf.Reset()
		req := httptest.NewRequest(http.MethodPost, "/plain-err", nil)
		req.Header.Set(httpx.HeaderRequestID, "req-5xx-plain-2")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500, got %d", rec.Code)
		}
		if strings.Contains(rec.Body.String(), "raw postgres credential failure") {
			t.Fatal("plain error leaked into response body")
		}

		records := parseJSONLogLines(t, &logBuf)
		var errRec map[string]any
		for _, rec := range records {
			if rec["level"] == "ERROR" && rec["msg"] == "http_server_error" {
				errRec = rec
				break
			}
		}
		if errRec == nil {
			t.Fatalf("expected ERROR log entry, got %v", records)
		}
		if errRec["request_id"] != "req-5xx-plain-2" || errRec["method"] != "POST" || errRec["path"] != "/plain-err" {
			t.Fatalf("unexpected metadata: %v", errRec)
		}
		if gotErr, _ := errRec["error"].(string); !strings.Contains(gotErr, "raw postgres credential failure") {
			t.Fatalf("expected raw error in log, got %v", errRec["error"])
		}
	})

	t.Run("logs_503_without_cause_at_error_level", func(t *testing.T) {
		logBuf.Reset()
		req := httptest.NewRequest(http.MethodGet, "/unavailable", nil)
		req.Header.Set(httpx.HeaderRequestID, "req-503-3")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503, got %d", rec.Code)
		}
		records := parseJSONLogLines(t, &logBuf)
		var errRec map[string]any
		for _, rec := range records {
			if rec["level"] == "ERROR" && rec["msg"] == "http_server_error" {
				errRec = rec
				break
			}
		}
		if errRec == nil {
			t.Fatalf("expected ERROR log entry for 503, got %v", records)
		}
		if errRec["code"] != "service_unavailable" || errRec["request_id"] != "req-503-3" {
			t.Fatalf("unexpected 503 log fields: %v", errRec)
		}
		if gotErr, _ := errRec["error"].(string); !strings.Contains(gotErr, "maintenance mode") {
			t.Fatalf("expected APIError message in log error field, got %v", errRec["error"])
		}
	})

	t.Run("does_not_log_error_on_4xx", func(t *testing.T) {
		logBuf.Reset()
		req := httptest.NewRequest(http.MethodGet, "/bad-request", nil)
		req.Header.Set(httpx.HeaderRequestID, "req-4xx-4")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400, got %d", rec.Code)
		}
		for _, rec := range parseJSONLogLines(t, &logBuf) {
			if rec["level"] == "ERROR" {
				t.Fatalf("did not expect ERROR log for 4xx response, got %v", rec)
			}
		}
	})

	t.Run("logs_json_marshal_failure_at_error_level", func(t *testing.T) {
		logBuf.Reset()
		req := httptest.NewRequest(http.MethodGet, "/bad-json", nil)
		req.Header.Set(httpx.HeaderRequestID, "req-json-err-5")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)

		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("expected 500 on marshal failure, got %d", rec.Code)
		}
		records := parseJSONLogLines(t, &logBuf)
		var errRec map[string]any
		for _, rec := range records {
			if rec["level"] == "ERROR" && rec["msg"] == "http_server_error" {
				errRec = rec
				break
			}
		}
		if errRec == nil {
			t.Fatalf("expected ERROR log entry for WriteJSON marshal failure, got %v", records)
		}
		if errRec["request_id"] != "req-json-err-5" {
			t.Fatalf("expected request_id=req-json-err-5, got %v", errRec["request_id"])
		}
	})
}

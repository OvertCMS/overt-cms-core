package httpx_test

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
)

func TestIdempotencyRejectsOversizedAndStreamingMultipart(t *testing.T) {
	engine := setupHTTPXTestEngine(t)

	var handlerCalls atomic.Int32
	mw := httpx.Idempotency(engine, nil, func(*http.Request) domain.Actor {
		return domain.Actor{Kind: domain.ActorKindAPIKey, ID: "k1", Name: "Agent"}
	})
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlerCalls.Add(1)
		httpx.WriteJSON(w, http.StatusCreated, map[string]any{"ok": true})
	}))

	t.Run("streaming multipart (ContentLength=-1) with Idempotency-Key returns 400 idempotency_body_too_large", func(t *testing.T) {
		handlerCalls.Store(0)
		var buf bytes.Buffer
		w := multipart.NewWriter(&buf)
		fw, _ := w.CreateFormFile("file", "small.bin")
		_, _ = fw.Write([]byte("hello"))
		_ = w.Close()

		req := httptest.NewRequest(http.MethodPost, "/agent/v1/media", io.NopCloser(bytes.NewReader(buf.Bytes())))
		req.ContentLength = -1
		req.Header.Set("Content-Type", w.FormDataContentType())
		req.Header.Set(httpx.HeaderIdempotencyKey, "stream-mp-key-1")

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 Bad Request, got %d: %s", rec.Code, rec.Body.String())
		}
		var env domain.ErrorEnvelope
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.Error == nil {
			t.Fatalf("invalid error envelope: %s", rec.Body.String())
		}
		if env.Error.Code != "idempotency_body_too_large" || env.Error.Applied {
			t.Fatalf("expected code=idempotency_body_too_large applied=false, got %+v", env.Error)
		}
		if handlerCalls.Load() != 0 {
			t.Fatalf("handler must not be invoked on rejected streaming multipart, got %d calls", handlerCalls.Load())
		}
	})

	t.Run("oversized (>1 MiB) multipart with Idempotency-Key returns 400 idempotency_body_too_large", func(t *testing.T) {
		handlerCalls.Store(0)
		var buf bytes.Buffer
		w := multipart.NewWriter(&buf)
		fw, _ := w.CreateFormFile("file", "big.bin")
		_, _ = fw.Write(bytes.Repeat([]byte("A"), int(httpx.MaxJSONBodyBytes)+1024))
		_ = w.Close()

		req := httptest.NewRequest(http.MethodPost, "/agent/v1/media", bytes.NewReader(buf.Bytes()))
		req.Header.Set("Content-Type", w.FormDataContentType())
		req.Header.Set(httpx.HeaderIdempotencyKey, "big-mp-key-1")

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 Bad Request, got %d: %s", rec.Code, rec.Body.String())
		}
		var env domain.ErrorEnvelope
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.Error == nil {
			t.Fatalf("invalid error envelope: %s", rec.Body.String())
		}
		if env.Error.Code != "idempotency_body_too_large" || env.Error.Applied {
			t.Fatalf("expected code=idempotency_body_too_large applied=false, got %+v", env.Error)
		}
		if handlerCalls.Load() != 0 {
			t.Fatalf("handler must not be invoked on rejected oversized multipart, got %d calls", handlerCalls.Load())
		}
	})

	t.Run("oversized multipart WITHOUT Idempotency-Key passes through to handler", func(t *testing.T) {
		handlerCalls.Store(0)
		var buf bytes.Buffer
		w := multipart.NewWriter(&buf)
		fw, _ := w.CreateFormFile("file", "big.bin")
		_, _ = fw.Write(bytes.Repeat([]byte("B"), int(httpx.MaxJSONBodyBytes)+1024))
		_ = w.Close()

		req := httptest.NewRequest(http.MethodPost, "/agent/v1/media", bytes.NewReader(buf.Bytes()))
		req.Header.Set("Content-Type", w.FormDataContentType())

		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if rec.Code != http.StatusCreated || handlerCalls.Load() != 1 {
			t.Fatalf("expected 201 and 1 handler call without Idempotency-Key, got %d calls=%d", rec.Code, handlerCalls.Load())
		}
	})
}

package httpx

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRecovererHandlesAbortAndCommittedHeaders(t *testing.T) {
	mw := Recoverer("test", nil)

	// 1. http.ErrAbortHandler MUST be re-panicked so net/http can abort cleanly.
	abortHandler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic(http.ErrAbortHandler)
	}))
	panickedAbort := false
	func() {
		defer func() {
			if rec := recover(); rec == http.ErrAbortHandler {
				panickedAbort = true
			}
		}()
		abortHandler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/stream", nil))
	}()
	if !panickedAbort {
		t.Fatal("expected Recoverer to re-panic http.ErrAbortHandler")
	}

	// 2. Panic AFTER headers/body were already written MUST NOT append a corrupted 500 JSON envelope.
	partialHandler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("partial-stream"))
		panic("late boom")
	}))
	rec := httptest.NewRecorder()
	partialHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/export", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "partial-stream" {
		t.Fatalf("expected partial response untouched after late panic, got code=%d body=%q", rec.Code, rec.Body.String())
	}

	// 3. Panic BEFORE headers written still emits canonical 500 JSON envelope.
	earlyHandler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("early boom")
	}))
	rec2 := httptest.NewRecorder()
	earlyHandler.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/boom", nil))
	if rec2.Code != http.StatusInternalServerError || !strings.Contains(rec2.Body.String(), "internal_error") {
		t.Fatalf("expected 500 internal_error JSON, got code=%d body=%q", rec2.Code, rec2.Body.String())
	}
}

func TestDecodeJSONRejectsFormAndPlainTextContentTypes(t *testing.T) {
	for _, ct := range []string{"text/plain", "text/plain; charset=utf-8", "application/x-www-form-urlencoded", "multipart/form-data; boundary=abc"} {
		req := httptest.NewRequest(http.MethodPost, "/admin-api/v1/auth/login", bytes.NewBufferString(`{"email":"a@b.com","password":"x"}`))
		req.Header.Set("Content-Type", ct)
		var out map[string]any
		err := DecodeJSON(httptest.NewRecorder(), req, &out)
		if err == nil || !strings.Contains(err.Error(), "application/json") {
			t.Fatalf("Content-Type %q: expected 415 application/json rejection, got %v", ct, err)
		}
	}

	// Valid application/json and empty Content-Type (non-browser CLI/tests) succeed.
	for _, ct := range []string{"application/json", "application/json; charset=utf-8", "application/merge-patch+json", ""} {
		req := httptest.NewRequest(http.MethodPost, "/admin-api/v1/auth/login", bytes.NewBufferString(`{"email":"a@b.com"}`))
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		var out map[string]any
		if err := DecodeJSON(httptest.NewRecorder(), req, &out); err != nil {
			t.Fatalf("Content-Type %q: expected decode success, got %v", ct, err)
		}
	}
}

func TestVerifyPublicAuthOrigin(t *testing.T) {
	// Cross-site Sec-Fetch-Site rejected.
	r1 := httptest.NewRequest(http.MethodPost, "http://cms.local/admin-api/v1/auth/login", nil)
	r1.Host = "cms.local"
	r1.Header.Set("Sec-Fetch-Site", "cross-site")
	if err := VerifyPublicAuthOrigin(r1, nil, false); err == nil {
		t.Fatal("expected Sec-Fetch-Site: cross-site rejected")
	}

	// Mismatched Origin rejected.
	r2 := httptest.NewRequest(http.MethodPost, "http://cms.local/admin-api/v1/auth/login", nil)
	r2.Host = "cms.local"
	r2.Header.Set("Origin", "https://evil.example")
	if err := VerifyPublicAuthOrigin(r2, nil, false); err == nil {
		t.Fatal("expected cross-origin Origin rejected")
	}

	// Same-origin Origin accepted.
	r3 := httptest.NewRequest(http.MethodPost, "http://cms.local/admin-api/v1/auth/login", nil)
	r3.Host = "cms.local"
	r3.Header.Set("Origin", "http://cms.local")
	r3.Header.Set("Sec-Fetch-Site", "same-origin")
	if err := VerifyPublicAuthOrigin(r3, nil, false); err != nil {
		t.Fatalf("expected same-origin request accepted, got %v", err)
	}

	// Allowed configured origin accepted.
	r4 := httptest.NewRequest(http.MethodPost, "http://cms.local/admin-api/v1/auth/login", nil)
	r4.Host = "cms.local"
	r4.Header.Set("Origin", "https://admin.example.com")
	if err := VerifyPublicAuthOrigin(r4, []string{"https://admin.example.com"}, true); err != nil {
		t.Fatalf("expected configured allowed origin accepted, got %v", err)
	}
}

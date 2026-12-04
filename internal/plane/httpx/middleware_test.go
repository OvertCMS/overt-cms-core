package httpx_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func setupHTTPXTestEngine(t *testing.T) *core.Engine {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	st, err := sqlite.Open(ctx, filepath.Join(tmp, "httpx.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	cfg := config.Default()
	cfg.MediaLocalDir = filepath.Join(tmp, "media")
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng := core.NewEngine(st, cfg, logger)
	t.Cleanup(func() { _ = eng.Close() })
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	return eng
}

func buildMultipartUpload(t *testing.T, filename string, fileBytes []byte, fields map[string]string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		if err := mw.WriteField(k, v); err != nil {
			t.Fatalf("write field %s: %v", k, err)
		}
	}
	hdr := make(textproto.MIMEHeader)
	hdr.Set("Content-Disposition", `form-data; name="file"; filename="`+filename+`"`)
	hdr.Set("Content-Type", "image/png")
	part, err := mw.CreatePart(hdr)
	if err != nil {
		t.Fatalf("create part: %v", err)
	}
	if _, err := part.Write(fileBytes); err != nil {
		t.Fatalf("write part: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart: %v", err)
	}
	return buf.Bytes(), mw.FormDataContentType()
}

func TestIdempotencyDryRunCannotBypassNonDryRunRoutes(t *testing.T) {
	eng := setupHTTPXTestEngine(t)

	// Routes that do NOT support dryRun must STILL enforce idempotency even if ?dryRun=true or {"dryRun":true} is sent!
	nonDryRunCases := []struct {
		name   string
		method string
		path   string
		body   string
	}{
		{"patch_entry_query", http.MethodPatch, "/agent/v1/collections/posts/entries/e1?dryRun=true", `{"data":{"title":"a"}}`},
		{"delete_entry_query", http.MethodDelete, "/agent/v1/collections/posts/entries/e1?dryRun=true", ``},
		{"publish_entry_query", http.MethodPost, "/agent/v1/collections/posts/entries/e1/publish?dryRun=true", `{"dryRun":true}`},
		{"unpublish_entry_query", http.MethodPost, "/agent/v1/collections/posts/entries/e1/unpublish?dryRun=true", ``},
		{"archive_entry_query", http.MethodPost, "/agent/v1/collections/posts/entries/e1/archive?dryRun=true", ``},
		{"restore_entry_query", http.MethodPost, "/agent/v1/collections/posts/entries/e1/restore?dryRun=true", ``},
		{"batch_entries_query", http.MethodPost, "/agent/v1/collections/posts/batch?dryRun=true", `{"dryRun":true,"items":[]}`},
		{"media_upload_query", http.MethodPost, "/agent/v1/media?dryRun=true", `{"url":"https://example.com/a.png"}`},
	}

	for _, tc := range nonDryRunCases {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			h := httpx.Idempotency(eng, nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				httpx.WriteJSON(w, http.StatusOK, map[string]any{"ran": calls.Load()})
			}))

			key := "dryrun-nonbypass-" + tc.name
			for attempt := 1; attempt <= 2; attempt++ {
				req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
				if tc.body != "" {
					req.Header.Set("Content-Type", "application/json")
				}
				req.Header.Set(httpx.HeaderIdempotencyKey, key)
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("attempt %d expected 200, got %d: %s", attempt, rec.Code, rec.Body.String())
				}
				if attempt == 2 && rec.Header().Get(httpx.HeaderIdempotencyReplayed) != "true" {
					t.Fatalf("attempt 2 expected Idempotency-Replayed: true on %s %s", tc.method, tc.path)
				}
			}
			if calls.Load() != 1 {
				t.Fatalf("expected handler to execute exactly once on %s %s, got %d", tc.method, tc.path, calls.Load())
			}
		})
	}

	// Genuine dryRun-capable routes MUST skip idempotency when dryRun=true!
	dryRunCases := []struct {
		name string
		path string
		body string
	}{
		{"agent_create_query", "/agent/v1/collections/posts/entries?dryRun=true", `{"data":{"title":"preview"}}`},
		{"admin_create_body", "/admin-api/v1/sites/default/collections/posts/entries", `{"dryRun":true,"data":{"title":"preview"}}`},
		{"admin_import_query", "/admin-api/v1/sites/default/import?dryRun=true", `{}`},
	}

	for _, tc := range dryRunCases {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			h := httpx.Idempotency(eng, nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				httpx.WriteJSON(w, http.StatusOK, map[string]any{"dryRun": true, "call": calls.Load()})
			}))

			key := "dryrun-allowed-" + tc.name
			for attempt := 1; attempt <= 2; attempt++ {
				req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set(httpx.HeaderIdempotencyKey, key)
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("attempt %d expected 200, got %d: %s", attempt, rec.Code, rec.Body.String())
				}
				if rec.Header().Get(httpx.HeaderIdempotencyReplayed) != "" {
					t.Fatalf("dryRun route %s must not write or replay operations", tc.path)
				}
			}
			if calls.Load() != 2 {
				t.Fatalf("expected dryRun handler to run on every call, got %d", calls.Load())
			}
		})
	}
}

func TestIdempotencyMultipartRetryWithDifferentBoundarySucceeds(t *testing.T) {
	eng := setupHTTPXTestEngine(t)

	var calls atomic.Int32
	h := httpx.Idempotency(eng, nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if err := r.ParseMultipartForm(4 << 20); err != nil {
			httpx.WriteError(w, domain.ErrBadRequest("invalid_multipart", err.Error()))
			return
		}
		f, hdr, err := r.FormFile("file")
		if err != nil {
			httpx.WriteError(w, domain.ErrBadRequest("missing_file", err.Error()))
			return
		}
		defer func() { _ = f.Close() }()
		raw, _ := io.ReadAll(f)
		httpx.WriteJSON(w, http.StatusCreated, map[string]any{
			"filename": hdr.Filename,
			"size":     len(raw),
			"alt":      r.FormValue("alt"),
		})
	}))

	fileBytes := []byte("\x89PNG\r\n\x1a\nfake-png-content-bytes")
	body1, ct1 := buildMultipartUpload(t, "hero.png", fileBytes, map[string]string{"alt": "Hero", "caption": "Main"})
	body2, ct2 := buildMultipartUpload(t, "hero.png", fileBytes, map[string]string{"caption": "Main", "alt": "Hero"})
	if ct1 == ct2 {
		t.Fatal("expected distinct random MIME boundaries for test")
	}

	req1 := httptest.NewRequest(http.MethodPost, "/agent/v1/media", bytes.NewReader(body1))
	req1.Header.Set("Content-Type", ct1)
	req1.Header.Set(httpx.HeaderIdempotencyKey, "mp-retry-1")
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusCreated {
		t.Fatalf("first multipart upload expected 201, got %d: %s", rec1.Code, rec1.Body.String())
	}

	// Retry with same Idempotency-Key and DIFFERENT random boundary must replay cleanly!
	req2 := httptest.NewRequest(http.MethodPost, "/agent/v1/media", bytes.NewReader(body2))
	req2.Header.Set("Content-Type", ct2)
	req2.Header.Set(httpx.HeaderIdempotencyKey, "mp-retry-1")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusCreated || rec2.Header().Get(httpx.HeaderIdempotencyReplayed) != "true" {
		t.Fatalf("multipart retry expected replayed 201, got %d hdr=%v body=%s", rec2.Code, rec2.Header(), rec2.Body.String())
	}
	if calls.Load() != 1 {
		t.Fatalf("expected handler called once across multipart retry, got %d", calls.Load())
	}
	if !bytes.Equal(rec1.Body.Bytes(), rec2.Body.Bytes()) {
		t.Fatalf("replayed multipart body mismatch: %q vs %q", rec1.Body.String(), rec2.Body.String())
	}

	// Same key with DIFFERENT file bytes must still fail 409 idempotency_key_conflict!
	body3, ct3 := buildMultipartUpload(t, "hero.png", []byte("\x89PNG\r\n\x1a\ndifferent-bytes"), map[string]string{"alt": "Hero", "caption": "Main"})
	req3 := httptest.NewRequest(http.MethodPost, "/agent/v1/media", bytes.NewReader(body3))
	req3.Header.Set("Content-Type", ct3)
	req3.Header.Set(httpx.HeaderIdempotencyKey, "mp-retry-1")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusConflict {
		t.Fatalf("expected 409 conflict on modified multipart payload, got %d: %s", rec3.Code, rec3.Body.String())
	}
}

func TestIdempotencyReplayPreservesHeadersPreviewNoStoreAnd204NoContent(t *testing.T) {
	eng := setupHTTPXTestEngine(t)

	t.Run("preserves_etag_and_location", func(t *testing.T) {
		h := httpx.Idempotency(eng, nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("ETag", `"etag-entry-v1"`)
			w.Header().Set("Location", "/agent/v1/collections/posts/entries/e1")
			httpx.WriteJSON(w, http.StatusCreated, map[string]any{"entry": map[string]any{"id": "e1", "etag": "etag-entry-v1"}})
		}))

		for i := 1; i <= 2; i++ {
			req := httptest.NewRequest(http.MethodPost, "/agent/v1/collections/posts/entries", strings.NewReader(`{"data":{"title":"hi"}}`))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set(httpx.HeaderIdempotencyKey, "hdr-preserve-1")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusCreated {
				t.Fatalf("call %d expected 201, got %d", i, rec.Code)
			}
			if got := rec.Header().Get("ETag"); got != `"etag-entry-v1"` {
				t.Fatalf("call %d expected ETag preserved, got %q", i, got)
			}
			if got := rec.Header().Get("Location"); got != "/agent/v1/collections/posts/entries/e1" {
				t.Fatalf("call %d expected Location preserved, got %q", i, got)
			}
			if i == 2 && rec.Header().Get(httpx.HeaderIdempotencyReplayed) != "true" {
				t.Fatal("expected Idempotency-Replayed: true on replay")
			}
		}
	})

	t.Run("preview_token_replay_redacts_and_preserves_no_store", func(t *testing.T) {
		h := httpx.Idempotency(eng, nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
			httpx.WriteJSON(w, http.StatusCreated, map[string]any{
				"token":   "pv_secretpreviewtoken1234",
				"entryId": "e1",
			})
		}))

		req1 := httptest.NewRequest(http.MethodPost, "/agent/v1/collections/posts/entries/e1/preview-token", nil)
		req1.Header.Set(httpx.HeaderIdempotencyKey, "pv-replay-1")
		rec1 := httptest.NewRecorder()
		h.ServeHTTP(rec1, req1)
		if rec1.Code != http.StatusCreated || !strings.Contains(rec1.Body.String(), "pv_secretpreviewtoken1234") {
			t.Fatalf("first preview-token call unexpected: %d %s", rec1.Code, rec1.Body.String())
		}
		if rec1.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("first call expected Cache-Control: no-store, got %q", rec1.Header().Get("Cache-Control"))
		}

		req2 := httptest.NewRequest(http.MethodPost, "/agent/v1/collections/posts/entries/e1/preview-token", nil)
		req2.Header.Set(httpx.HeaderIdempotencyKey, "pv-replay-1")
		rec2 := httptest.NewRecorder()
		h.ServeHTTP(rec2, req2)
		if rec2.Code != http.StatusCreated || rec2.Header().Get(httpx.HeaderIdempotencyReplayed) != "true" {
			t.Fatalf("replay expected 201 replayed, got %d hdr=%v", rec2.Code, rec2.Header())
		}
		if strings.Contains(rec2.Body.String(), "pv_secretpreviewtoken1234") || !strings.Contains(rec2.Body.String(), "[REDACTED_PREVIEW_TOKEN]") {
			t.Fatalf("expected redacted preview token on replay, got %s", rec2.Body.String())
		}
		if rec2.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("expected Cache-Control: no-store preserved on preview-token replay, got %q", rec2.Header().Get("Cache-Control"))
		}
	})

	t.Run("preserves_204_no_content_without_rewriting_empty_json", func(t *testing.T) {
		var calls atomic.Int32
		h := httpx.Idempotency(eng, nil, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusNoContent)
		}))

		for i := 1; i <= 2; i++ {
			req := httptest.NewRequest(http.MethodDelete, "/agent/v1/collections/posts/entries/e1", nil)
			req.Header.Set(httpx.HeaderIdempotencyKey, "no-content-1")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("call %d expected 204, got %d", i, rec.Code)
			}
			if rec.Body.Len() != 0 {
				t.Fatalf("call %d expected empty body for 204 No Content, got %q", i, rec.Body.String())
			}
		}
		if calls.Load() != 1 {
			t.Fatalf("expected 204 handler called once, got %d", calls.Load())
		}
	})
}

func TestDecodeJSONRejectsMissingAndNonJSONContentType(t *testing.T) {
	type payload struct {
		Name string `json:"name"`
	}

	var apiErr *domain.APIError

	// 1. Browser typeless-Blob CSRF (missing Content-Type with Cookie, Origin, or Sec-Fetch-Site) -> 415 unsupported_media_type.
	for _, hdr := range []struct{ key, val string }{
		{"Cookie", "overtcms_access=jwt"},
		{"Origin", "https://evil.example"},
		{"Sec-Fetch-Site", "cross-site"},
	} {
		req := httptest.NewRequest(http.MethodPost, "/test", strings.NewReader(`{"name":"csrf"}`))
		req.Header.Set(hdr.key, hdr.val)
		var p payload
		err := httpx.DecodeJSON(httptest.NewRecorder(), req, &p)
		if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnsupportedMediaType || apiErr.Code != "unsupported_media_type" {
			t.Fatalf("expected 415 unsupported_media_type for missing Content-Type with %s, got %v", hdr.key, err)
		}
	}

	// 2. Non-browser CLI/curl request (missing Content-Type, no Cookie/Origin/Sec-Fetch-Site) -> allowed for compatibility.
	reqCLI := httptest.NewRequest(http.MethodPost, "/test", strings.NewReader(`{"name":"cli"}`))
	var cliOut payload
	if err := httpx.DecodeJSON(httptest.NewRecorder(), reqCLI, &cliOut); err != nil || cliOut.Name != "cli" {
		t.Fatalf("expected non-browser empty Content-Type to decode cleanly, got out=%+v err=%v", cliOut, err)
	}

	// 3. text/plain -> 415 unsupported_media_type.
	var p payload
	reqPlain := httptest.NewRequest(http.MethodPost, "/test", strings.NewReader(`{"name":"csrf"}`))
	reqPlain.Header.Set("Content-Type", "text/plain")
	err := httpx.DecodeJSON(httptest.NewRecorder(), reqPlain, &p)
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusUnsupportedMediaType {
		t.Fatalf("expected 415 for text/plain, got %v", err)
	}

	// 4. application/json and application/merge-patch+json -> succeed.
	for _, ct := range []string{"application/json", "application/json; charset=utf-8", "application/merge-patch+json"} {
		reqOK := httptest.NewRequest(http.MethodPost, "/test", strings.NewReader(`{"name":"valid"}`))
		reqOK.Header.Set("Content-Type", ct)
		var out payload
		if err := httpx.DecodeJSON(httptest.NewRecorder(), reqOK, &out); err != nil || out.Name != "valid" {
			t.Fatalf("expected %q to decode cleanly, got out=%+v err=%v", ct, out, err)
		}
	}

	// 5. Bodyless POST with no Content-Type -> DecodeOptionalJSON succeeds, DecodeJSON returns 400 empty_body.
	reqEmpty := httptest.NewRequest(http.MethodPost, "/test", nil)
	if err := httpx.DecodeOptionalJSON(httptest.NewRecorder(), reqEmpty, &p); err != nil {
		t.Fatalf("expected DecodeOptionalJSON to accept bodyless request without Content-Type, got %v", err)
	}
	err = httpx.DecodeJSON(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/test", nil), &p)
	if !errors.As(err, &apiErr) || apiErr.Code != "empty_body" {
		t.Fatalf("expected empty_body for bodyless DecodeJSON, got %v", err)
	}
}

func TestIfSchemaFingerprintRejectsCrossPostTypeFingerprint(t *testing.T) {
	ctx := context.Background()
	eng := setupHTTPXTestEngine(t)

	authorPT, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "authors",
		SingularName: "Author",
		PluralName:   "Authors",
		Fields: []schema.FieldDefinition{
			{Key: "name", Label: "Name", Type: schema.FieldTypeString, Required: true},
		},
	})
	if err != nil {
		t.Fatalf("create authors: %v", err)
	}
	articlePT, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "articles",
		SingularName: "Article",
		PluralName:   "Articles",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
		},
	})
	if err != nil {
		t.Fatalf("create articles: %v", err)
	}
	site, err := eng.GetSite(ctx, "default")
	if err != nil {
		t.Fatalf("get site: %v", err)
	}

	// Mount on a real chi.Router group matching agent/admin router topology (middleware runs before route match).
	r := chi.NewRouter()
	r.Group(func(gr chi.Router) {
		gr.Use(httpx.IfSchemaFingerprint(eng, nil))
		gr.Post("/agent/v1/collections/{postType}/entries", func(w http.ResponseWriter, r *http.Request) {
			httpx.WriteJSON(w, http.StatusOK, map[string]any{"postType": chi.URLParam(r, "postType")})
		})
		gr.Patch("/agent/v1/singletons/{slug}", func(w http.ResponseWriter, r *http.Request) {
			httpx.WriteJSON(w, http.StatusOK, map[string]any{"slug": chi.URLParam(r, "slug")})
		})
	})

	// 1. Matching post type fingerprint -> 200 OK.
	reqMatch := httptest.NewRequest(http.MethodPost, "/agent/v1/collections/articles/entries", nil)
	reqMatch.Header.Set(httpx.HeaderIfSchemaFingerprint, articlePT.SchemaFingerprint)
	recMatch := httptest.NewRecorder()
	r.ServeHTTP(recMatch, reqMatch)
	if recMatch.Code != http.StatusOK {
		t.Fatalf("expected 200 for matching post type fingerprint, got %d: %s", recMatch.Code, recMatch.Body.String())
	}

	// 2. Site-level fingerprint -> 200 OK.
	reqSite := httptest.NewRequest(http.MethodPost, "/agent/v1/collections/articles/entries", nil)
	reqSite.Header.Set(httpx.HeaderIfSchemaFingerprint, site.SchemaFingerprint)
	recSite := httptest.NewRecorder()
	r.ServeHTTP(recSite, reqSite)
	if recSite.Code != http.StatusOK {
		t.Fatalf("expected 200 for site fingerprint, got %d: %s", recSite.Code, recSite.Body.String())
	}

	// 3. Cross-post-type fingerprint (authors's fingerprint sent to articles) -> 409 schema_drift_detected!
	reqCross := httptest.NewRequest(http.MethodPost, "/agent/v1/collections/articles/entries", nil)
	reqCross.Header.Set(httpx.HeaderIfSchemaFingerprint, authorPT.SchemaFingerprint)
	recCross := httptest.NewRecorder()
	r.ServeHTTP(recCross, reqCross)
	if recCross.Code != http.StatusConflict {
		t.Fatalf("SECURITY VIOLATION: expected 409 for cross-post-type fingerprint, got %d: %s", recCross.Code, recCross.Body.String())
	}
	var env domain.ErrorEnvelope
	if err := json.Unmarshal(recCross.Body.Bytes(), &env); err != nil || env.Error == nil || env.Error.Code != "schema_drift_detected" {
		t.Fatalf("expected schema_drift_detected envelope, got %s", recCross.Body.String())
	}
	if env.Error.Details["reason"] != "post_type_fingerprint_mismatch" {
		t.Fatalf("expected reason=post_type_fingerprint_mismatch, got %+v", env.Error.Details)
	}

	// 4. Singleton route also enforces post-type scoping.
	reqSingletonCross := httptest.NewRequest(http.MethodPatch, "/agent/v1/singletons/articles", nil)
	reqSingletonCross.Header.Set(httpx.HeaderIfSchemaFingerprint, authorPT.SchemaFingerprint)
	recSingletonCross := httptest.NewRecorder()
	r.ServeHTTP(recSingletonCross, reqSingletonCross)
	if recSingletonCross.Code != http.StatusConflict {
		t.Fatalf("expected 409 on singleton cross-post-type fingerprint, got %d: %s", recSingletonCross.Code, recSingletonCross.Body.String())
	}

	// 5. Non-entry routes containing "collections" as a parameter value MUST NOT mis-extract the next segment as postTypeSlug.
	r2 := chi.NewRouter()
	r2.Group(func(gr chi.Router) {
		gr.Use(httpx.IfSchemaFingerprint(eng, nil))
		gr.Post("/agent/v1/media/{id}/complete", func(w http.ResponseWriter, r *http.Request) {
			httpx.WriteJSON(w, http.StatusOK, map[string]any{"id": chi.URLParam(r, "id")})
		})
		gr.Post("/admin-api/v1/sites/{siteSlug}/media/{id}/complete", func(w http.ResponseWriter, r *http.Request) {
			httpx.WriteJSON(w, http.StatusOK, map[string]any{"id": chi.URLParam(r, "id")})
		})
		gr.Patch("/agent/v1/schema/post-types/{postTypeSlug}", func(w http.ResponseWriter, r *http.Request) {
			httpx.WriteJSON(w, http.StatusOK, map[string]any{"slug": chi.URLParam(r, "postTypeSlug")})
		})
	})

	for _, mediaPath := range []string{
		"/agent/v1/media/collections/complete",
		"/admin-api/v1/sites/default/media/collections/complete",
	} {
		reqMedia := httptest.NewRequest(http.MethodPost, mediaPath, nil)
		reqMedia.Header.Set(httpx.HeaderIfSchemaFingerprint, site.SchemaFingerprint)
		recMedia := httptest.NewRecorder()
		r2.ServeHTTP(recMedia, reqMedia)
		if recMedia.Code != http.StatusOK {
			t.Fatalf("expected 200 on non-entry route %s with site fingerprint, got %d: %s", mediaPath, recMedia.Code, recMedia.Body.String())
		}
	}

	// Anchored /agent/v1/schema/post-types/{slug} STILL enforces post-type scoping.
	reqSchemaCross := httptest.NewRequest(http.MethodPatch, "/agent/v1/schema/post-types/articles", nil)
	reqSchemaCross.Header.Set(httpx.HeaderIfSchemaFingerprint, authorPT.SchemaFingerprint)
	recSchemaCross := httptest.NewRecorder()
	r2.ServeHTTP(recSchemaCross, reqSchemaCross)
	if recSchemaCross.Code != http.StatusConflict {
		t.Fatalf("expected 409 on /agent/v1/schema/post-types/articles with authors fingerprint, got %d: %s", recSchemaCross.Code, recSchemaCross.Body.String())
	}
}

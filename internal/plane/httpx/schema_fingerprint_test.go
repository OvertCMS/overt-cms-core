package httpx_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func TestIfSchemaFingerprintMiddleware(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "mw.db")
	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	cfg := config.Default()
	cfg.DBDSN = dbPath
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	engine := core.NewEngine(st, cfg, logger)
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}

	pt, err := engine.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug: "post", SingularName: "Post", PluralName: "Posts",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true, Constraints: schema.FieldConstraints{MaxLength: schema.IntPtr(100)}},
		},
	})
	if err != nil {
		t.Fatalf("create post type: %v", err)
	}
	siteV1, _ := engine.GetSite(ctx, "default")
	fpV1 := siteV1.SchemaFingerprint

	// Non-breaking update (add optional summary).
	fieldsV2 := append([]schema.FieldDefinition{}, pt.Fields...)
	fieldsV2 = append(fieldsV2, schema.FieldDefinition{Key: "summary", Label: "Summary", Type: schema.FieldTypeText})
	if _, _, err := engine.UpdatePostType(ctx, "default", "post", core.UpdatePostTypeInput{Fields: &fieldsV2}); err != nil {
		t.Fatalf("update v2: %v", err)
	}
	siteV2, _ := engine.GetSite(ctx, "default")
	fpV2 := siteV2.SchemaFingerprint

	r := httpx.NewBaseRouter("test", logger)
	r.With(httpx.IfSchemaFingerprint(engine, nil)).Post("/write", func(w http.ResponseWriter, r *http.Request) {
		warnings := httpx.SchemaWarningsFromContext(r.Context())
		httpx.WriteJSON(w, http.StatusOK, map[string]any{
			"ok":       true,
			"warnings": warnings,
		})
	})

	// 1. No header -> 200, no warning header.
	req := httptest.NewRequest(http.MethodPost, "/write", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get(httpx.HeaderSchemaWarning) != "" {
		t.Fatalf("no header: expected 200 without warning, got %d (warning=%q)", rec.Code, rec.Header().Get(httpx.HeaderSchemaWarning))
	}

	// 2. Exact match (fpV2) -> 200, no warning.
	req = httptest.NewRequest(http.MethodPost, "/write", nil)
	req.Header.Set(httpx.HeaderIfSchemaFingerprint, fpV2)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get(httpx.HeaderSchemaWarning) != "" {
		t.Fatalf("exact match: expected 200 without warning, got %d (warning=%q)", rec.Code, rec.Header().Get(httpx.HeaderSchemaWarning))
	}

	// 3. Stale non-breaking fingerprint (fpV1) -> 200 + X-Schema-Warning header + warnings in context.
	req = httptest.NewRequest(http.MethodPost, "/write", nil)
	req.Header.Set(httpx.HeaderIfSchemaFingerprint, fpV1)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("non-breaking drift: expected 200, got %d (%s)", rec.Code, rec.Body.String())
	}
	if rec.Header().Get(httpx.HeaderSchemaWarning) != "schema_capability_gain" {
		t.Fatalf("expected X-Schema-Warning=schema_capability_gain, got %q", rec.Header().Get(httpx.HeaderSchemaWarning))
	}
	if rec.Header().Get(httpx.HeaderSchemaFingerprint) != fpV2 {
		t.Fatalf("expected X-Schema-Fingerprint=%s, got %q", fpV2, rec.Header().Get(httpx.HeaderSchemaFingerprint))
	}

	// Apply breaking change (tighten maxLength 100 -> 40).
	fieldsV3 := append([]schema.FieldDefinition{}, fieldsV2...)
	fieldsV3[0].Constraints.MaxLength = schema.IntPtr(40)
	if _, _, err := engine.UpdatePostType(ctx, "default", "post", core.UpdatePostTypeInput{
		Fields:                &fieldsV3,
		ConfirmBreakingChange: true,
	}); err != nil {
		t.Fatalf("update v3: %v", err)
	}
	siteV3, _ := engine.GetSite(ctx, "default")

	// 4. Stale breaking fingerprint (fpV2) -> 409 schema_drift_detected with applied:false.
	req = httptest.NewRequest(http.MethodPost, "/write", nil)
	req.Header.Set(httpx.HeaderIfSchemaFingerprint, fpV2)
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("breaking drift: expected 409, got %d (%s)", rec.Code, rec.Body.String())
	}
	var env domain.ErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("unmarshal 409 envelope: %v", err)
	}
	if env.Error == nil || env.Error.Code != "schema_drift_detected" || env.Error.Applied {
		t.Fatalf("unexpected 409 envelope: %+v", env.Error)
	}
	if env.Error.Details["currentFingerprint"] != siteV3.SchemaFingerprint {
		t.Fatalf("expected currentFingerprint %s, got %+v", siteV3.SchemaFingerprint, env.Error.Details)
	}

	// 5. If-Schema-Fingerprint-Mode: exact WITHOUT If-Schema-Fingerprint MUST fail closed (400),
	// so a reverse proxy stripping If-Schema-Fingerprint cannot bypass exact-mode protection.
	req = httptest.NewRequest(http.MethodPost, "/write", nil)
	req.Header.Set(httpx.HeaderIfSchemaFingerprintMode, "exact")
	rec = httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("exact mode without fingerprint: expected 400, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 6. Exact-mode echo MUST use exact route allowlisting (never substring matching on user slugs)
	// and honor case-insensitive query keys (?schemafingerprintmode=exact).
	r2 := chi.NewRouter()
	r2.Use(httpx.IfSchemaFingerprint(engine, nil))
	okHandler := func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}
	r2.Patch("/agent/v1/schema/post-types/{slug}", okHandler)
	r2.Patch("/agent/v1/schema/components/{slug}", okHandler)
	r2.Patch("/agent/v1/site", okHandler)
	r2.Patch("/agent/v1/visibility", okHandler)
	r2.Post("/agent/v1/redirects", okHandler)
	r2.Post("/agent/v1/collections/{postType}/entries", okHandler)
	r2.Patch("/agent/v1/singletons/{slug}", okHandler)

	shouldEcho := []struct {
		method string
		path   string
	}{
		{http.MethodPatch, "/agent/v1/schema/post-types/redirects-log?schemafingerprintmode=exact"},
		{http.MethodPatch, "/agent/v1/schema/components/visibility-banner"},
		{http.MethodPatch, "/agent/v1/site"},
		{http.MethodPatch, "/agent/v1/visibility"},
	}
	for _, tc := range shouldEcho {
		req = httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set(httpx.HeaderIfSchemaFingerprint, siteV3.SchemaFingerprint)
		if !strings.Contains(tc.path, "schemafingerprintmode") {
			req.Header.Set(httpx.HeaderIfSchemaFingerprintMode, "exact")
		}
		rec = httptest.NewRecorder()
		r2.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s: expected 200, got %d (%s)", tc.method, tc.path, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get(httpx.HeaderSchemaFingerprintMode); got != "exact" {
			t.Fatalf("%s %s: expected X-Schema-Fingerprint-Mode=exact, got %q", tc.method, tc.path, got)
		}
	}

	shouldNotEcho := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/agent/v1/redirects"},
		{http.MethodPost, "/agent/v1/collections/posts/entries"},
		{http.MethodPatch, "/agent/v1/singletons/home"},
	}
	for _, tc := range shouldNotEcho {
		req = httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set(httpx.HeaderIfSchemaFingerprint, siteV3.SchemaFingerprint)
		req.Header.Set(httpx.HeaderIfSchemaFingerprintMode, "exact")
		rec = httptest.NewRecorder()
		r2.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s %s: expected 200, got %d (%s)", tc.method, tc.path, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get(httpx.HeaderSchemaFingerprintMode); got != "" {
			t.Fatalf("%s %s: MUST NOT echo X-Schema-Fingerprint-Mode=%q on non-schema-tx route", tc.method, tc.path, got)
		}
	}
}

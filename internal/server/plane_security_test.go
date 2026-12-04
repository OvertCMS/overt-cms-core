package server_test

import (
	"bytes"
	"context"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/media"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func phDoJSON(t *testing.T, method, url string, body any, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatalf("new request %s %s: %v", method, url, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request %s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response body: %v", err)
	}
	return resp, data
}

func phAssertAPIError(t *testing.T, resp *http.Response, body []byte, wantStatus int, wantCode string) domain.ErrorEnvelope {
	t.Helper()
	env := assertCanonicalError(t, resp, body, wantStatus)
	if wantCode != "" && env.Error.Code != wantCode {
		t.Fatalf("expected error code %q, got %q (body: %s)", wantCode, env.Error.Code, string(body))
	}
	return env
}

func phSetupSplitAuthServer(t *testing.T, modifyCfg func(*config.Config)) (deliveryBase, agentBase, adminBase string, engine *core.Engine) {
	t.Helper()
	srv, eng := setupTestServer(t, func(cfg *config.Config) {
		cfg.Planes = []string{config.PlaneDelivery, config.PlaneAgent, config.PlaneAdmin}
		cfg.DeliveryBind = "127.0.0.1:0"
		cfg.AgentBind = "127.0.0.1:0"
		cfg.AdminBind = "127.0.0.1:0"
		cfg.AuthRequired = true
		cfg.CookieSecure = false
		cfg.MediaLocalDir = t.TempDir()
		if modifyCfg != nil {
			modifyCfg(cfg)
		}
	})
	return "http://" + srv.Addr("delivery"), "http://" + srv.Addr("agent"), "http://" + srv.Addr("admin"), eng
}

func phSetupOwner(t *testing.T, adminBase, email string) core.AuthResult {
	t.Helper()
	resp, body := phDoJSON(t, http.MethodPost, adminBase+"/admin-api/v1/auth/setup", map[string]any{
		"setupToken":  "test-only-owner-setup-token-0123456789",
		"email":       email,
		"password":    "OwnerPass#2026!",
		"displayName": "Owner User",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup owner failed: %d %s", resp.StatusCode, body)
	}
	var res core.AuthResult
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatalf("unmarshal owner setup: %v", err)
	}
	return res
}

func phMakePNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 2, 2))
	img.Set(0, 0, color.RGBA{R: 12, G: 34, B: 56, A: 255})
	img.Set(1, 1, color.RGBA{R: 78, G: 90, B: 12, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

type phCountingStorage struct {
	inner    media.StorageDriver
	getCalls atomic.Int64
}

func (s *phCountingStorage) Driver() string { return s.inner.Driver() }

func (s *phCountingStorage) Put(ctx context.Context, key string, data []byte, contentType string) error {
	return s.inner.Put(ctx, key, data, contentType)
}

func (s *phCountingStorage) PutStream(ctx context.Context, key string, r io.Reader, size int64, contentType string) error {
	return s.inner.PutStream(ctx, key, r, size, contentType)
}

func (s *phCountingStorage) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	s.getCalls.Add(1)
	return s.inner.Get(ctx, key)
}

func (s *phCountingStorage) ReadHead(ctx context.Context, key string, maxBytes int64) ([]byte, error) {
	return s.inner.ReadHead(ctx, key, maxBytes)
}

func (s *phCountingStorage) Stat(ctx context.Context, key string) (int64, error) {
	return s.inner.Stat(ctx, key)
}

func (s *phCountingStorage) Delete(ctx context.Context, key string) error {
	return s.inner.Delete(ctx, key)
}

func (s *phCountingStorage) PresignPut(ctx context.Context, key string, contentType string, maxBytes int64, ttl time.Duration) (*media.PresignedUpload, error) {
	return s.inner.PresignPut(ctx, key, contentType, maxBytes, ttl)
}

func TestAgentLLMsTxtSiteBindingAndRateLimit(t *testing.T) {
	_, agentBase, adminBase, engine := phSetupSplitAuthServer(t, func(cfg *config.Config) {
		cfg.DeliveryRequireAPIKey = false
	})
	_ = phSetupOwner(t, adminBase, "owner@llms.test")

	ctx := context.Background()
	org, err := engine.GetOrganization(ctx)
	if err != nil {
		t.Fatalf("get org: %v", err)
	}
	now := time.Now().UTC()
	otherSite := &domain.Site{
		ID:                domain.NewID(),
		OrganizationID:    org.ID,
		Slug:              "other-site",
		Name:              "Other Site",
		BaseURL:           "https://other.example.com",
		Timezone:          "UTC",
		DefaultLocale:     "en",
		Locales:           []string{"en"},
		Visibility:        domain.DefaultVisibilitySettings(),
		SchemaVersion:     1,
		SchemaFingerprint: core.InitialSchemaFingerprint(),
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if err := engine.Store().Sites().Create(ctx, otherSite); err != nil {
		t.Fatalf("create other site: %v", err)
	}

	sysActor := domain.Actor{Kind: domain.ActorKindSystem, ID: "test", Name: "Test"}
	otherKey, err := engine.CreateAPIKey(ctx, "other-site", sysActor, core.CreateAPIKeyInput{
		Name:   "Other Site Key",
		Preset: auth.PresetPublicRead,
	})
	if err != nil {
		t.Fatalf("create other-site api key: %v", err)
	}

	// Cross-site API key on /llms.txt MUST be rejected with 403 site_not_allowed even when DeliveryRequireAPIKey=false.
	resp, body := phDoJSON(t, http.MethodGet, agentBase+"/llms.txt", nil, map[string]string{
		"Authorization": "Bearer " + otherKey.PlaintextKey,
	})
	phAssertAPIError(t, resp, body, http.StatusForbidden, "site_not_allowed")

	// API key missing delivery:read scope MUST be rejected with 403 insufficient_scope.
	noDeliveryScopeKey, err := engine.CreateAPIKey(ctx, "default", sysActor, core.CreateAPIKeyInput{
		Name:   "No Delivery Read",
		Preset: auth.PresetAgentDrafter,
		Scopes: []string{auth.ScopeEntriesRead},
	})
	if err != nil {
		t.Fatalf("create restricted-scope key: %v", err)
	}
	resp, body = phDoJSON(t, http.MethodGet, agentBase+"/llms.txt", nil, map[string]string{
		"Authorization": "Bearer " + noDeliveryScopeKey.PlaintextKey,
	})
	phAssertAPIError(t, resp, body, http.StatusForbidden, "insufficient_scope")

	// API key rate limit MUST be enforced on /llms.txt when DeliveryRequireAPIKey=false.
	limitedKey, err := engine.CreateAPIKey(ctx, "default", sysActor, core.CreateAPIKeyInput{
		Name:         "Limited Key",
		Preset:       auth.PresetPublicRead,
		RateLimitRPM: 1,
	})
	if err != nil {
		t.Fatalf("create limited key: %v", err)
	}
	hdr := map[string]string{"Authorization": "Bearer " + limitedKey.PlaintextKey}
	resp, body = phDoJSON(t, http.MethodGet, agentBase+"/llms.txt", nil, hdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first /llms.txt expected 200, got %d: %s", resp.StatusCode, body)
	}
	resp, body = phDoJSON(t, http.MethodGet, agentBase+"/llms.txt", nil, hdr)
	phAssertAPIError(t, resp, body, http.StatusTooManyRequests, "rate_limited")
	if resp.Header.Get("Retry-After") == "" {
		t.Fatal("expected Retry-After header on /llms.txt 429")
	}
}

func TestAgentIdempotencyBeforeDriftAndSchemaWarnings(t *testing.T) {
	_, agentBase, adminBase, engine := phSetupSplitAuthServer(t, nil)
	_ = phSetupOwner(t, adminBase, "owner@drift.test")

	ctx := context.Background()
	sysActor := domain.Actor{Kind: domain.ActorKindSystem, ID: "test", Name: "Test"}
	schemaKey, err := engine.CreateAPIKey(ctx, "default", sysActor, core.CreateAPIKeyInput{
		Name:   "Schema Admin",
		Preset: auth.PresetSchemaAdmin,
	})
	if err != nil {
		t.Fatalf("create schema_admin key: %v", err)
	}
	agentHdr := map[string]string{"Authorization": "Bearer " + schemaKey.PlaintextKey}

	// Create post type via Agent Schema Write route WITH Idempotency-Key.
	createPTBody := map[string]any{
		"slug":         "articles",
		"singularName": "Article",
		"pluralName":   "Articles",
		"kind":         "collection",
		"urlTemplate":  "/articles/{slug}",
		"fields": []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: "string", Required: true},
			{Key: "slug", Label: "Slug", Type: "slug"},
			{Key: "summary", Label: "Summary", Type: "string"},
		},
	}
	schemaCreateHdr := map[string]string{
		"Authorization":            "Bearer " + schemaKey.PlaintextKey,
		httpx.HeaderIdempotencyKey: "agent-schema-create-articles-1",
	}
	resp, body := phDoJSON(t, http.MethodPost, agentBase+"/agent/v1/schema/post-types", createPTBody, schemaCreateHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("agent create post-type: %d %s", resp.StatusCode, body)
	}
	// Replay schema write with same Idempotency-Key -> MUST replay cleanly instead of 409 conflict!
	resp, body = phDoJSON(t, http.MethodPost, agentBase+"/agent/v1/schema/post-types", createPTBody, schemaCreateHdr)
	if resp.StatusCode != http.StatusCreated || resp.Header.Get(httpx.HeaderIdempotencyReplayed) != "true" {
		t.Fatalf("expected replayed 201 on agent schema write, got status=%d replayed=%q body=%s",
			resp.StatusCode, resp.Header.Get(httpx.HeaderIdempotencyReplayed), body)
	}

	// Capture v1 schema fingerprint.
	resp, body = phDoJSON(t, http.MethodGet, agentBase+"/agent/v1/schema", nil, agentHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get schema v1: %d %s", resp.StatusCode, body)
	}
	var schemaV1 core.SiteSchemaContract
	if err := json.Unmarshal(body, &schemaV1); err != nil {
		t.Fatalf("unmarshal schema v1: %v", err)
	}
	fpV1 := schemaV1.SchemaFingerprint

	// Apply a NON-BREAKING schema change (add optional field "subtitle").
	resp, body = phDoJSON(t, http.MethodPatch, agentBase+"/agent/v1/schema/post-types/articles", map[string]any{
		"fields": []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: "string", Required: true},
			{Key: "slug", Label: "Slug", Type: "slug"},
			{Key: "summary", Label: "Summary", Type: "string"},
			{Key: "subtitle", Label: "Subtitle", Type: "string"},
		},
	}, agentHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("non-breaking schema update: %d %s", resp.StatusCode, body)
	}

	// Create entry using stale fpV1 (non-breaking drift) + Idempotency-Key -> MUST return 201 with populated schemaWarnings!
	createEntryPayload := map[string]any{
		"data": map[string]any{
			"title":   "Drift Aware Entry",
			"slug":    "drift-aware-entry",
			"summary": "Initial summary",
		},
	}
	createEntryHdr := map[string]string{
		"Authorization":                 "Bearer " + schemaKey.PlaintextKey,
		httpx.HeaderIfSchemaFingerprint: fpV1,
		httpx.HeaderIdempotencyKey:      "create-entry-drift-1",
	}
	resp, body = phDoJSON(t, http.MethodPost, agentBase+"/agent/v1/collections/articles/entries", createEntryPayload, createEntryHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create entry with non-breaking drift expected 201, got %d: %s", resp.StatusCode, body)
	}
	if resp.Header.Get(httpx.HeaderSchemaWarning) != "schema_capability_gain" {
		t.Fatalf("expected X-Schema-Warning header, got %q", resp.Header.Get(httpx.HeaderSchemaWarning))
	}
	var created core.CreateEntryResult
	if err := json.Unmarshal(body, &created); err != nil {
		t.Fatalf("unmarshal created entry: %v", err)
	}
	if len(created.SchemaWarnings) == 0 || created.SchemaWarnings[0].Code != "schema_capability_gain" {
		t.Fatalf("expected CreateEntryResult.SchemaWarnings populated, got %+v", created.SchemaWarnings)
	}

	// Update entry with stale fpV1 -> MUST return 200 with populated schemaWarnings!
	resp, body = phDoJSON(t, http.MethodPatch, agentBase+"/agent/v1/collections/articles/entries/"+created.Entry.ID, map[string]any{
		"expectedVersion": 1,
		"data":            map[string]any{"title": "Drift Aware Entry Updated"},
	}, map[string]string{
		"Authorization":                 "Bearer " + schemaKey.PlaintextKey,
		httpx.HeaderIfSchemaFingerprint: fpV1,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("patch entry with non-breaking drift expected 200, got %d: %s", resp.StatusCode, body)
	}
	var updated core.UpdateEntryResult
	if err := json.Unmarshal(body, &updated); err != nil {
		t.Fatalf("unmarshal updated entry: %v", err)
	}
	if len(updated.SchemaWarnings) == 0 || updated.SchemaWarnings[0].Code != "schema_capability_gain" {
		t.Fatalf("expected UpdateEntryResult.SchemaWarnings populated, got %+v", updated.SchemaWarnings)
	}

	// Now apply a BREAKING schema change (remove "summary" field).
	resp, body = phDoJSON(t, http.MethodPatch, agentBase+"/agent/v1/schema/post-types/articles", map[string]any{
		"confirmBreakingChange": true,
		"fields": []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: "string", Required: true},
			{Key: "slug", Label: "Slug", Type: "slug"},
			{Key: "subtitle", Label: "Subtitle", Type: "string"},
		},
	}, agentHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("breaking schema update: %d %s", resp.StatusCode, body)
	}

	// Retry the ALREADY-COMPLETED create request with the old fpV1 and SAME Idempotency-Key.
	// Because Idempotency runs BEFORE IfSchemaFingerprint, this MUST replay 201 instead of 409!
	resp, body = phDoJSON(t, http.MethodPost, agentBase+"/agent/v1/collections/articles/entries", createEntryPayload, createEntryHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("idempotent retry after breaking schema drift expected 201 replay, got %d: %s", resp.StatusCode, body)
	}
	if resp.Header.Get(httpx.HeaderIdempotencyReplayed) != "true" {
		t.Fatalf("expected Idempotency-Replayed: true, got %q", resp.Header.Get(httpx.HeaderIdempotencyReplayed))
	}
	var replayed core.CreateEntryResult
	if err := json.Unmarshal(body, &replayed); err != nil {
		t.Fatalf("unmarshal replayed entry: %v", err)
	}
	if replayed.Entry == nil || replayed.Entry.ID != created.Entry.ID {
		t.Fatalf("expected replayed entry id %q, got %+v", created.Entry.ID, replayed.Entry)
	}

	// A NEW request with a fresh Idempotency-Key and stale fpV1 MUST still fail 409 schema_drift_detected!
	resp, body = phDoJSON(t, http.MethodPost, agentBase+"/agent/v1/collections/articles/entries", createEntryPayload, map[string]string{
		"Authorization":                 "Bearer " + schemaKey.PlaintextKey,
		httpx.HeaderIfSchemaFingerprint: fpV1,
		httpx.HeaderIdempotencyKey:      "create-entry-drift-brand-new",
	})
	phAssertAPIError(t, resp, body, http.StatusConflict, "schema_drift_detected")
}

func TestAgentBatchInvalidOpsDoNotBurnQuota(t *testing.T) {
	_, agentBase, adminBase, engine := phSetupSplitAuthServer(t, nil)
	owner := phSetupOwner(t, adminBase, "owner@batch.test")
	ownerHdr := map[string]string{"Authorization": "Bearer " + owner.AccessToken}

	resp, body := phDoJSON(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/post-types", map[string]any{
		"slug":         "notes",
		"singularName": "Note",
		"pluralName":   "Notes",
		"kind":         "collection",
		"fields": []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: "string", Required: true},
		},
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create notes post type: %d %s", resp.StatusCode, body)
	}

	ctx := context.Background()
	sysActor := domain.Actor{Kind: domain.ActorKindSystem, ID: "test", Name: "Test"}
	drafterKey, err := engine.CreateAPIKey(ctx, "default", sysActor, core.CreateAPIKeyInput{
		Name:          "Quota Drafter",
		Preset:        auth.PresetAgentDrafter,
		DailyWriteCap: 2,
	})
	if err != nil {
		t.Fatalf("create drafter key: %v", err)
	}
	drafterHdr := map[string]string{"Authorization": "Bearer " + drafterKey.PlaintextKey}

	// Batch with unsupported "delete" op and missing-ID update MUST NOT consume daily write quota.
	resp, body = phDoJSON(t, http.MethodPost, agentBase+"/agent/v1/collections/notes/batch", map[string]any{
		"items": []map[string]any{
			{"op": "delete", "id": "nonexistent"},
			{"op": "update", "id": ""},
		},
	}, drafterHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("invalid-op batch expected 200 per-item errors, got %d: %s", resp.StatusCode, body)
	}
	var batchRes core.BatchEntriesResult
	if err := json.Unmarshal(body, &batchRes); err != nil {
		t.Fatalf("unmarshal batchRes: %v", err)
	}
	if len(batchRes.Results) != 2 || batchRes.Results[0].Error == nil || batchRes.Results[0].Error.Code != "invalid_batch_op" {
		t.Fatalf("expected invalid_batch_op for unsupported delete op, got %+v", batchRes.Results)
	}

	// Batch create with unpublishAt on drafter MUST be rejected upfront with 403 insufficient_scope without burning quota.
	futureUnpub := time.Now().UTC().Add(48 * time.Hour)
	resp, body = phDoJSON(t, http.MethodPost, agentBase+"/agent/v1/collections/notes/batch", map[string]any{
		"items": []map[string]any{
			{"op": "create", "data": map[string]any{"title": "Note 1"}},
			{"op": "create", "unpublishAt": futureUnpub, "data": map[string]any{"title": "Smuggled"}},
		},
	}, drafterHdr)
	phAssertAPIError(t, resp, body, http.StatusForbidden, "insufficient_scope")

	// Full daily write cap of 2 MUST still be intact for 2 valid creates!
	batchIdemHdr := map[string]string{
		"Authorization":            "Bearer " + drafterKey.PlaintextKey,
		httpx.HeaderIdempotencyKey: "batch-valid-2-items",
	}
	validBatch := map[string]any{
		"items": []map[string]any{
			{"op": "create", "data": map[string]any{"title": "Quota Note 1"}},
			{"op": "create", "data": map[string]any{"title": "Quota Note 2"}},
		},
	}
	resp, body = phDoJSON(t, http.MethodPost, agentBase+"/agent/v1/collections/notes/batch", validBatch, batchIdemHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected valid 2-item batch to succeed (quota intact), got %d: %s", resp.StatusCode, body)
	}
	var okBatch core.BatchEntriesResult
	if err := json.Unmarshal(body, &okBatch); err != nil {
		t.Fatalf("unmarshal okBatch: %v", err)
	}
	if len(okBatch.Results) != 2 || okBatch.Results[0].Error != nil || okBatch.Results[1].Error != nil {
		t.Fatalf("expected both batch creates to succeed, got %+v", okBatch.Results)
	}
}

func TestRestrictedSchemaHidesForbiddenPostTypesAndComponents(t *testing.T) {
	_, agentBase, adminBase, engine := phSetupSplitAuthServer(t, nil)
	owner := phSetupOwner(t, adminBase, "owner@schema-scope.test")
	ownerHdr := map[string]string{"Authorization": "Bearer " + owner.AccessToken}

	// Create two components: public_callout (used by posts) and secret_banner (used ONLY by secret_docs).
	for _, comp := range []map[string]any{
		{
			"slug":        "public_callout",
			"label":       "Public Callout",
			"instruction": "Public callout box.",
			"fields": []schema.FieldDefinition{
				{Key: "text", Label: "Text", Type: "string", Instruction: "Callout text."},
			},
		},
		{
			"slug":  "secret_banner",
			"label": "Secret Banner",
			// Intentionally undocumented so it would appear in instructionCoverage.missingPaths if leaked!
			"fields": []schema.FieldDefinition{
				{Key: "secret_banner_field", Label: "Secret Banner Field", Type: "string"},
			},
		},
	} {
		resp, body := phDoJSON(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/components", comp, ownerHdr)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create component %v: %d %s", comp["slug"], resp.StatusCode, body)
		}
	}

	// Create posts (uses public_callout) and secret_docs (undocumented fields + uses secret_banner).
	for _, pt := range []map[string]any{
		{
			"slug":         "posts",
			"singularName": "Post",
			"pluralName":   "Posts",
			"kind":         "collection",
			"instruction":  "Public blog posts.",
			"fields": []schema.FieldDefinition{
				{Key: "title", Label: "Title", Type: "string", Required: true, Instruction: "Post title."},
				{Key: "body", Label: "Body", Type: "rich_html", Instruction: "Body.", Constraints: schema.FieldConstraints{
					AllowedComponents: []string{"public_callout"},
				}},
			},
		},
		{
			"slug":         "secret_docs",
			"singularName": "Secret Doc",
			"pluralName":   "Secret Docs",
			"kind":         "collection",
			// Intentionally undocumented post type and field!
			"fields": []schema.FieldDefinition{
				{Key: "classified_code", Label: "Classified Code", Type: "string", Required: true},
				{Key: "body", Label: "Body", Type: "rich_html", Constraints: schema.FieldConstraints{
					AllowedComponents: []string{"secret_banner"},
				}},
			},
		},
	} {
		resp, body := phDoJSON(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/post-types", pt, ownerHdr)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("create post type %v: %d %s", pt["slug"], resp.StatusCode, body)
		}
	}

	// 1. Restricted Agent API Key (allowedPostTypes: {"posts": "read"}).
	ctx := context.Background()
	sysActor := domain.Actor{Kind: domain.ActorKindSystem, ID: "test", Name: "Test"}
	restrictedKey, err := engine.CreateAPIKey(ctx, "default", sysActor, core.CreateAPIKeyInput{
		Name:             "Posts Only Agent",
		Preset:           auth.PresetPublicRead,
		AllowedPostTypes: map[string]string{"posts": "read"},
	})
	if err != nil {
		t.Fatalf("create restricted agent key: %v", err)
	}
	resp, body := phDoJSON(t, http.MethodGet, agentBase+"/agent/v1/schema", nil, map[string]string{
		"Authorization": "Bearer " + restrictedKey.PlaintextKey,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("restricted agent schema: %d %s", resp.StatusCode, body)
	}
	assertNoSecretSchemaLeak := func(label string, raw []byte) {
		t.Helper()
		s := string(raw)
		for _, secret := range []string{"secret_docs", "classified_code", "secret_banner", "secret_banner_field"} {
			if strings.Contains(s, secret) {
				t.Fatalf("%s leaked hidden schema identifier %q: %s", label, secret, s)
			}
		}
		var contract core.SiteSchemaContract
		if err := json.Unmarshal(raw, &contract); err != nil {
			t.Fatalf("%s unmarshal schema: %v", label, err)
		}
		if len(contract.PostTypes) != 1 || contract.PostTypes[0].Slug != "posts" {
			t.Fatalf("%s expected only posts postType, got %+v", label, contract.PostTypes)
		}
		if len(contract.Components) != 1 || contract.Components[0].Slug != "public_callout" {
			t.Fatalf("%s expected only public_callout component, got %+v", label, contract.Components)
		}
	}
	assertNoSecretSchemaLeak("Agent /agent/v1/schema", body)

	// 2. Restricted Admin User (allowedPostTypes: ["posts"]).
	resp, body = phDoJSON(t, http.MethodPost, adminBase+"/admin-api/v1/invitations", map[string]any{
		"email":            "restricted-admin@schema-scope.test",
		"role":             auth.RoleAdmin,
		"allowedPostTypes": []string{"posts"},
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("invite restricted admin: %d %s", resp.StatusCode, body)
	}
	var invRes core.CreateInvitationResult
	_ = json.Unmarshal(body, &invRes)

	resp, body = phDoJSON(t, http.MethodPost, adminBase+"/admin-api/v1/invitations/accept", map[string]any{
		"token":       invRes.InviteToken,
		"password":    "RestrictedPass#2026!",
		"displayName": "Restricted Admin",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("accept restricted admin invite: %d %s", resp.StatusCode, body)
	}
	var restrictedAdmin core.AuthResult
	_ = json.Unmarshal(body, &restrictedAdmin)

	resp, body = phDoJSON(t, http.MethodGet, adminBase+"/admin-api/v1/sites/default/schema", nil, map[string]string{
		"Authorization": "Bearer " + restrictedAdmin.AccessToken,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("restricted admin schema: %d %s", resp.StatusCode, body)
	}
	assertNoSecretSchemaLeak("Admin /admin-api/v1/sites/default/schema", body)
}

func TestStrictQueryParamValidation(t *testing.T) {
	_, agentBase, adminBase, engine := phSetupSplitAuthServer(t, nil)
	owner := phSetupOwner(t, adminBase, "owner@query.test")
	ownerHdr := map[string]string{"Authorization": "Bearer " + owner.AccessToken}

	resp, body := phDoJSON(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/post-types", map[string]any{
		"slug":         "posts",
		"singularName": "Post",
		"pluralName":   "Posts",
		"kind":         "collection",
		"fields": []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: "string", Required: true},
			{Key: "related", Label: "Related", Type: "reference", Constraints: schema.FieldConstraints{Targets: []string{"posts"}}},
		},
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create posts: %d %s", resp.StatusCode, body)
	}

	resp, body = phDoJSON(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/collections/posts/entries", map[string]any{
		"data": map[string]any{"title": "Sample Post"},
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create post: %d %s", resp.StatusCode, body)
	}
	var created core.CreateEntryResult
	_ = json.Unmarshal(body, &created)

	ctx := context.Background()
	sysActor := domain.Actor{Kind: domain.ActorKindSystem, ID: "test", Name: "Test"}
	agentKey, err := engine.CreateAPIKey(ctx, "default", sysActor, core.CreateAPIKeyInput{
		Name:   "Query Test Key",
		Preset: auth.PresetAgentDrafter,
	})
	if err != nil {
		t.Fatalf("create agent key: %v", err)
	}
	agentHdr := map[string]string{"Authorization": "Bearer " + agentKey.PlaintextKey}

	badQueries := []struct {
		name    string
		url     string
		headers map[string]string
	}{
		{"agent entries limit=abc", agentBase + "/agent/v1/collections/posts/entries?limit=abc", agentHdr},
		{"agent entries limit=-5", agentBase + "/agent/v1/collections/posts/entries?limit=-5", agentHdr},
		{"agent entries includeTrashed=nope", agentBase + "/agent/v1/collections/posts/entries?includeTrashed=nope", agentHdr},
		{"agent ref options limit=0", agentBase + "/agent/v1/collections/posts/fields/related/options?limit=0", agentHdr},
		{"agent versions limit=-1", agentBase + "/agent/v1/collections/posts/entries/" + created.Entry.ID + "/versions?limit=-1", agentHdr},
		{"admin entries limit=abc", adminBase + "/admin-api/v1/sites/default/collections/posts/entries?limit=abc", ownerHdr},
		{"admin entries includeTrashed=nope", adminBase + "/admin-api/v1/sites/default/collections/posts/entries?includeTrashed=nope", ownerHdr},
		{"admin ref options limit=-2", adminBase + "/admin-api/v1/sites/default/collections/posts/fields/related/options?limit=-2", ownerHdr},
		{"admin versions limit=abc", adminBase + "/admin-api/v1/sites/default/collections/posts/entries/" + created.Entry.ID + "/versions?limit=abc", ownerHdr},
		{"admin audit-logs limit=abc", adminBase + "/admin-api/v1/audit-logs?limit=abc", ownerHdr},
		{"admin audit-logs export limit=-3", adminBase + "/admin-api/v1/audit-logs/export?limit=-3", ownerHdr},
		{"admin webhook deliveries limit=abc", adminBase + "/admin-api/v1/sites/default/webhooks/wh-1/deliveries?limit=abc", ownerHdr},
	}

	for _, tc := range badQueries {
		t.Run(tc.name, func(t *testing.T) {
			r, b := phDoJSON(t, http.MethodGet, tc.url, nil, tc.headers)
			phAssertAPIError(t, r, b, http.StatusBadRequest, "invalid_query_param")
		})
	}
}

func TestAdminSecurityInvitationsCollabTicketsAndNoStore(t *testing.T) {
	_, _, adminBase, engine := phSetupSplitAuthServer(t, nil)
	owner := phSetupOwner(t, adminBase, "owner@admin-sec.test")
	ownerHdr := map[string]string{"Authorization": "Bearer " + owner.AccessToken}

	// 1. WebAuthn login/begin MUST enforce VerifyPublicAuthOrigin even when mfaChallengeToken is supplied.
	resp, body := phDoJSON(t, http.MethodPost, adminBase+"/admin-api/v1/auth/webauthn/login/begin", map[string]any{
		"mfaChallengeToken": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig",
	}, map[string]string{
		"Origin": "https://evil.example.com",
	})
	phAssertAPIError(t, resp, body, http.StatusForbidden, "csrf_origin_mismatch")

	resp, body = phDoJSON(t, http.MethodPost, adminBase+"/admin-api/v1/auth/webauthn/login/begin", map[string]any{
		"mfaChallengeToken": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig",
	}, map[string]string{
		"Sec-Fetch-Site": "cross-site",
	})
	phAssertAPIError(t, resp, body, http.StatusForbidden, "csrf_cross_site")

	// 2. OIDC callback clears state cookie ONCE (no duplicate Set-Cookie headers) and sets Cache-Control: no-store.
	resp, body = phDoJSON(t, http.MethodGet, adminBase+"/admin-api/v1/auth/oidc/callback?state=bad&code=abc", nil, nil)
	phAssertAPIError(t, resp, body, http.StatusUnauthorized, "invalid_oidc_state")
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on oidc callback, got %q", resp.Header.Get("Cache-Control"))
	}
	clearCount := 0
	for _, c := range resp.Cookies() {
		if c.Name == "overtcms_oidc_state" {
			clearCount++
		}
	}
	if clearCount != 1 {
		t.Fatalf("expected exactly 1 overtcms_oidc_state clear cookie, got %d", clearCount)
	}

	// 3. Cache-Control: no-store on all sensitive Admin endpoints.
	for _, path := range []string{
		"/admin-api/v1/auth/me",
		"/admin-api/v1/users",
		"/admin-api/v1/invitations",
		"/admin-api/v1/audit-logs",
		"/admin-api/v1/audit-logs/export",
		"/admin-api/v1/sites/default/api-keys",
	} {
		r, b := phDoJSON(t, http.MethodGet, adminBase+path, nil, ownerHdr)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("GET %s expected 200, got %d: %s", path, r.StatusCode, b)
		}
		if cc := r.Header.Get("Cache-Control"); cc != "no-store" {
			t.Fatalf("GET %s expected Cache-Control: no-store, got %q", path, cc)
		}
	}

	// Non-existent site export MUST return JSON 404 before writing 200 OK headers.
	resp, body = phDoJSON(t, http.MethodGet, adminBase+"/admin-api/v1/sites/does-not-exist/export", nil, ownerHdr)
	phAssertAPIError(t, resp, body, http.StatusNotFound, "site_not_found")

	// 4. DELETE /admin-api/v1/invitations/{id} revokes pending invitations.
	resp, body = phDoJSON(t, http.MethodPost, adminBase+"/admin-api/v1/invitations", map[string]any{
		"email": "revoked-writer@admin-sec.test",
		"role":  auth.RoleWriter,
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create invite: %d %s", resp.StatusCode, body)
	}
	var invToRevoke core.CreateInvitationResult
	_ = json.Unmarshal(body, &invToRevoke)

	resp, body = phDoJSON(t, http.MethodDelete, adminBase+"/admin-api/v1/invitations/"+invToRevoke.Invitation.ID, nil, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("delete invite expected 200, got %d: %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on DELETE /invitations/{id}, got %q", resp.Header.Get("Cache-Control"))
	}

	// Accepting the revoked invitation MUST fail with 409 invitation_revoked!
	resp, body = phDoJSON(t, http.MethodPost, adminBase+"/admin-api/v1/invitations/accept", map[string]any{
		"token":       invToRevoke.InviteToken,
		"password":    "WriterPass#2026!",
		"displayName": "Revoked Writer",
	}, nil)
	phAssertAPIError(t, resp, body, http.StatusConflict, "invitation_revoked")

	// 5. Restricted Admin blocked from editing Owner profile or revoking unrestricted / schema:write API keys.
	resp, body = phDoJSON(t, http.MethodPost, adminBase+"/admin-api/v1/invitations", map[string]any{
		"email":            "scoped-admin@admin-sec.test",
		"role":             auth.RoleAdmin,
		"allowedPostTypes": []string{"posts"},
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("invite scoped admin: %d %s", resp.StatusCode, body)
	}
	var scopedInv core.CreateInvitationResult
	_ = json.Unmarshal(body, &scopedInv)

	resp, body = phDoJSON(t, http.MethodPost, adminBase+"/admin-api/v1/invitations/accept", map[string]any{
		"token":       scopedInv.InviteToken,
		"password":    "ScopedAdmin#2026!",
		"displayName": "Scoped Admin",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("accept scoped admin: %d %s", resp.StatusCode, body)
	}
	var scopedAdmin core.AuthResult
	_ = json.Unmarshal(body, &scopedAdmin)
	scopedHdr := map[string]string{"Authorization": "Bearer " + scopedAdmin.AccessToken}

	// Restricted Admin trying to edit Owner profile -> MUST fail 403!
	resp, body = phDoJSON(t, http.MethodPatch, adminBase+"/admin-api/v1/users/"+owner.User.ID+"/profile", map[string]any{
		"displayName": "Hijacked Owner",
	}, scopedHdr)
	phAssertAPIError(t, resp, body, http.StatusForbidden, "insufficient_permissions")

	// Invite an unrestricted Admin and verify Restricted Admin is ALSO blocked from editing their profile!
	resp, body = phDoJSON(t, http.MethodPost, adminBase+"/admin-api/v1/invitations", map[string]any{
		"email": "full-admin@admin-sec.test",
		"role":  auth.RoleAdmin,
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("invite full admin: %d %s", resp.StatusCode, body)
	}
	var fullAdminInv core.CreateInvitationResult
	_ = json.Unmarshal(body, &fullAdminInv)
	resp, body = phDoJSON(t, http.MethodPost, adminBase+"/admin-api/v1/invitations/accept", map[string]any{
		"token":       fullAdminInv.InviteToken,
		"password":    "FullAdmin#2026!",
		"displayName": "Full Admin",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("accept full admin: %d %s", resp.StatusCode, body)
	}
	var fullAdmin core.AuthResult
	_ = json.Unmarshal(body, &fullAdmin)

	resp, body = phDoJSON(t, http.MethodPatch, adminBase+"/admin-api/v1/users/"+fullAdmin.User.ID+"/profile", map[string]any{
		"displayName": "Hijacked Full Admin",
	}, scopedHdr)
	phAssertAPIError(t, resp, body, http.StatusForbidden, "post_type_not_allowed")

	// Owner creates an unrestricted key, a schema_admin key, and a posts-only drafter key.
	createKey := func(payload map[string]any) core.CreateAPIKeyResult {
		r, b := phDoJSON(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/api-keys", payload, ownerHdr)
		if r.StatusCode != http.StatusCreated {
			t.Fatalf("create key: %d %s", r.StatusCode, b)
		}
		var out core.CreateAPIKeyResult
		_ = json.Unmarshal(b, &out)
		return out
	}
	unrestrictedKey := createKey(map[string]any{
		"name":   "Unrestricted Key",
		"preset": auth.PresetAgentDrafter,
	})
	schemaAdminKey := createKey(map[string]any{
		"name":             "Schema Admin Key",
		"preset":           auth.PresetSchemaAdmin,
		"allowedPostTypes": map[string]string{"posts": "write"},
	})
	scopedPostsKey := createKey(map[string]any{
		"name":             "Posts Scoped Key",
		"preset":           auth.PresetAgentDrafter,
		"allowedPostTypes": map[string]string{"posts": "write"},
	})

	// Restricted Admin MUST be blocked from revoking unrestrictedKey and schemaAdminKey.
	resp, body = phDoJSON(t, http.MethodDelete, adminBase+"/admin-api/v1/sites/default/api-keys/"+unrestrictedKey.APIKey.ID, nil, scopedHdr)
	phAssertAPIError(t, resp, body, http.StatusForbidden, "post_type_not_allowed")

	resp, body = phDoJSON(t, http.MethodDelete, adminBase+"/admin-api/v1/sites/default/api-keys/"+schemaAdminKey.APIKey.ID, nil, scopedHdr)
	phAssertAPIError(t, resp, body, http.StatusForbidden, "post_type_not_allowed")

	// Restricted Admin CAN revoke a key strictly within its own scope without schema:write.
	resp, body = phDoJSON(t, http.MethodDelete, adminBase+"/admin-api/v1/sites/default/api-keys/"+scopedPostsKey.APIKey.ID, nil, scopedHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("restricted admin revoking own-scope key expected 200, got %d: %s", resp.StatusCode, body)
	}

	// 6. Logout revokes minted collaboration tickets immediately.
	resp, body = phDoJSON(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/post-types", map[string]any{
		"slug":         "posts",
		"singularName": "Post",
		"pluralName":   "Posts",
		"kind":         "collection",
		"fields": []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: "string", Required: true},
		},
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create posts: %d %s", resp.StatusCode, body)
	}
	resp, body = phDoJSON(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/collections/posts/entries", map[string]any{
		"data": map[string]any{"title": "Collab Post"},
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create collab post: %d %s", resp.StatusCode, body)
	}
	var collabEntry core.CreateEntryResult
	_ = json.Unmarshal(body, &collabEntry)

	resp, body = phDoJSON(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/collections/posts/entries/"+collabEntry.Entry.ID+"/collab-token", nil, scopedHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("mint collab ticket: %d %s", resp.StatusCode, body)
	}
	var ticketResp struct {
		Ticket string `json:"ticket"`
		WSPath string `json:"wsPath"`
	}
	if err := json.Unmarshal(body, &ticketResp); err != nil {
		t.Fatalf("unmarshal collab ticket: %v", err)
	}
	if err := engine.PeekCollabTicket(ticketResp.Ticket); err != nil {
		t.Fatalf("expected collab ticket valid before logout, got %v", err)
	}

	// Logout scopedAdmin -> MUST revoke the minted collab ticket immediately!
	resp, body = phDoJSON(t, http.MethodPost, adminBase+"/admin-api/v1/auth/logout", nil, scopedHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("logout expected 200, got %d: %s", resp.StatusCode, body)
	}
	if err := engine.PeekCollabTicket(ticketResp.Ticket); err == nil {
		t.Fatal("expected collab ticket to be revoked immediately on logout")
	}

	// Attempting to redeem the ticket on the collab WS endpoint MUST fail with 401 invalid_collab_ticket.
	resp, body = phDoJSON(t, http.MethodGet, adminBase+ticketResp.WSPath+"?ticket="+ticketResp.Ticket, nil, nil)
	phAssertAPIError(t, resp, body, http.StatusUnauthorized, "invalid_collab_ticket")
}

func TestDeliveryMedia304SkipsStorageGet(t *testing.T) {
	deliveryBase, _, _, engine := phSetupSplitAuthServer(t, func(cfg *config.Config) {
		cfg.DeliveryRequireAPIKey = false
	})

	spy := &phCountingStorage{inner: engine.MediaStorage()}
	engine.SetMediaStorage(spy)

	ctx := context.Background()
	sysActor := domain.Actor{Kind: domain.ActorKindSystem, ID: "test", Name: "Test"}
	uploaded, err := engine.UploadMedia(ctx, "default", sysActor, core.UploadMediaInput{
		Data:                phMakePNG(t),
		Filename:            "pixel.png",
		DeclaredContentType: "image/png",
	})
	if err != nil {
		t.Fatalf("upload media: %v", err)
	}

	mediaURL := deliveryBase + "/delivery/v1/media/" + uploaded.Asset.ID

	// 1. Unconditional GET streams bytes (1 storage Get call) and returns ETag.
	resp, body := phDoJSON(t, http.MethodGet, mediaURL, nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("first media GET expected 200, got %d: %s", resp.StatusCode, body)
	}
	etag := resp.Header.Get("ETag")
	if etag == "" {
		t.Fatal("expected ETag header on media GET")
	}
	if got := spy.getCalls.Load(); got != 1 {
		t.Fatalf("expected 1 storage Get call after first GET, got %d", got)
	}

	// 2. Conditional GET with matching If-None-Match MUST return 304 WITHOUT calling storage Get!
	resp, body = phDoJSON(t, http.MethodGet, mediaURL, nil, map[string]string{
		"If-None-Match": etag,
	})
	if resp.StatusCode != http.StatusNotModified {
		t.Fatalf("conditional media GET expected 304, got %d: %s", resp.StatusCode, body)
	}
	if len(body) != 0 {
		t.Fatalf("expected empty body on 304, got %d bytes", len(body))
	}
	if resp.Header.Get("ETag") != etag {
		t.Fatalf("expected ETag %q on 304, got %q", etag, resp.Header.Get("ETag"))
	}
	if got := spy.getCalls.Load(); got != 1 {
		t.Fatalf("expected storage Get NOT called on 304 (still 1), got %d", got)
	}

	// 3. Conditional GET with non-matching If-None-Match falls through to stream (2nd storage Get call).
	resp, _ = phDoJSON(t, http.MethodGet, mediaURL, nil, map[string]string{
		"If-None-Match": `"sha256:0000000000000000"`,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("mismatched If-None-Match expected 200, got %d", resp.StatusCode)
	}
	if got := spy.getCalls.Load(); got != 2 {
		t.Fatalf("expected 2 storage Get calls after mismatched If-None-Match, got %d", got)
	}
}

func TestRestrictedAdminVisibilityWebhooksAndAgentLLMsCache(t *testing.T) {
	_, agentBase, adminBase, engine := phSetupSplitAuthServer(t, func(cfg *config.Config) {
		cfg.DeliveryRequireAPIKey = false
	})
	owner := phSetupOwner(t, adminBase, "owner@security.test")
	ownerHdr := map[string]string{"Authorization": "Bearer " + owner.AccessToken}

	// Invite a post-type-restricted Admin (allowedPostTypes: ["posts"]).
	resp, body := phDoJSON(t, http.MethodPost, adminBase+"/admin-api/v1/invitations", map[string]any{
		"email":            "restricted@security.test",
		"role":             auth.RoleAdmin,
		"allowedPostTypes": []string{"posts"},
	}, ownerHdr)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("invite restricted admin: %d %s", resp.StatusCode, body)
	}
	var inv core.CreateInvitationResult
	_ = json.Unmarshal(body, &inv)

	resp, body = phDoJSON(t, http.MethodPost, adminBase+"/admin-api/v1/invitations/accept", map[string]any{
		"token":       inv.InviteToken,
		"password":    "RestrictedPass#2026!",
		"displayName": "Restricted Admin",
	}, nil)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("accept restricted admin invite: %d %s", resp.StatusCode, body)
	}
	var restrictedAdmin core.AuthResult
	_ = json.Unmarshal(body, &restrictedAdmin)
	restrictedHdr := map[string]string{"Authorization": "Bearer " + restrictedAdmin.AccessToken}

	// 1. Restricted Admin MUST be blocked from /visibility/preview/* and all /webhooks* routes.
	blockedReqs := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/admin-api/v1/sites/default/visibility/preview/llms-full.txt", nil},
		{http.MethodGet, "/admin-api/v1/sites/default/visibility/preview/sitemap.xml", nil},
		{http.MethodGet, "/admin-api/v1/sites/default/webhooks", nil},
		{http.MethodPost, "/admin-api/v1/sites/default/webhooks", map[string]any{"name": "Leak", "url": "https://hooks.example.com/in", "events": []string{"*"}}},
		{http.MethodGet, "/admin-api/v1/sites/default/webhooks/wh-1", nil},
		{http.MethodPatch, "/admin-api/v1/sites/default/webhooks/wh-1", map[string]any{"name": "Edited"}},
		{http.MethodDelete, "/admin-api/v1/sites/default/webhooks/wh-1", nil},
		{http.MethodGet, "/admin-api/v1/sites/default/webhooks/wh-1/deliveries", nil},
		{http.MethodPost, "/admin-api/v1/sites/default/webhooks/wh-1/deliveries/del-1/replay", nil},
	}
	for _, tc := range blockedReqs {
		r, b := phDoJSON(t, tc.method, adminBase+tc.path, tc.body, restrictedHdr)
		phAssertAPIError(t, r, b, http.StatusForbidden, "post_type_not_allowed")
	}

	// Unrestricted Owner CAN still preview visibility artifacts and list webhooks.
	resp, body = phDoJSON(t, http.MethodGet, adminBase+"/admin-api/v1/sites/default/visibility/preview/robots.txt", nil, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unrestricted owner visibility preview expected 200, got %d: %s", resp.StatusCode, body)
	}
	resp, body = phDoJSON(t, http.MethodGet, adminBase+"/admin-api/v1/sites/default/webhooks", nil, ownerHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unrestricted owner list webhooks expected 200, got %d: %s", resp.StatusCode, body)
	}

	// 2. Agent Plane GET /llms.txt emits ETag, Vary: Authorization, Cache-Control: private, no-store (when authed), and 304 Not Modified.
	resp, body = phDoJSON(t, http.MethodGet, agentBase+"/llms.txt", nil, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("public /llms.txt expected 200, got %d: %s", resp.StatusCode, body)
	}
	pubETag := resp.Header.Get("ETag")
	if pubETag == "" {
		t.Fatal("expected ETag on public /llms.txt")
	}
	if !strings.Contains(resp.Header.Get("Vary"), "Authorization") {
		t.Fatalf("expected Vary: Authorization on /llms.txt, got %q", resp.Header.Get("Vary"))
	}
	resp, body = phDoJSON(t, http.MethodGet, agentBase+"/llms.txt", nil, map[string]string{"If-None-Match": pubETag})
	if resp.StatusCode != http.StatusNotModified || len(body) != 0 {
		t.Fatalf("expected 304 Not Modified with empty body on /llms.txt, got %d len=%d", resp.StatusCode, len(body))
	}

	ctx := context.Background()
	sysActor := domain.Actor{Kind: domain.ActorKindSystem, ID: "test", Name: "Test"}
	scopedKey, err := engine.CreateAPIKey(ctx, "default", sysActor, core.CreateAPIKeyInput{
		Name:             "Scoped LLMs Key",
		Preset:           auth.PresetPublicRead,
		AllowedPostTypes: map[string]string{"posts": "read"},
	})
	if err != nil {
		t.Fatalf("create scoped key: %v", err)
	}
	keyHdr := map[string]string{"Authorization": "Bearer " + scopedKey.PlaintextKey}
	resp, body = phDoJSON(t, http.MethodGet, agentBase+"/llms.txt", nil, keyHdr)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated /llms.txt expected 200, got %d: %s", resp.StatusCode, body)
	}
	authETag := resp.Header.Get("ETag")
	if authETag == "" {
		t.Fatal("expected ETag on authenticated /llms.txt")
	}
	if !strings.Contains(resp.Header.Get("Vary"), "Authorization") {
		t.Fatalf("expected Vary: Authorization on authenticated /llms.txt, got %q", resp.Header.Get("Vary"))
	}
	if resp.Header.Get("Cache-Control") != "private, no-store" {
		t.Fatalf("expected Cache-Control: private, no-store on authenticated /llms.txt, got %q", resp.Header.Get("Cache-Control"))
	}
	resp, body = phDoJSON(t, http.MethodGet, agentBase+"/llms.txt", nil, map[string]string{
		"Authorization": "Bearer " + scopedKey.PlaintextKey,
		"If-None-Match": authETag,
	})
	if resp.StatusCode != http.StatusNotModified || len(body) != 0 {
		t.Fatalf("expected 304 on authenticated /llms.txt with matching ETag, got %d len=%d", resp.StatusCode, len(body))
	}
	if resp.Header.Get("Cache-Control") != "private, no-store" {
		t.Fatalf("expected Cache-Control: private, no-store preserved on 304, got %q", resp.Header.Get("Cache-Control"))
	}
}

func TestDefaultSiteSlugPreservationAndExplicitSiteResolution(t *testing.T) {
	ctx := context.Background()

	// 1. Changing OVERTCMS_DEFAULT_SITE_SLUG on restart MUST NOT create an orphan empty site.
	st, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	cfg1 := config.Default()
	cfg1.DefaultSiteSlug = "original-blog"
	eng1 := core.NewEngine(st, cfg1, nil)
	if _, s1, err := eng1.BootstrapDefaultSite(ctx); err != nil || s1.Slug != "original-blog" {
		t.Fatalf("initial bootstrap failed: site=%+v err=%v", s1, err)
	}
	_ = eng1.Close()

	// Restart with a different configured DefaultSiteSlug against the same DB.
	cfg2 := config.Default()
	cfg2.DefaultSiteSlug = "renamed-in-env"
	eng2 := core.NewEngine(st, cfg2, nil)
	t.Cleanup(func() { _ = eng2.Close() })
	_, s2, err := eng2.BootstrapDefaultSite(ctx)
	if err != nil {
		t.Fatalf("restart bootstrap failed: %v", err)
	}
	if s2.Slug != "original-blog" || eng2.DefaultSiteSlug() != "original-blog" {
		t.Fatalf("expected existing site original-blog preserved, got site=%q defaultSiteSlug=%q", s2.Slug, eng2.DefaultSiteSlug())
	}
	sites, err := eng2.ListSites(ctx)
	if err != nil || len(sites) != 1 {
		t.Fatalf("expected exactly 1 site (no orphan created), got %d err=%v", len(sites), err)
	}

	// 2. Explicit X-OvertCMS-Site / ?site= routing across Delivery, Agent, and MCP with strict API-key isolation.
	deliveryBase, agentBase, adminBase, engine := phSetupSplitAuthServer(t, func(cfg *config.Config) {
		cfg.DeliveryRequireAPIKey = false
	})
	_ = phSetupOwner(t, adminBase, "owner@multisite.test")

	org, err := engine.GetOrganization(ctx)
	if err != nil {
		t.Fatalf("get org: %v", err)
	}
	now := time.Now().UTC()
	otherSite := &domain.Site{
		ID:                domain.NewID(),
		OrganizationID:    org.ID,
		Slug:              "second-site",
		Name:              "Second Site",
		BaseURL:           "https://second.example.com",
		Timezone:          "UTC",
		DefaultLocale:     "en",
		Locales:           []string{"en"},
		Visibility:        domain.DefaultVisibilitySettings(),
		SchemaVersion:     1,
		SchemaFingerprint: core.InitialSchemaFingerprint(),
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if err := engine.Store().Sites().Create(ctx, otherSite); err != nil {
		t.Fatalf("create second-site: %v", err)
	}

	sysActor := domain.Actor{Kind: domain.ActorKindSystem, ID: "test", Name: "Test"}
	defaultKey, err := engine.CreateAPIKey(ctx, "default", sysActor, core.CreateAPIKeyInput{
		Name:   "Default Key",
		Preset: auth.PresetAgentDrafter,
	})
	if err != nil {
		t.Fatalf("create default key: %v", err)
	}
	secondKey, err := engine.CreateAPIKey(ctx, "second-site", sysActor, core.CreateAPIKeyInput{
		Name:   "Second Site Key",
		Preset: auth.PresetAgentDrafter,
	})
	if err != nil {
		t.Fatalf("create second-site key: %v", err)
	}

	// Delivery with ?site=second-site returns Second Site, while default returns Default Site.
	resp, body := phDoJSON(t, http.MethodGet, deliveryBase+"/delivery/v1/site?site=second-site", nil, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"slug":"second-site"`) {
		t.Fatalf("delivery ?site=second-site expected second-site, got %d: %s", resp.StatusCode, body)
	}
	resp, body = phDoJSON(t, http.MethodGet, deliveryBase+"/delivery/v1/site", nil, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"slug":"default"`) {
		t.Fatalf("delivery default expected default, got %d: %s", resp.StatusCode, body)
	}

	// Agent plane: secondKey without X-OvertCMS-Site is rejected (403 site_not_allowed),
	// WITH X-OvertCMS-Site: second-site succeeds, and defaultKey with X-OvertCMS-Site: second-site is rejected!
	resp, body = phDoJSON(t, http.MethodGet, agentBase+"/agent/v1/schema", nil, map[string]string{
		"Authorization": "Bearer " + secondKey.PlaintextKey,
	})
	phAssertAPIError(t, resp, body, http.StatusForbidden, "site_not_allowed")

	resp, body = phDoJSON(t, http.MethodGet, agentBase+"/agent/v1/schema", nil, map[string]string{
		"Authorization":   "Bearer " + secondKey.PlaintextKey,
		"X-OvertCMS-Site": "second-site",
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"slug":"second-site"`) {
		t.Fatalf("agent schema with X-OvertCMS-Site: second-site failed: %d %s", resp.StatusCode, body)
	}

	resp, body = phDoJSON(t, http.MethodGet, agentBase+"/agent/v1/schema", nil, map[string]string{
		"Authorization":   "Bearer " + defaultKey.PlaintextKey,
		"X-OvertCMS-Site": "second-site",
	})
	phAssertAPIError(t, resp, body, http.StatusForbidden, "site_not_allowed")

	// MCP with X-OvertCMS-Site: second-site resolves second-site cleanly!
	resp, body = phDoJSON(t, http.MethodPost, agentBase+"/mcp", map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params":  map[string]any{"name": "cms_get_context", "arguments": map[string]any{}},
	}, map[string]string{
		"Authorization":   "Bearer " + secondKey.PlaintextKey,
		"X-OvertCMS-Site": "second-site",
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `second-site`) {
		t.Fatalf("mcp cms_get_context with X-OvertCMS-Site: second-site failed: %d %s", resp.StatusCode, body)
	}
}

package server_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/httpx"
	"github.com/OvertCMS/overt-cms-core/internal/server"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
	"github.com/OvertCMS/overt-cms-core/internal/worker"
)

func TestFullEditorialAndDeliveryWorkflowE2E(t *testing.T) {
	ctx := context.Background()
	tmpDir := t.TempDir()

	// 1. Spin up mock Webhook receiver & CDN Surrogate-Key purge receiver.
	var (
		mu             sync.Mutex
		webhookEvents  []receivedWebhook
		cdnPurgeEvents []receivedCDNPurge
	)

	whReceiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		webhookEvents = append(webhookEvents, receivedWebhook{
			Event:      r.Header.Get("X-OvertCMS-Event"),
			Signature:  r.Header.Get("X-OvertCMS-Signature"),
			Timestamp:  r.Header.Get("X-OvertCMS-Timestamp"),
			DeliveryID: r.Header.Get("X-OvertCMS-Delivery-ID"),
			Body:       body,
		})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer whReceiver.Close()

	cdnSecret := "track-a-cdn-secret-1234567890"
	cdnReceiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var payload struct {
			EventType     string   `json:"eventType"`
			SurrogateKeys []string `json:"surrogateKeys"`
		}
		_ = json.Unmarshal(body, &payload)
		mu.Lock()
		cdnPurgeEvents = append(cdnPurgeEvents, receivedCDNPurge{
			EventType:     payload.EventType,
			SurrogateKeys: payload.SurrogateKeys,
			Signature:     r.Header.Get("X-OvertCMS-Signature"),
			Timestamp:     r.Header.Get("X-OvertCMS-Timestamp"),
			Body:          body,
		})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer cdnReceiver.Close()

	// 2. Boot OvertCMS Core across all 3 isolated HTTP planes + Worker with strict AuthRequired=true.
	dbPath := filepath.Join(tmpDir, "e2e_workflow.db")
	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}

	cfg := config.Default()
	cfg.SetupToken = "test-only-owner-setup-token-0123456789"
	cfg.DBDSN = dbPath
	cfg.MediaLocalDir = filepath.Join(tmpDir, "media")
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"
	cfg.AuthRequired = true
	cfg.CookieSecure = false
	cfg.Planes = []string{config.PlaneDelivery, config.PlaneAgent, config.PlaneAdmin, config.PlaneWorker}
	cfg.DeliveryBind = "127.0.0.1:0"
	cfg.AgentBind = "127.0.0.1:0"
	cfg.AdminBind = "127.0.0.1:0"
	cfg.CDNPurgeWebhookURL = cdnReceiver.URL
	cfg.CDNPurgeSecret = cdnSecret
	cfg.WebhookAllowPrivateIPs = true
	cfg.WorkerPollInterval = time.Hour // driven deterministically via srv.Worker().RunOnce(ctx)

	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	engine := core.NewEngine(st, cfg, logger)
	engine.SetClock(func() time.Time { return now })
	t.Cleanup(func() { _ = engine.Close() })

	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap default site: %v", err)
	}

	srv, err := server.New(engine, cfg, logger)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("start server: %v", err)
	}
	t.Cleanup(func() {
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	})

	deliveryBase := "http://" + srv.Addr("delivery")
	agentBase := "http://" + srv.Addr("agent")
	adminBase := "http://" + srv.Addr("admin")

	// 3. Admin Plane: Owner Setup + TOTP 2FA + Step-Up MFA.
	resp, body := doReq(t, http.MethodPost, adminBase+"/admin-api/v1/auth/setup", map[string]any{
		"setupToken":  "test-only-owner-setup-token-0123456789",
		"email":       "owner@overtcms.dev",
		"password":    "UltraSecureOwnerPass!2026",
		"displayName": "Chief Editor",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("owner setup failed: %d %s", resp.StatusCode, body)
	}
	var setupRes struct {
		AccessToken string `json:"accessToken"`
	}
	_ = json.Unmarshal(body, &setupRes)
	adminHeaders := map[string]string{"Authorization": "Bearer " + setupRes.AccessToken}

	// Enroll & confirm TOTP 2FA.
	resp, body = doReqWithHeaders(t, http.MethodPost, adminBase+"/admin-api/v1/auth/mfa/totp/enroll", nil, adminHeaders)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("totp enroll failed: %d %s", resp.StatusCode, body)
	}
	var enrollRes struct {
		Secret string `json:"secret"`
	}
	_ = json.Unmarshal(body, &enrollRes)

	totpCode1, err := auth.GenerateTOTPCode(enrollRes.Secret, now.Unix()/30)
	if err != nil {
		t.Fatalf("gen totp code 1: %v", err)
	}
	resp, body = doReqWithHeaders(t, http.MethodPost, adminBase+"/admin-api/v1/auth/mfa/totp/confirm", map[string]any{
		"code": totpCode1,
	}, adminHeaders)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("totp confirm failed: %d %s", resp.StatusCode, body)
	}

	// Advance 31s for fresh TOTP step and perform Step-Up MFA.
	now = now.Add(31 * time.Second)
	totpCode2, err := auth.GenerateTOTPCode(enrollRes.Secret, now.Unix()/30)
	if err != nil {
		t.Fatalf("gen totp code 2: %v", err)
	}
	resp, body = doReqWithHeaders(t, http.MethodPost, adminBase+"/admin-api/v1/auth/mfa/step-up", map[string]any{
		"totpCode": totpCode2,
	}, adminHeaders)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("step-up mfa failed: %d %s", resp.StatusCode, body)
	}
	var stepUpRes struct {
		AccessToken string `json:"accessToken"`
	}
	_ = json.Unmarshal(body, &stepUpRes)
	adminHeaders["Authorization"] = "Bearer " + stepUpRes.AccessToken

	// 4. Admin Plane: Site instruction, callout component, authors & posts post types, webhook, and agent_publisher API key.
	resp, body = doReqWithHeaders(t, http.MethodPatch, adminBase+"/admin-api/v1/sites/default", map[string]any{
		"name":        "OvertCMS Editorial",
		"baseUrl":     "https://editorial.overtcms.dev",
		"instruction": "Write factual, concise, well-structured technical articles.",
	}, adminHeaders)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("patch site failed: %d %s", resp.StatusCode, body)
	}

	resp, body = doReqWithHeaders(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/components", map[string]any{
		"slug":        "callout",
		"label":       "Callout",
		"instruction": "Highlight key takeaways inline in article bodies.",
		"fields": []map[string]any{
			{"key": "title", "label": "Title", "type": "string", "required": true},
			{"key": "text", "label": "Text", "type": "text", "required": true},
		},
	}, adminHeaders)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create callout component failed: %d %s", resp.StatusCode, body)
	}

	resp, body = doReqWithHeaders(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/post-types", map[string]any{
		"slug":         "authors",
		"singularName": "Author",
		"pluralName":   "Authors",
		"urlTemplate":  "/authors/{slug}",
		"displayField": "name",
		"instruction":  "Editorial authors and contributors.",
		"fields": []map[string]any{
			{"key": "name", "label": "Name", "type": "string", "required": true, "filterable": true, "sortable": true},
			{"key": "slug", "label": "Slug", "type": "slug", "required": true, "unique": true},
		},
	}, adminHeaders)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create authors post type failed: %d %s", resp.StatusCode, body)
	}

	resp, body = doReqWithHeaders(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/post-types", map[string]any{
		"slug":            "posts",
		"singularName":    "Post",
		"pluralName":      "Posts",
		"urlTemplate":     "/posts/{slug}",
		"displayField":    "title",
		"slugSourceField": "title",
		"instruction":     "Published newsroom articles.",
		"fields": []map[string]any{
			{"key": "title", "label": "Title", "type": "string", "required": true, "filterable": true, "sortable": true},
			{"key": "slug", "label": "Slug", "type": "slug", "required": true, "unique": true},
			{"key": "author", "label": "Author", "type": "reference", "required": true, "filterable": true, "constraints": map[string]any{"targets": []string{"authors"}}},
			{"key": "hero", "label": "Hero Image", "type": "image"},
			{"key": "body", "label": "Body", "type": "rich_html", "constraints": map[string]any{"allowedComponents": []string{"callout"}}},
		},
	}, adminHeaders)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create posts post type failed: %d %s", resp.StatusCode, body)
	}

	// Register Webhook via Admin Plane.
	resp, body = doReqWithHeaders(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/webhooks", map[string]any{
		"name":   "Frontend Revalidate",
		"url":    whReceiver.URL,
		"events": []string{domain.EventEntryPublished, domain.EventEntryUnpublished},
	}, adminHeaders)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create webhook failed: %d %s", resp.StatusCode, body)
	}
	var whCreateRes struct {
		Webhook       domain.Webhook `json:"webhook"`
		SigningSecret string         `json:"signingSecret"`
	}
	_ = json.Unmarshal(body, &whCreateRes)
	if !strings.HasPrefix(whCreateRes.SigningSecret, "whsec_") {
		t.Fatalf("expected whsec_ signing secret, got %q", whCreateRes.SigningSecret)
	}

	// Drain schema.updated outbox events from setup.
	srv.Worker().RunOnce(ctx)
	mu.Lock()
	webhookEvents = nil
	cdnPurgeEvents = nil
	mu.Unlock()

	// Issue agent_publisher API key via Admin Plane.
	resp, body = doReqWithHeaders(t, http.MethodPost, adminBase+"/admin-api/v1/sites/default/api-keys", map[string]any{
		"name":   "Autonomous Newsroom Agent",
		"preset": auth.PresetAgentPublisher,
	}, adminHeaders)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create agent_publisher api key failed: %d %s", resp.StatusCode, body)
	}
	var keyCreateRes struct {
		PlaintextKey string `json:"plaintextKey"`
	}
	_ = json.Unmarshal(body, &keyCreateRes)
	agentHeaders := map[string]string{"Authorization": "Bearer " + keyCreateRes.PlaintextKey}

	// 5. Agent Discovery: /.well-known/agent-cms.json, /llms.txt, /agent/v1/prompt.
	resp, body = doReq(t, http.MethodGet, agentBase+"/.well-known/agent-cms.json", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("discovery failed: %d %s", resp.StatusCode, body)
	}
	var disc map[string]any
	_ = json.Unmarshal(body, &disc)
	caps := disc["capabilities"].(map[string]any)
	eps := disc["endpoints"].(map[string]any)
	if caps["mcp"] != true || eps["llmsTxt"] != "/llms.txt" || eps["prompt"] != "/agent/v1/prompt" || eps["mcp"] != "/mcp" {
		t.Fatalf("unexpected discovery doc: %s", body)
	}

	// Unauthenticated /llms.txt returns the public projection without leaking private AI instructions.
	resp, body = doReq(t, http.MethodGet, agentBase+"/llms.txt", nil)
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("public /llms.txt failed: %d ct=%q body=%s", resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}
	if strings.Contains(string(body), "Write factual, concise") {
		t.Fatalf("unauthenticated /llms.txt leaked private AI instructions:\n%s", string(body))
	}

	// Authenticated /llms.txt returns the full schema and AI instructions for the Agent.
	resp, body = doReqWithHeaders(t, http.MethodGet, agentBase+"/llms.txt", nil, agentHeaders)
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("/llms.txt failed: %d ct=%q body=%s", resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}
	llmsText := string(body)
	for _, want := range []string{"OvertCMS Editorial", "Write factual, concise", "`posts`", "`authors`", "`callout`", "/mcp"} {
		if !strings.Contains(llmsText, want) {
			t.Fatalf("/llms.txt missing %q:\n%s", want, llmsText)
		}
	}
	if strings.Contains(llmsText, "whsec_") || strings.Contains(llmsText, "ocms_") {
		t.Fatalf("/llms.txt leaked secret!\n%s", llmsText)
	}

	resp, body = doReqWithHeaders(t, http.MethodGet, agentBase+"/agent/v1/prompt", nil, agentHeaders)
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/markdown") {
		t.Fatalf("/agent/v1/prompt markdown failed: %d ct=%q body=%s", resp.StatusCode, resp.Header.Get("Content-Type"), body)
	}
	promptMD := string(body)
	for _, want := range []string{"agent_publisher", "Manage Schema (Post Types & Components): **FORBIDDEN**", "Publish / Schedule / Unpublish / Archive Entries: **ALLOWED**", "<cms-block", "bodyPatches", "clearFields", "expectedVersion", "Idempotency-Key", "If-Schema-Fingerprint"} {
		if !strings.Contains(promptMD, want) {
			t.Fatalf("/agent/v1/prompt missing %q:\n%s", want, promptMD)
		}
	}

	resp, body = doReqWithHeaders(t, http.MethodGet, agentBase+"/agent/v1/prompt?format=json", nil, agentHeaders)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/agent/v1/prompt?format=json failed: %d %s", resp.StatusCode, body)
	}
	var promptJSON core.AgentPromptResult
	if err := json.Unmarshal(body, &promptJSON); err != nil || promptJSON.Prompt == "" || promptJSON.SchemaFingerprint == "" {
		t.Fatalf("unexpected prompt json: %+v err=%v", promptJSON, err)
	}

	// 6. Agent uses POST /mcp exclusively for the entire editorial workflow!
	mcpCall := func(method string, params any) map[string]any {
		t.Helper()
		payload := map[string]any{"jsonrpc": "2.0", "id": 1, "method": method}
		if params != nil {
			payload["params"] = params
		}
		r, b := doReqWithHeaders(t, http.MethodPost, agentBase+"/mcp", payload, agentHeaders)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("mcp %s failed: %d %s", method, r.StatusCode, b)
		}
		var out map[string]any
		if err := json.Unmarshal(b, &out); err != nil {
			t.Fatalf("unmarshal mcp %s: %v (%s)", method, err, b)
		}
		return out
	}

	mcpTool := func(name string, args map[string]any) (string, bool) {
		t.Helper()
		out := mcpCall("tools/call", map[string]any{"name": name, "arguments": args})
		res := out["result"].(map[string]any)
		isErr, _ := res["isError"].(bool)
		text := res["content"].([]any)[0].(map[string]any)["text"].(string)
		return text, isErr
	}

	// 6a. initialize & tools/list (proving cms_manage_schema is HIDDEN and BLOCKED for agent_publisher!)
	initOut := mcpCall("initialize", map[string]any{})
	if initOut["result"].(map[string]any)["protocolVersion"] != "2025-03-26" {
		t.Fatalf("unexpected mcp initialize: %+v", initOut)
	}
	listOut := mcpCall("tools/list", nil)
	tools := listOut["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 10 {
		t.Fatalf("expected 10 tools for agent_publisher (cms_manage_schema hidden), got %d", len(tools))
	}
	for _, tl := range tools {
		if tl.(map[string]any)["name"] == "cms_manage_schema" {
			t.Fatal("cms_manage_schema leaked in tools/list for agent_publisher")
		}
	}
	if _, isErr := mcpTool("cms_manage_schema", map[string]any{"action": "delete_post_type", "slug": "posts", "confirmBreakingChange": true}); !isErr {
		t.Fatal("expected cms_manage_schema call blocked for agent_publisher")
	}

	// 6b. cms_get_context & cms_get_post_type_schema
	ctxText, isErr := mcpTool("cms_get_context", map[string]any{})
	if isErr || !strings.Contains(ctxText, "OvertCMS Editorial") {
		t.Fatalf("cms_get_context failed: isErr=%v text=%s", isErr, ctxText)
	}
	schemaText, isErr := mcpTool("cms_get_post_type_schema", map[string]any{"postType": "posts"})
	if isErr || !strings.Contains(schemaText, "callout") {
		t.Fatalf("cms_get_post_type_schema failed: isErr=%v text=%s", isErr, schemaText)
	}

	// 6c. cms_create_entry (author) + cms_search_reference_options
	authorText, isErr := mcpTool("cms_create_entry", map[string]any{
		"postType": "authors",
		"status":   "published",
		"data":     map[string]any{"name": "Ada Lovelace", "slug": "ada-lovelace"},
	})
	if isErr {
		t.Fatalf("create author via mcp failed: %s", authorText)
	}
	var authorRes core.CreateEntryResult
	_ = json.Unmarshal([]byte(authorText), &authorRes)

	refText, isErr := mcpTool("cms_search_reference_options", map[string]any{
		"postType": "posts",
		"fieldKey": "author",
		"query":    "ada",
	})
	if isErr {
		t.Fatalf("search ref options via mcp failed: %s", refText)
	}
	var refRes core.SearchReferenceOptionsResult
	_ = json.Unmarshal([]byte(refText), &refRes)
	if len(refRes.Items) != 1 || refRes.Items[0].ID != authorRes.Entry.ID {
		t.Fatalf("unexpected ref search result: %+v", refRes)
	}

	// 6d. cms_upload_media (base64 PNG)
	pngBytes := makeTrackAPNG(t, 4, 4)
	mediaText, isErr := mcpTool("cms_upload_media", map[string]any{
		"dataBase64": base64.StdEncoding.EncodeToString(pngBytes),
		"filename":   "launch-hero.png",
		"alt":        "Launch banner",
	})
	if isErr {
		t.Fatalf("upload media via mcp failed: %s", mediaText)
	}
	var mediaRes core.UploadMediaResult
	_ = json.Unmarshal([]byte(mediaText), &mediaRes)

	// 6e. cms_create_entry (post with <cms-block type="callout"> + hero image + author ref)
	postText, isErr := mcpTool("cms_create_entry", map[string]any{
		"postType": "posts",
		"data": map[string]any{
			"title":  "Product Launch",
			"slug":   "track-a-launch",
			"author": authorRes.Entry.ID,
			"hero":   map[string]any{"assetId": mediaRes.Asset.ID, "alt": "Hero Banner"},
			"body":   `<p>OvertCMS Core is ready.</p><cms-block type="callout" data-props='{"title":"Pure Go","text":"Zero CGo and zero OFFSET."}'></cms-block>`,
		},
	})
	if isErr {
		t.Fatalf("create post via mcp failed: %s", postText)
	}
	var postRes core.CreateEntryResult
	_ = json.Unmarshal([]byte(postText), &postRes)

	// 6f. cms_update_entry using surgical bodyPatches
	patchText, isErr := mcpTool("cms_update_entry", map[string]any{
		"postType":        "posts",
		"idOrSlug":        postRes.Entry.ID,
		"expectedVersion": postRes.Entry.Version,
		"bodyPatches": map[string]any{
			"body": []map[string]any{
				{"op": "append_after", "anchorHtml": "<p>OvertCMS Core is ready.</p>", "insertHtml": "<p>Full MCP support included.</p>"},
			},
		},
	})
	if isErr {
		t.Fatalf("update post bodyPatches via mcp failed: %s", patchText)
	}
	var patchRes core.UpdateEntryResult
	_ = json.Unmarshal([]byte(patchText), &patchRes)
	if !patchRes.Changed || !strings.Contains(patchRes.Entry.DraftData["body"].(string), "Full MCP support included.") {
		t.Fatalf("bodyPatch did not apply cleanly: %+v", patchRes.Entry.DraftData)
	}

	// 6g. cms_batch_entries
	batchText, isErr := mcpTool("cms_batch_entries", map[string]any{
		"postType": "posts",
		"items": []map[string]any{
			{
				"op": "create",
				"data": map[string]any{
					"title":  "Batch Draft Post",
					"slug":   "batch-draft-post",
					"author": authorRes.Entry.ID,
					"body":   "<p>Created in batch.</p>",
				},
			},
		},
	})
	if isErr {
		t.Fatalf("cms_batch_entries failed: %s", batchText)
	}
	var batchRes core.BatchEntriesResult
	_ = json.Unmarshal([]byte(batchText), &batchRes)
	if len(batchRes.Results) != 1 || batchRes.Results[0].Error != nil || batchRes.Results[0].ID == "" {
		t.Fatalf("unexpected batch result: %+v", batchRes)
	}

	// 6h. cms_transition_entry (publish)
	pubText, isErr := mcpTool("cms_transition_entry", map[string]any{
		"postType":        "posts",
		"idOrSlug":        postRes.Entry.ID,
		"action":          "publish",
		"expectedVersion": patchRes.Entry.Version,
	})
	if isErr {
		t.Fatalf("publish via mcp failed: %s", pubText)
	}

	// 7. Worker RunOnce: verify HMAC webhook delivery & CDN Surrogate-Key purge!
	stats := srv.Worker().RunOnce(ctx)
	if stats.WebhooksDelivered < 1 || stats.CDNPurgesSent < 1 {
		t.Fatalf("expected webhook delivery and CDN purge on publish, got %+v", stats)
	}

	mu.Lock()
	whList := append([]receivedWebhook(nil), webhookEvents...)
	cdnList := append([]receivedCDNPurge(nil), cdnPurgeEvents...)
	mu.Unlock()

	foundPubWH := false
	for _, ev := range whList {
		if ev.Event == domain.EventEntryPublished && strings.Contains(string(ev.Body), "track-a-launch") {
			if !worker.VerifyWebhookSignature(whCreateRes.SigningSecret, ev.Timestamp, ev.Body, ev.Signature) {
				t.Fatalf("invalid webhook HMAC signature: %q (ts=%q)", ev.Signature, ev.Timestamp)
			}
			foundPubWH = true
		}
	}
	if !foundPubWH {
		t.Fatalf("expected entry.published HMAC webhook for track-a-launch, got %+v", whList)
	}

	foundPubCDN := false
	for _, ev := range cdnList {
		if ev.EventType == domain.EventEntryPublished {
			if !worker.VerifyWebhookSignature(cdnSecret, ev.Timestamp, ev.Body, ev.Signature) {
				t.Fatalf("invalid CDN purge HMAC signature: %q (ts=%q)", ev.Signature, ev.Timestamp)
			}
			joined := strings.Join(ev.SurrogateKeys, " ")
			if strings.Contains(joined, "site:default") && strings.Contains(joined, "type:posts") && strings.Contains(joined, "entry:"+postRes.Entry.ID) && strings.Contains(joined, "sitemap") {
				foundPubCDN = true
			}
		}
	}
	if !foundPubCDN {
		t.Fatalf("expected CDN purge with site/type/entry/sitemap tags, got %+v", cdnList)
	}

	// Verify Admin Plane webhook deliveries endpoint reflects delivered status.
	resp, body = doReqWithHeaders(t, http.MethodGet, adminBase+"/admin-api/v1/sites/default/webhooks/"+whCreateRes.Webhook.ID+"/deliveries", nil, adminHeaders)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"status":"delivered"`) {
		t.Fatalf("expected delivered webhook in admin deliveries API, got %d %s", resp.StatusCode, body)
	}

	// 8. Delivery Plane: L2 Cache MISS -> HIT, ETag/304, Surrogate-Key.
	postDeliveryURL := deliveryBase + "/delivery/v1/posts/track-a-launch"
	resp1, body1 := doReq(t, http.MethodGet, postDeliveryURL, nil)
	if resp1.StatusCode != http.StatusOK || resp1.Header.Get("X-OvertCMS-Cache") != "MISS" {
		t.Fatalf("expected 200 MISS, got %d cache=%q body=%s", resp1.StatusCode, resp1.Header.Get("X-OvertCMS-Cache"), body1)
	}
	etag := resp1.Header.Get("ETag")
	surrogate := resp1.Header.Get(httpx.HeaderSurrogateKey)
	if etag == "" || !strings.Contains(surrogate, "entry:"+postRes.Entry.ID) {
		t.Fatalf("missing ETag (%q) or Surrogate-Key (%q)", etag, surrogate)
	}

	resp2, _ := doReq(t, http.MethodGet, postDeliveryURL, nil)
	if resp2.StatusCode != http.StatusOK || resp2.Header.Get("X-OvertCMS-Cache") != "HIT" {
		t.Fatalf("expected 200 HIT on second Delivery request, got %d cache=%q", resp2.StatusCode, resp2.Header.Get("X-OvertCMS-Cache"))
	}

	resp3, _ := doReqWithHeaders(t, http.MethodGet, postDeliveryURL, nil, map[string]string{"If-None-Match": etag})
	if resp3.StatusCode != http.StatusNotModified {
		t.Fatalf("expected 304 Not Modified on matching ETag, got %d", resp3.StatusCode)
	}

	// 9. Scheduler E2E: scheduled_at auto-publish & unpublish_at auto-unpublish + Delivery Cache invalidation!
	schedAt := now.Add(5 * time.Minute)
	unpubAt := now.Add(15 * time.Minute)
	schedText, isErr := mcpTool("cms_create_entry", map[string]any{
		"postType":    "posts",
		"status":      "scheduled",
		"scheduledAt": schedAt.Format(time.RFC3339),
		"unpublishAt": unpubAt.Format(time.RFC3339),
		"data": map[string]any{
			"title":  "Timed Announcement",
			"slug":   "timed-announcement",
			"author": authorRes.Entry.ID,
			"body":   "<p>Available only during the launch window.</p>",
		},
	})
	if isErr {
		t.Fatalf("create scheduled post via mcp failed: %s", schedText)
	}

	// Not live yet on Delivery Plane.
	rBefore, _ := doReq(t, http.MethodGet, deliveryBase+"/delivery/v1/posts/timed-announcement", nil)
	if rBefore.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 before scheduled_at, got %d", rBefore.StatusCode)
	}

	// Advance clock past scheduled_at -> Worker auto-publishes -> live on Delivery Plane & cached (MISS then HIT)!
	now = now.Add(6 * time.Minute)
	schedStats := srv.Worker().RunOnce(ctx)
	if schedStats.ScheduledPublished != 1 {
		t.Fatalf("expected 1 auto-published entry, got %+v", schedStats)
	}
	rLive1, _ := doReq(t, http.MethodGet, deliveryBase+"/delivery/v1/posts/timed-announcement", nil)
	rLive2, _ := doReq(t, http.MethodGet, deliveryBase+"/delivery/v1/posts/timed-announcement", nil)
	if rLive1.StatusCode != http.StatusOK || rLive2.Header.Get("X-OvertCMS-Cache") != "HIT" {
		t.Fatalf("expected live scheduled entry cached (MISS then HIT), got %d / %s", rLive1.StatusCode, rLive2.Header.Get("X-OvertCMS-Cache"))
	}

	// Advance clock past unpublish_at -> Worker auto-unpublishes & invalidates Delivery Cache!
	now = now.Add(14 * time.Minute)
	unpubStats := srv.Worker().RunOnce(ctx)
	if unpubStats.ScheduledUnpublished != 1 {
		t.Fatalf("expected 1 auto-unpublished entry, got %+v", unpubStats)
	}
	rAfterUnpub, _ := doReq(t, http.MethodGet, deliveryBase+"/delivery/v1/posts/timed-announcement", nil)
	if rAfterUnpub.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after auto-unpublish cache invalidation, got %d", rAfterUnpub.StatusCode)
	}

	// 10. Portable Export/Import NDJSON round-trip (dryRun=true then real import into fresh DB).
	var archiveBuf bytes.Buffer
	exportSummary, err := engine.ExportSiteNDJSON(ctx, "default", &archiveBuf)
	if err != nil {
		t.Fatalf("export NDJSON failed: %v", err)
	}
	if exportSummary.Components != 1 || exportSummary.PostTypes != 2 || exportSummary.Entries < 3 || exportSummary.Media < 1 {
		t.Fatalf("unexpected export summary: %+v", exportSummary)
	}
	archiveText := archiveBuf.String()
	for _, secretLeak := range []string{"whsec_", "ocms_", "$argon2id$", enrollRes.Secret} {
		if strings.Contains(archiveText, secretLeak) {
			t.Fatalf("SECURITY VIOLATION: NDJSON export leaked secret %q", secretLeak)
		}
	}

	freshDB := filepath.Join(tmpDir, "fresh_import.db")
	freshStore, err := sqlite.Open(ctx, freshDB)
	if err != nil {
		t.Fatalf("open fresh sqlite: %v", err)
	}
	t.Cleanup(func() { _ = freshStore.Close() })
	if err := freshStore.Migrate(ctx); err != nil {
		t.Fatalf("migrate fresh sqlite: %v", err)
	}
	freshCfg := config.Default()
	freshCfg.DBDSN = freshDB
	freshCfg.MediaLocalDir = filepath.Join(tmpDir, "fresh_media")
	freshCfg.SecretKey = "fedcba9876543210fedcba9876543210"
	freshEngine := core.NewEngine(freshStore, freshCfg, logger)
	t.Cleanup(func() { _ = freshEngine.Close() })
	if _, _, err := freshEngine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap fresh site: %v", err)
	}

	// Dry-run import must validate everything and perform ZERO writes!
	drySummary, err := freshEngine.ImportSiteNDJSON(ctx, "default", bytes.NewReader(archiveBuf.Bytes()), true)
	if err != nil {
		t.Fatalf("dry-run import failed: %v", err)
	}
	if !drySummary.DryRun || len(drySummary.Errors) != 0 || drySummary.PostTypes != 2 || drySummary.Entries != exportSummary.Entries {
		t.Fatalf("unexpected dry-run summary: %+v", drySummary)
	}
	freshPTsBefore, _ := freshEngine.ListPostTypes(ctx, "default")
	if len(freshPTsBefore) != 0 {
		t.Fatalf("dry-run import wrote to DB! expected 0 post types, got %d", len(freshPTsBefore))
	}

	// Real import succeeds and restores full schema + entries!
	realSummary, err := freshEngine.ImportSiteNDJSON(ctx, "default", bytes.NewReader(archiveBuf.Bytes()), false)
	if err != nil {
		t.Fatalf("real import failed: %v", err)
	}
	if realSummary.DryRun || realSummary.PostTypes != 2 || realSummary.Components != 1 || realSummary.Entries != exportSummary.Entries {
		t.Fatalf("unexpected real import summary: %+v", realSummary)
	}
	importedPost, err := freshEngine.GetEntry(ctx, "default", "posts", "track-a-launch", "")
	if err != nil || importedPost.Status != domain.EntryStatusPublished {
		t.Fatalf("expected imported published post track-a-launch, got %+v err=%v", importedPost, err)
	}
}

type receivedWebhook struct {
	Event      string
	Signature  string
	Timestamp  string
	DeliveryID string
	Body       []byte
}

type receivedCDNPurge struct {
	EventType     string
	SurrogateKeys []string
	Signature     string
	Timestamp     string
	Body          []byte
}

func makeTrackAPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, color.RGBA{R: 40, G: 120, B: 220, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

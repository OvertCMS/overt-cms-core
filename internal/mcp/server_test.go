package mcp_test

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
	"testing"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/mcp"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func newTestEngine(t *testing.T) *core.Engine {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	st, err := sqlite.Open(ctx, filepath.Join(tmp, "mcp.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	cfg := config.Default()
	cfg.DBDSN = filepath.Join(tmp, "mcp.db")
	cfg.MediaLocalDir = filepath.Join(tmp, "media")
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	engine := core.NewEngine(st, cfg, logger)
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap default site: %v", err)
	}
	return engine
}

func makeTinyPNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 2, 2))
	img.Set(0, 0, color.RGBA{R: 10, G: 20, B: 30, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func rpcCall(t *testing.T, srv *mcp.Server, method string, params any) (int, map[string]any) {
	t.Helper()
	payload := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  method,
	}
	if params != nil {
		payload["params"] = params
	}
	raw, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	var out map[string]any
	if len(rec.Body.Bytes()) > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("unmarshal rpc response: %v (body=%s)", err, rec.Body.String())
		}
	}
	return rec.Code, out
}

func TestMCPProtocolSchemaAdminSecurityAndTools(t *testing.T) {
	ctx := context.Background()
	engine := newTestEngine(t)
	adminActor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	// Create two API keys: agent_publisher (no schema:write) and schema_admin (has schema:write).
	pubKeyRes, err := engine.CreateAPIKey(ctx, "default", adminActor, core.CreateAPIKeyInput{
		Name:   "Publisher Agent",
		Preset: auth.PresetAgentPublisher,
	})
	if err != nil {
		t.Fatalf("create publisher key: %v", err)
	}
	schemaKeyRes, err := engine.CreateAPIKey(ctx, "default", adminActor, core.CreateAPIKeyInput{
		Name:   "Schema Admin Agent",
		Preset: auth.PresetSchemaAdmin,
	})
	if err != nil {
		t.Fatalf("create schema admin key: %v", err)
	}

	pubSrv := mcp.NewServer(engine, func(*http.Request) *domain.APIKey { return pubKeyRes.APIKey })
	schemaSrv := mcp.NewServer(engine, func(*http.Request) *domain.APIKey { return schemaKeyRes.APIKey })

	// 1. Initialize & notifications/initialized & ping
	code, resp := rpcCall(t, pubSrv, "initialize", map[string]any{})
	if code != http.StatusOK {
		t.Fatalf("initialize status=%d", code)
	}
	resMap := resp["result"].(map[string]any)
	if resMap["protocolVersion"] != mcp.ProtocolVersion {
		t.Fatalf("unexpected protocolVersion: %v", resMap["protocolVersion"])
	}

	notifReq := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader([]byte(`{"jsonrpc":"2.0","method":"notifications/initialized"}`)))
	notifReq.Header.Set("Content-Type", "application/json")
	notifRec := httptest.NewRecorder()
	pubSrv.ServeHTTP(notifRec, notifReq)
	if notifRec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for notifications/initialized, got %d", notifRec.Code)
	}

	if code, _ := rpcCall(t, pubSrv, "ping", nil); code != http.StatusOK {
		t.Fatalf("expected 200 on ping, got %d", code)
	}

	// 2. CRITICAL SECURITY: cms_manage_schema and site/visibility/redirects tools MUST be HIDDEN for agent_publisher (10 tools) and VISIBLE for schema_admin (14 tools)!
	_, pubListResp := rpcCall(t, pubSrv, "tools/list", nil)
	pubTools := pubListResp["result"].(map[string]any)["tools"].([]any)
	if len(pubTools) != 10 {
		t.Fatalf("expected 10 tools for agent_publisher (schema & site admin tools hidden), got %d", len(pubTools))
	}
	for _, rawTool := range pubTools {
		toolName := rawTool.(map[string]any)["name"]
		if toolName == "cms_manage_schema" || toolName == "cms_manage_site" || toolName == "cms_manage_visibility" || toolName == "cms_manage_redirects" {
			t.Fatalf("SECURITY VIOLATION: %v was exposed to agent_publisher!", toolName)
		}
	}

	_, schemaListResp := rpcCall(t, schemaSrv, "tools/list", nil)
	schemaTools := schemaListResp["result"].(map[string]any)["tools"].([]any)
	if len(schemaTools) != 14 {
		t.Fatalf("expected 14 tools for schema_admin, got %d", len(schemaTools))
	}

	// 3. CRITICAL SECURITY: Direct tools/call to cms_manage_schema by agent_publisher MUST be REJECTED!
	_, deniedResp := rpcCall(t, pubSrv, "tools/call", map[string]any{
		"name": "cms_manage_schema",
		"arguments": map[string]any{
			"action":       "create_post_type",
			"slug":         "rogue",
			"singularName": "Rogue",
			"pluralName":   "Rogues",
		},
	})
	deniedRes := deniedResp["result"].(map[string]any)
	if deniedRes["isError"] != true {
		t.Fatalf("expected isError:true when agent_publisher calls cms_manage_schema, got %+v", deniedRes)
	}

	// 4. Schema Admin creates post type "posts" via cms_manage_schema.
	_, createPTResp := rpcCall(t, schemaSrv, "tools/call", map[string]any{
		"name": "cms_manage_schema",
		"arguments": map[string]any{
			"action":       "create_post_type",
			"slug":         "posts",
			"singularName": "Post",
			"pluralName":   "Posts",
			"fields": []map[string]any{
				{"key": "title", "label": "Title", "type": "string", "required": true},
				{"key": "slug", "label": "Slug", "type": "slug", "required": true, "unique": true},
				{"key": "body", "label": "Body", "type": "rich_html"},
			},
		},
	})
	if createPTResp["result"].(map[string]any)["isError"] == true {
		t.Fatalf("schema_admin create_post_type failed: %+v", createPTResp)
	}

	// 5. Publisher uploads base64 PNG via cms_upload_media.
	pngB64 := base64.StdEncoding.EncodeToString(makeTinyPNG(t))
	_, mediaResp := rpcCall(t, pubSrv, "tools/call", map[string]any{
		"name": "cms_upload_media",
		"arguments": map[string]any{
			"dataBase64": pngB64,
			"filename":   "hero.png",
			"alt":        "Hero image",
		},
	})
	if mediaResp["result"].(map[string]any)["isError"] == true {
		t.Fatalf("cms_upload_media failed: %+v", mediaResp)
	}

	// 6. Publisher creates, updates, publishes entry via MCP.
	_, createResp := rpcCall(t, pubSrv, "tools/call", map[string]any{
		"name": "cms_create_entry",
		"arguments": map[string]any{
			"postType": "posts",
			"data": map[string]any{
				"title": "MCP Post",
				"slug":  "mcp-post",
				"body":  "<p>Hello from MCP</p>",
			},
		},
	})
	createRes := createResp["result"].(map[string]any)
	if createRes["isError"] == true {
		t.Fatalf("cms_create_entry failed: %+v", createRes)
	}
	var created core.CreateEntryResult
	_ = json.Unmarshal([]byte(createRes["content"].([]any)[0].(map[string]any)["text"].(string)), &created)
	if created.Entry == nil || created.Entry.Slug != "mcp-post" {
		t.Fatalf("unexpected created entry: %+v", created)
	}

	// 7. Kill switch (agent_writes_paused) MUST block MCP writes immediately!
	if _, err := engine.SetAgentWritesPaused(ctx, "default", adminActor, true); err != nil {
		t.Fatalf("pause writes: %v", err)
	}
	_, pausedResp := rpcCall(t, pubSrv, "tools/call", map[string]any{
		"name": "cms_transition_entry",
		"arguments": map[string]any{
			"postType":        "posts",
			"idOrSlug":        created.Entry.ID,
			"action":          "publish",
			"expectedVersion": created.Entry.Version,
		},
	})
	if pausedResp["result"].(map[string]any)["isError"] != true {
		t.Fatalf("expected MCP write blocked while agent_writes_paused=true: %+v", pausedResp)
	}
}

func TestMCPContractsAndIdempotency(t *testing.T) {
	ctx := context.Background()
	engine := newTestEngine(t)
	adminActor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}
	locales := []string{"en", "fr"}
	if _, err := engine.UpdateSite(ctx, "default", core.UpdateSiteInput{Locales: &locales}); err != nil {
		t.Fatalf("update locales: %v", err)
	}

	// Setup components and post types for scoping, drift, and idempotency tests.
	if _, err := engine.CreateComponent(ctx, "default", core.CreateComponentInput{
		Slug:   "public_callout",
		Label:  "Public Callout",
		Fields: []schema.FieldDefinition{{Key: "msg", Label: "Msg", Type: schema.FieldTypeString}},
	}); err != nil {
		t.Fatalf("create public_callout: %v", err)
	}
	if _, err := engine.CreateComponent(ctx, "default", core.CreateComponentInput{
		Slug:   "private_block",
		Label:  "Private Block",
		Fields: []schema.FieldDefinition{{Key: "secret", Label: "Secret", Type: schema.FieldTypeString}},
	}); err != nil {
		t.Fatalf("create private_block: %v", err)
	}
	postsPT, err := engine.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "posts",
		SingularName: "Post",
		PluralName:   "Posts",
		Capabilities: &schema.PostTypeCapabilities{Draft: true, Publish: true, Schedule: true, Delete: true, Localize: true},
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true, Constraints: schema.FieldConstraints{MaxLength: schema.IntPtr(100)}},
			{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{AllowedComponents: []string{"public_callout"}}},
		},
	})
	if err != nil {
		t.Fatalf("create posts: %v", err)
	}
	if _, err := engine.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "internal",
		SingularName: "Internal",
		PluralName:   "Internals",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "blk", Label: "Blk", Type: schema.FieldTypeObject, Constraints: schema.FieldConstraints{ComponentRef: "private_block"}},
		},
	}); err != nil {
		t.Fatalf("create internal: %v", err)
	}

	pubKeyRes, err := engine.CreateAPIKey(ctx, "default", adminActor, core.CreateAPIKeyInput{
		Name:               "Publisher",
		Preset:             auth.PresetAgentPublisher,
		DailyMediaBytesCap: 500,
	})
	if err != nil {
		t.Fatalf("create pub key: %v", err)
	}
	drafterKeyRes, err := engine.CreateAPIKey(ctx, "default", adminActor, core.CreateAPIKeyInput{
		Name:             "Restricted Drafter",
		Preset:           auth.PresetAgentDrafter,
		AllowedPostTypes: map[string]string{"posts": "write"},
	})
	if err != nil {
		t.Fatalf("create drafter key: %v", err)
	}
	schemaKeyRes, err := engine.CreateAPIKey(ctx, "default", adminActor, core.CreateAPIKeyInput{
		Name:   "Schema Admin",
		Preset: auth.PresetSchemaAdmin,
	})
	if err != nil {
		t.Fatalf("create schema key: %v", err)
	}

	pubSrv := mcp.NewServer(engine, func(*http.Request) *domain.APIKey { return pubKeyRes.APIKey })
	drafterSrv := mcp.NewServer(engine, func(*http.Request) *domain.APIKey { return drafterKeyRes.APIKey })
	schemaSrv := mcp.NewServer(engine, func(*http.Request) *domain.APIKey { return schemaKeyRes.APIKey })

	// 1. Strict Content-Type: non-JSON and missing Content-Type MUST return HTTP 415 unsupported_media_type (applied: false).
	for _, ct := range []string{"", "text/plain", "application/x-www-form-urlencoded"} {
		req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)))
		if ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		rec := httptest.NewRecorder()
		pubSrv.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("ct=%q: expected HTTP 415, got %d (%s)", ct, rec.Code, rec.Body.String())
		}
		var env domain.ErrorEnvelope
		if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil || env.Error == nil {
			t.Fatalf("ct=%q: invalid error envelope: %s", ct, rec.Body.String())
		}
		if env.Error.Code != "unsupported_media_type" || env.Error.Applied {
			t.Fatalf("ct=%q: expected unsupported_media_type (applied:false), got %+v", ct, env.Error)
		}
	}

	// 2. Verify tools/list advertises locale and ifSchemaFingerprint parameters.
	_, listResp := rpcCall(t, schemaSrv, "tools/list", nil)
	toolProps := make(map[string]map[string]any)
	for _, rawTool := range listResp["result"].(map[string]any)["tools"].([]any) {
		tm := rawTool.(map[string]any)
		schemaObj := tm["inputSchema"].(map[string]any)
		toolProps[tm["name"].(string)] = schemaObj["properties"].(map[string]any)
	}
	if _, ok := toolProps["cms_update_entry"]["locale"]; !ok {
		t.Fatal("cms_update_entry inputSchema missing locale")
	}
	if _, ok := toolProps["cms_transition_entry"]["locale"]; !ok {
		t.Fatal("cms_transition_entry inputSchema missing locale")
	}
	if _, ok := toolProps["cms_transition_entry"]["ifSchemaFingerprint"]; !ok {
		t.Fatal("cms_transition_entry inputSchema missing ifSchemaFingerprint")
	}
	if _, ok := toolProps["cms_batch_entries"]["ifSchemaFingerprint"]; !ok {
		t.Fatal("cms_batch_entries inputSchema missing ifSchemaFingerprint")
	}
	if _, ok := toolProps["cms_manage_schema"]["ifSchemaFingerprint"]; !ok {
		t.Fatal("cms_manage_schema inputSchema missing ifSchemaFingerprint")
	}

	// 3. cms_get_context MUST filter components to accessible post types for restricted API keys.
	_, ctxResp := rpcCall(t, drafterSrv, "tools/call", map[string]any{
		"name":      "cms_get_context",
		"arguments": map[string]any{},
	})
	ctxText := ctxResp["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(ctxText, "public_callout") {
		t.Fatalf("expected cms_get_context to contain public_callout: %s", ctxText)
	}
	if strings.Contains(ctxText, "private_block") || strings.Contains(ctxText, `"internal"`) {
		t.Fatalf("SECURITY LEAK: cms_get_context exposed private_block or internal post type: %s", ctxText)
	}

	// 4. cms_update_entry idempotency retry after slug rename AND breaking schema drift MUST replay cached 200!
	enCreated, err := engine.CreateEntry(ctx, "default", "posts", adminActor, core.CreateEntryInput{
		Locale: "en",
		Slug:   "orig-slug",
		Data:   map[string]any{"title": "Original"},
	})
	if err != nil {
		t.Fatalf("create en entry: %v", err)
	}
	frCreated, err := engine.CreateEntry(ctx, "default", "posts", adminActor, core.CreateEntryInput{
		Locale: "fr",
		Slug:   "shared-slug",
		Data:   map[string]any{"title": "Titre FR"},
	})
	if err != nil {
		t.Fatalf("create fr entry: %v", err)
	}
	if _, err := engine.CreateEntry(ctx, "default", "posts", adminActor, core.CreateEntryInput{
		Locale: "en",
		Slug:   "shared-slug",
		Data:   map[string]any{"title": "Title EN"},
	}); err != nil {
		t.Fatalf("create en shared-slug: %v", err)
	}

	updateArgs := map[string]any{
		"postType":            "posts",
		"idOrSlug":            "orig-slug",
		"slug":                "renamed-slug",
		"expectedVersion":     enCreated.Entry.Version,
		"data":                map[string]any{"title": "Renamed"},
		"idempotencyKey":      "mcp-upd-rename-1",
		"ifSchemaFingerprint": postsPT.SchemaFingerprint,
	}
	_, updResp1 := rpcCall(t, pubSrv, "tools/call", map[string]any{
		"name":      "cms_update_entry",
		"arguments": updateArgs,
	})
	if updResp1["result"].(map[string]any)["isError"] == true {
		t.Fatalf("first cms_update_entry failed: %+v", updResp1)
	}
	firstUpdText := updResp1["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)

	// Introduce breaking schema drift on posts (tighten maxLength 100 -> 50).
	tightFields := []schema.FieldDefinition{
		{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true, Constraints: schema.FieldConstraints{MaxLength: schema.IntPtr(50)}},
		{Key: "body", Label: "Body", Type: schema.FieldTypeRichHTML, Constraints: schema.FieldConstraints{AllowedComponents: []string{"public_callout"}}},
	}
	if _, _, err := engine.UpdatePostType(ctx, "default", "posts", core.UpdatePostTypeInput{
		Fields:                &tightFields,
		ConfirmBreakingChange: true,
	}); err != nil {
		t.Fatalf("breaking update posts: %v", err)
	}

	// Retry the EXACT same cms_update_entry with old slug & old fingerprint -> must replay cached 200!
	_, updResp2 := rpcCall(t, pubSrv, "tools/call", map[string]any{
		"name":      "cms_update_entry",
		"arguments": updateArgs,
	})
	if updResp2["result"].(map[string]any)["isError"] == true {
		t.Fatalf("idempotent retry of cms_update_entry failed after slug rename + schema drift: %+v", updResp2)
	}
	secondUpdText := updResp2["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if secondUpdText != firstUpdText {
		t.Fatalf("expected identical idempotent replay payload, got:\n1=%s\n2=%s", firstUpdText, secondUpdText)
	}

	// 5. cms_transition_entry: stale fingerprint rejected, schedule missing scheduledAt -> missing_scheduled_at, locale="fr" targets FR.
	_, staleTrans := rpcCall(t, pubSrv, "tools/call", map[string]any{
		"name": "cms_transition_entry",
		"arguments": map[string]any{
			"postType":            "posts",
			"idOrSlug":            "shared-slug",
			"locale":              "fr",
			"action":              "publish",
			"expectedVersion":     frCreated.Entry.Version,
			"ifSchemaFingerprint": postsPT.SchemaFingerprint, // stale after breaking change
		},
	})
	staleText := staleTrans["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if staleTrans["result"].(map[string]any)["isError"] != true || !strings.Contains(staleText, "schema_drift_detected") {
		t.Fatalf("expected schema_drift_detected on cms_transition_entry, got %s", staleText)
	}

	_, missingSched := rpcCall(t, pubSrv, "tools/call", map[string]any{
		"name": "cms_transition_entry",
		"arguments": map[string]any{
			"postType":        "posts",
			"idOrSlug":        "shared-slug",
			"locale":          "fr",
			"action":          "schedule",
			"expectedVersion": frCreated.Entry.Version,
		},
	})
	missingSchedText := missingSched["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if missingSched["result"].(map[string]any)["isError"] != true || !strings.Contains(missingSchedText, "missing_scheduled_at") {
		t.Fatalf("expected missing_scheduled_at, got %s", missingSchedText)
	}

	_, frPubResp := rpcCall(t, pubSrv, "tools/call", map[string]any{
		"name": "cms_transition_entry",
		"arguments": map[string]any{
			"postType":        "posts",
			"idOrSlug":        "shared-slug",
			"locale":          "fr",
			"action":          "publish",
			"expectedVersion": frCreated.Entry.Version,
		},
	})
	if frPubResp["result"].(map[string]any)["isError"] == true {
		t.Fatalf("fr publish failed: %+v", frPubResp)
	}
	frAfter, err := engine.GetEntry(ctx, "default", "posts", frCreated.Entry.ID, "fr")
	if err != nil || frAfter.Status != domain.EntryStatusPublished {
		t.Fatalf("expected FR entry published, got status=%v err=%v", frAfter, err)
	}

	// 6. cms_batch_entries: drafter upfront scope check blocks create+scheduledAt before item #0 commits.
	future := time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339)
	_, batchDeny := rpcCall(t, drafterSrv, "tools/call", map[string]any{
		"name": "cms_batch_entries",
		"arguments": map[string]any{
			"postType": "posts",
			"items": []map[string]any{
				{"op": "create", "slug": "mcp-batch-never", "data": map[string]any{"title": "Zero"}},
				{"op": "create", "slug": "mcp-batch-sched", "scheduledAt": future, "data": map[string]any{"title": "One"}},
			},
		},
	})
	batchDenyText := batchDeny["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if batchDeny["result"].(map[string]any)["isError"] != true || !strings.Contains(batchDenyText, "insufficient_scope") {
		t.Fatalf("expected insufficient_scope on drafter batch with scheduledAt, got %s", batchDenyText)
	}
	if _, err := engine.GetEntry(ctx, "default", "posts", "mcp-batch-never", "en"); err == nil {
		t.Fatal("batch item #0 committed despite upfront scope rejection")
	}

	// 7. cms_upload_media: rejected/oversized base64 upload MUST NOT burn DailyMediaBytesCap!
	badPayload := bytes.Repeat([]byte("A"), 400) // not a valid image/media magic header -> rejected by UploadMedia
	_, badUpload := rpcCall(t, pubSrv, "tools/call", map[string]any{
		"name": "cms_upload_media",
		"arguments": map[string]any{
			"dataBase64": base64.StdEncoding.EncodeToString(badPayload),
			"filename":   "bad.bin",
		},
	})
	if badUpload["result"].(map[string]any)["isError"] != true {
		t.Fatalf("expected invalid media upload to fail, got %+v", badUpload)
	}
	// Repeat twice (2 * 400 = 800 > 500 cap); a valid tiny PNG (< 200 bytes) must STILL succeed!
	_, _ = rpcCall(t, pubSrv, "tools/call", map[string]any{
		"name": "cms_upload_media",
		"arguments": map[string]any{
			"dataBase64": base64.StdEncoding.EncodeToString(badPayload),
			"filename":   "bad2.bin",
		},
	})
	pngB64 := base64.StdEncoding.EncodeToString(makeTinyPNG(t))
	_, goodUpload := rpcCall(t, pubSrv, "tools/call", map[string]any{
		"name": "cms_upload_media",
		"arguments": map[string]any{
			"dataBase64": pngB64,
			"filename":   "ok.png",
			"alt":        "OK PNG",
		},
	})
	if goodUpload["result"].(map[string]any)["isError"] == true {
		t.Fatalf("valid PNG failed — rejected uploads improperly burned daily media quota: %+v", goodUpload)
	}
}

func TestMCPComponentWriteScopeRequiresWildcardWrite(t *testing.T) {
	ctx := context.Background()
	engine := newTestEngine(t)
	adminActor := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	if _, err := engine.CreateComponent(ctx, "default", core.CreateComponentInput{
		Slug:   "existing_comp",
		Label:  "Existing Comp",
		Fields: []schema.FieldDefinition{{Key: "title", Label: "Title", Type: schema.FieldTypeString}},
	}); err != nil {
		t.Fatalf("create existing_comp: %v", err)
	}

	// API key with schema_admin preset but AllowedPostTypes {"*": "read"} MUST NOT mutate shared components.
	readWildcardKey, err := engine.CreateAPIKey(ctx, "default", adminActor, core.CreateAPIKeyInput{
		Name:             "Read Wildcard Schema Key",
		Preset:           auth.PresetSchemaAdmin,
		AllowedPostTypes: map[string]string{"*": "read"},
	})
	if err != nil {
		t.Fatalf("create read wildcard key: %v", err)
	}
	readSrv := mcp.NewServer(engine, func(*http.Request) *domain.APIKey { return readWildcardKey.APIKey })

	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{
			name: "create_component",
			args: map[string]any{
				"action": "create_component",
				"slug":   "blocked_comp",
				"label":  "Blocked",
				"fields": []map[string]any{{"key": "msg", "label": "Msg", "type": "string"}},
			},
		},
		{
			name: "update_component",
			args: map[string]any{
				"action": "update_component",
				"slug":   "existing_comp",
				"label":  "Hijacked",
			},
		},
		{
			name: "delete_component",
			args: map[string]any{
				"action": "delete_component",
				"slug":   "existing_comp",
			},
		},
	} {
		t.Run(tc.name+"_rejected_for_wildcard_read", func(t *testing.T) {
			_, resp := rpcCall(t, readSrv, "tools/call", map[string]any{
				"name":      "cms_manage_schema",
				"arguments": tc.args,
			})
			res := resp["result"].(map[string]any)
			text := res["content"].([]any)[0].(map[string]any)["text"].(string)
			if res["isError"] != true || !strings.Contains(text, "post_type_not_allowed") {
				t.Fatalf("expected post_type_not_allowed for %s with {\"*\":\"read\"}, got %s", tc.name, text)
			}
		})
	}

	// API key with AllowedPostTypes {"*": "write"} MUST succeed.
	writeWildcardKey, err := engine.CreateAPIKey(ctx, "default", adminActor, core.CreateAPIKeyInput{
		Name:             "Write Wildcard Schema Key",
		Preset:           auth.PresetSchemaAdmin,
		AllowedPostTypes: map[string]string{"*": "write"},
	})
	if err != nil {
		t.Fatalf("create write wildcard key: %v", err)
	}
	writeSrv := mcp.NewServer(engine, func(*http.Request) *domain.APIKey { return writeWildcardKey.APIKey })
	_, okResp := rpcCall(t, writeSrv, "tools/call", map[string]any{
		"name": "cms_manage_schema",
		"arguments": map[string]any{
			"action": "create_component",
			"slug":   "allowed_comp",
			"label":  "Allowed Comp",
			"fields": []map[string]any{{"key": "msg", "label": "Msg", "type": "string"}},
		},
	})
	if okResp["result"].(map[string]any)["isError"] == true {
		t.Fatalf("expected {\"*\":\"write\"} to allow create_component, got %+v", okResp)
	}
}

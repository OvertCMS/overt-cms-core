package mcp_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/mcp"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

// TestMCPSchemaManageExactFingerprintByDefault verifies :
// cms_manage_schema enforces exact in-transaction schema fingerprint matching by default
// so a concurrent capability-gain field addition cannot be silently overwritten.
func TestMCPSchemaManageExactFingerprintByDefault(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "mcp_mc.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	cfg := config.Default()
	cfg.SecretKey = "r5-mcp-exact-fingerprint-secret-32b"
	cfg.AuthRequired = true
	eng := core.NewEngine(st, cfg, nil)
	t.Cleanup(func() { _ = eng.Close() })
	site, _, err := eng.BootstrapDefaultSite(ctx)
	if err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	if _, err := eng.CreatePostType(ctx, site.Slug, core.CreatePostTypeInput{
		Slug:         "posts",
		SingularName: "Post",
		PluralName:   "Posts",
		Fields:       []schema.FieldDefinition{{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true}},
	}); err != nil {
		t.Fatalf("CreatePostType: %v", err)
	}
	keyRes, err := eng.CreateAPIKey(ctx, site.Slug, domain.Actor{Kind: domain.ActorKindSystem, ID: "sys", Name: "Sys"}, core.CreateAPIKeyInput{
		Name:   "schema-admin",
		Preset: auth.PresetSchemaAdmin,
	})
	if err != nil {
		t.Fatalf("CreateAPIKey: %v", err)
	}

	initialContract, err := eng.GetSiteSchema(ctx, site.Slug)
	if err != nil {
		t.Fatalf("GetSiteSchema: %v", err)
	}
	initialFP := initialContract.SchemaFingerprint

	// Concurrent actor adds a non-breaking optional field (capability gain!).
	concurrentFields := []schema.FieldDefinition{
		{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
		{Key: "important_concurrent", Label: "Important", Type: schema.FieldTypeString},
	}
	if _, _, err := eng.UpdatePostType(ctx, site.Slug, "posts", core.UpdatePostTypeInput{
		Fields: &concurrentFields,
	}); err != nil {
		t.Fatalf("concurrent UpdatePostType: %v", err)
	}

	// MCP client sends cms_manage_schema with stale initialFP -> MUST reject with 409 conflict
	// and preserve important_concurrent!
	mcpSrv := mcp.NewServer(eng, func(*http.Request) *domain.APIKey { return keyRes.APIKey })
	rpcPayload := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "cms_manage_schema",
			"arguments": map[string]any{
				"action":                "update_post_type",
				"slug":                  "posts",
				"fields":                []map[string]any{{"key": "title", "label": "Title", "type": "string", "required": true}},
				"confirmBreakingChange": true,
				"ifSchemaFingerprint":   initialFP,
			},
		},
	}
	rawBody, _ := json.Marshal(rpcPayload)
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(rawBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+keyRes.PlaintextKey)
	rec := httptest.NewRecorder()
	mcpSrv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected JSON-RPC 200 envelope, got HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "schema_fingerprint_mismatch") {
		t.Fatalf("expected schema_fingerprint_mismatch in MCP response, got: %s", rec.Body.String())
	}
	pt, err := eng.GetPostType(ctx, site.Slug, "posts")
	if err != nil {
		t.Fatalf("GetPostType: %v", err)
	}
	found := false
	for _, f := range pt.Fields {
		if f.Key == "important_concurrent" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("important_concurrent field was deleted by MCP cms_manage_schema!")
	}
}

package agent_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/agent"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func TestAgentVersionDiffHTTPAndMCP(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(ctx, ":memory:")
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	cfg := config.Default()
	cfg.SecretKey = "test-secret-key-for-version-diff-32-bytes"
	cfg.AuthRequired = true
	eng, err := core.NewEngineWithError(st, cfg, nil)
	if err != nil {
		t.Fatalf("NewEngineWithError: %v", err)
	}
	t.Cleanup(func() { _ = eng.Close() })
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("BootstrapDefaultSite: %v", err)
	}

	actor := domain.Actor{Kind: domain.ActorKindUser, ID: "u1", Name: "Owner"}
	if _, err := eng.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "articles",
		SingularName: "Article",
		PluralName:   "Articles",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true, RequiredOn: schema.RequiredOnDraft},
		},
	}); err != nil {
		t.Fatalf("CreatePostType: %v", err)
	}

	cRes, err := eng.CreateEntry(ctx, "default", "articles", actor, core.CreateEntryInput{
		Slug: "vdiff-test",
		Data: map[string]any{"title": "Version One"},
	})
	if err != nil {
		t.Fatalf("CreateEntry: %v", err)
	}
	if _, err := eng.UpdateEntry(ctx, "default", "articles", cRes.Entry.ID, actor, core.UpdateEntryInput{
		ExpectedVersion: cRes.Entry.Version,
		Data:            map[string]any{"title": "Version Two"},
	}); err != nil {
		t.Fatalf("UpdateEntry: %v", err)
	}

	readKey, err := eng.CreateAPIKey(ctx, "default", actor, core.CreateAPIKeyInput{
		Name:   "reader",
		Preset: auth.PresetAgentDrafter,
	})
	if err != nil {
		t.Fatalf("CreateAPIKey reader: %v", err)
	}
	restrictedKey, err := eng.CreateAPIKey(ctx, "default", actor, core.CreateAPIKeyInput{
		Name:             "restricted",
		Preset:           auth.PresetAgentDrafter,
		AllowedPostTypes: map[string]string{"other_type": "read"},
	})
	if err != nil {
		t.Fatalf("CreateAPIKey restricted: %v", err)
	}

	router := agent.NewRouter(eng, nil)

	// 1. Authorized HTTP GET .../versions/1/diff/2
	req := httptest.NewRequest(http.MethodGet, "/agent/v1/collections/articles/entries/"+cRes.Entry.ID+"/versions/1/diff/2", nil)
	req.Header.Set("Authorization", "Bearer "+readKey.PlaintextKey)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var httpPayload struct {
		Diff core.EntryVersionDiff `json:"diff"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &httpPayload); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if !httpPayload.Diff.Changed || len(httpPayload.Diff.Fields) != 1 || httpPayload.Diff.Fields[0].Before != "Version One" || httpPayload.Diff.Fields[0].After != "Version Two" {
		t.Fatalf("unexpected diff payload: %+v", httpPayload.Diff)
	}

	// 2. Compact includeValues=false over HTTP
	reqCompact := httptest.NewRequest(http.MethodGet, "/agent/v1/collections/articles/entries/"+cRes.Entry.ID+"/versions/1/diff/2?includeValues=false", nil)
	reqCompact.Header.Set("Authorization", "Bearer "+readKey.PlaintextKey)
	recCompact := httptest.NewRecorder()
	router.ServeHTTP(recCompact, reqCompact)
	if recCompact.Code != http.StatusOK {
		t.Fatalf("expected 200 compact, got %d: %s", recCompact.Code, recCompact.Body.String())
	}
	var compactPayload struct {
		Diff core.EntryVersionDiff `json:"diff"`
	}
	if err := json.Unmarshal(recCompact.Body.Bytes(), &compactPayload); err != nil {
		t.Fatalf("decode compact: %v", err)
	}
	if compactPayload.Diff.Fields[0].Before != nil || compactPayload.Diff.Fields[0].After != nil {
		t.Fatalf("expected omitted before/after, got %+v", compactPayload.Diff.Fields[0])
	}

	// 3. Invalid version param returns 400
	reqBad := httptest.NewRequest(http.MethodGet, "/agent/v1/collections/articles/entries/"+cRes.Entry.ID+"/versions/abc/diff/2", nil)
	reqBad.Header.Set("Authorization", "Bearer "+readKey.PlaintextKey)
	recBad := httptest.NewRecorder()
	router.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-integer version, got %d", recBad.Code)
	}

	// 4. Restricted API key denied with 403
	reqDenied := httptest.NewRequest(http.MethodGet, "/agent/v1/collections/articles/entries/"+cRes.Entry.ID+"/versions/1/diff/2", nil)
	reqDenied.Header.Set("Authorization", "Bearer "+restrictedKey.PlaintextKey)
	recDenied := httptest.NewRecorder()
	router.ServeHTTP(recDenied, reqDenied)
	if recDenied.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for restricted key, got %d", recDenied.Code)
	}

	// 5. MCP cms_get_entry with diffFromVersion & diffToVersion
	rpcBody := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"cms_get_entry","arguments":{"postType":"articles","idOrSlug":"` + cRes.Entry.ID + `","diffFromVersion":1,"diffToVersion":2}}}`
	reqMCP := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(rpcBody))
	reqMCP.Header.Set("Authorization", "Bearer "+readKey.PlaintextKey)
	reqMCP.Header.Set("Content-Type", "application/json")
	recMCP := httptest.NewRecorder()
	router.ServeHTTP(recMCP, reqMCP)
	if recMCP.Code != http.StatusOK {
		t.Fatalf("expected 200 from MCP, got %d: %s", recMCP.Code, recMCP.Body.String())
	}
	var rpcResp struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	if err := json.Unmarshal(recMCP.Body.Bytes(), &rpcResp); err != nil {
		t.Fatalf("decode MCP response: %v", err)
	}
	if rpcResp.Result.IsError || len(rpcResp.Result.Content) == 0 {
		t.Fatalf("unexpected MCP error: %+v", rpcResp)
	}
	var mcpDiff struct {
		Diff core.EntryVersionDiff `json:"diff"`
	}
	if err := json.Unmarshal([]byte(rpcResp.Result.Content[0].Text), &mcpDiff); err != nil {
		t.Fatalf("decode MCP diff text: %v", err)
	}
	if !mcpDiff.Diff.Changed || len(mcpDiff.Diff.Fields) != 1 {
		t.Fatalf("unexpected MCP diff: %+v", mcpDiff.Diff)
	}
}

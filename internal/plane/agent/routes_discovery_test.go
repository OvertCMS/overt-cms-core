package agent_test

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/plane/agent"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func setupAgentDiscoveryRouter(t *testing.T, authRequired bool) (*core.Engine, http.Handler) {
	t.Helper()
	ctx := context.Background()
	tmp := t.TempDir()
	st, err := sqlite.Open(ctx, filepath.Join(tmp, "agent.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	cfg := config.Default()
	cfg.DBDSN = filepath.Join(tmp, "agent.db")
	cfg.MediaLocalDir = filepath.Join(tmp, "media")
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"
	cfg.AuthRequired = authRequired

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	engine := core.NewEngine(st, cfg, logger)
	t.Cleanup(func() { _ = engine.Close() })
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap default site: %v", err)
	}
	return engine, agent.NewRouter(engine, logger)
}

func TestLLMsTxtAuthRequiredUsesPublicProjection(t *testing.T) {
	ctx := context.Background()
	engine, router := setupAgentDiscoveryRouter(t, true)
	admin := domain.Actor{Kind: domain.ActorKindUser, ID: "owner-1", Name: "Owner"}

	privateInstr := "INTERNAL_CONFIDENTIAL_EDITORIAL_PLAYBOOK"
	siteName := "Acme Newsroom"
	baseURL := "https://acme.example"
	if _, err := engine.UpdateSite(ctx, "default", core.UpdateSiteInput{
		Name:        &siteName,
		BaseURL:     &baseURL,
		Instruction: &privateInstr,
	}); err != nil {
		t.Fatalf("update site: %v", err)
	}

	if _, err := engine.CreateComponent(ctx, "default", core.CreateComponentInput{
		Slug:        "secret_widget",
		Label:       "Secret Widget",
		Instruction: "PRIVATE_COMPONENT_GUIDANCE",
		Fields:      []schema.FieldDefinition{{Key: "msg", Label: "Msg", Type: schema.FieldTypeString}},
	}); err != nil {
		t.Fatalf("create component: %v", err)
	}

	if _, err := engine.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "articles",
		SingularName: "Article",
		PluralName:   "Articles",
		URLTemplate:  "/articles/{slug}",
		DisplayField: "title",
		Instruction:  "PRIVATE_ARTICLE_PROMPT",
		Fields: []schema.FieldDefinition{
			{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
			{Key: "slug", Label: "Slug", Type: schema.FieldTypeSlug, Required: true, Unique: true},
		},
	}); err != nil {
		t.Fatalf("create articles post type: %v", err)
	}

	if _, err := engine.CreatePostType(ctx, "default", core.CreatePostTypeInput{
		Slug:         "internal_notes",
		SingularName: "Internal Note",
		PluralName:   "Internal Notes",
		Instruction:  "PRIVATE_INTERNAL_NOTES_INSTRUCTION",
		Fields:       []schema.FieldDefinition{{Key: "note", Label: "Note", Type: schema.FieldTypeString}},
	}); err != nil {
		t.Fatalf("create internal_notes post type: %v", err)
	}

	if _, err := engine.CreateEntry(ctx, "default", "articles", admin, core.CreateEntryInput{
		Status: domain.EntryStatusPublished,
		Data:   map[string]any{"title": "Public Launch Story", "slug": "public-launch"},
	}); err != nil {
		t.Fatalf("create published article: %v", err)
	}

	// 1. Unauthenticated request with AuthRequired=true MUST serve public projection only —
	//  ZERO private site instruction, ZERO private schema/component definitions, ZERO internal MCP endpoints!
	req := httptest.NewRequest(http.MethodGet, "/llms.txt", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unauthenticated /llms.txt expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	pubBody := rec.Body.String()
	if !strings.Contains(pubBody, "Public Launch Story") {
		t.Fatalf("expected public /llms.txt to include published article, got:\n%s", pubBody)
	}
	for _, secret := range []string{
		privateInstr,
		"PRIVATE_COMPONENT_GUIDANCE",
		"secret_widget",
		"internal_notes",
		"PRIVATE_INTERNAL_NOTES_INSTRUCTION",
		"PRIVATE_ARTICLE_PROMPT",
		"/agent/v1/prompt",
		"POST /mcp",
	} {
		if strings.Contains(pubBody, secret) {
			t.Fatalf("SECURITY LEAK: unauthenticated /llms.txt leaked %q:\n%s", secret, pubBody)
		}
	}

	// 2. Authenticated request with a valid API key gets the key-scoped agent discovery summary.
	keyRes, err := engine.CreateAPIKey(ctx, "default", admin, core.CreateAPIKeyInput{
		Name:             "Articles Agent",
		Preset:           auth.PresetAgentDrafter,
		AllowedPostTypes: map[string]string{"articles": "write"},
	})
	if err != nil {
		t.Fatalf("create api key: %v", err)
	}
	authReq := httptest.NewRequest(http.MethodGet, "/llms.txt", nil)
	authReq.Header.Set("Authorization", "Bearer "+keyRes.PlaintextKey)
	authRec := httptest.NewRecorder()
	router.ServeHTTP(authRec, authReq)
	if authRec.Code != http.StatusOK {
		t.Fatalf("authenticated /llms.txt expected 200, got %d: %s", authRec.Code, authRec.Body.String())
	}
	if authRec.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("expected private, no-store on authenticated /llms.txt, got %q", authRec.Header().Get("Cache-Control"))
	}
	authBody := authRec.Body.String()
	if !strings.Contains(authBody, privateInstr) || !strings.Contains(authBody, "`articles`") {
		t.Fatalf("expected authenticated /llms.txt to include site instruction & allowed post type, got:\n%s", authBody)
	}
	if strings.Contains(authBody, "internal_notes") {
		t.Fatalf("authenticated restricted key leaked disallowed post type internal_notes:\n%s", authBody)
	}
}

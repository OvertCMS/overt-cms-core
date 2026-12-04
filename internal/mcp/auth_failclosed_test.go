package mcp_test

import (
	"net/http"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/mcp"
)

func TestMCPRejectsMissingKeyWhenAuthRequired(t *testing.T) {
	engine := newTestEngine(t)
	if !engine.Config().AuthRequired {
		t.Fatal("test precondition: default config must require auth")
	}

	extractors := map[string]mcp.CallerExtractor{
		"extractor returns nil": func(*http.Request) *domain.APIKey { return nil },
		"no extractor":          nil,
	}
	for name, extract := range extractors {
		t.Run(name, func(t *testing.T) {
			srv := mcp.NewServer(engine, extract)
			code, body := rpcCall(t, srv, "tools/list", nil)
			if code != http.StatusUnauthorized {
				t.Fatalf("expected 401 without API key, got %d: %v", code, body)
			}
			errObj, _ := body["error"].(map[string]any)
			if errObj == nil || errObj["code"] != "invalid_api_key" {
				t.Fatalf("expected invalid_api_key error envelope, got %v", body)
			}
		})
	}
}

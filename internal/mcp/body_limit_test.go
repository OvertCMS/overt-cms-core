package mcp_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/mcp"
)

func TestMCPBodyLimit1MiBDefaultAnd36MiBOnlyForUploadMedia(t *testing.T) {
	srv := mcp.NewServer(nil, nil)

	// 1. >1 MiB non-upload tool call MUST be rejected immediately before executing.
	bigArg := strings.Repeat("x", int(mcp.MaxMCPDefaultBodyBytes)+1024)
	payload, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "cms_list_entries",
			"arguments": map[string]any{"pad": bigArg},
		},
	})
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	var rpcResp struct {
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rpcResp); err != nil {
		t.Fatalf("decode rpc resp: %v body=%s", err, rec.Body.String())
	}
	if rpcResp.Error == nil || !strings.Contains(rpcResp.Error.Message, "1 MiB") {
		t.Fatalf("expected 1 MiB body limit error for cms_list_entries, got %+v", rpcResp.Error)
	}

	// 2. Spoofed >1 MiB request putting `"cms_upload_media"` inside an argument of another tool
	// MUST still be rejected after JSON parsing!
	spoofPayload, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "cms_list_entries",
			"arguments": map[string]any{"decoy": `"cms_upload_media"`, "pad": bigArg},
		},
	})
	req2 := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(spoofPayload))
	req2.Header.Set("Content-Type", "application/json")
	rec2 := httptest.NewRecorder()
	srv.ServeHTTP(rec2, req2)
	var rpcResp2 struct {
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &rpcResp2); err != nil {
		t.Fatalf("decode spoof rpc resp: %v", err)
	}
	if rpcResp2.Error == nil || !strings.Contains(rpcResp2.Error.Message, "1 MiB") {
		t.Fatalf("expected spoofed >1 MiB request to be rejected with 1 MiB error, got %+v", rpcResp2.Error)
	}
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func TestMCPRejectsOversizedUploadWithoutMediaWriteScopeBeforeReadingBody(t *testing.T) {
	pubKey := &domain.APIKey{
		ID:     "key-public-read",
		SiteID: "site-1",
		Preset: "public_read",
	}
	srv := mcp.NewServer(nil, func(*http.Request) *domain.APIKey { return pubKey })

	// 8 MiB cms_upload_media payload sent with a public_read key MUST be rejected
	// before reading past the 1 MiB default cap.
	bigB64 := strings.Repeat("A", 8<<20)
	payload, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      3,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "cms_upload_media",
			"arguments": map[string]any{"dataBase64": bigB64, "filename": "huge.png"},
		},
	})
	cr := &countingReader{r: bytes.NewReader(payload)}
	req := httptest.NewRequest(http.MethodPost, "/mcp", cr)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if cr.n > mcp.MaxMCPDefaultBodyBytes+64*1024 {
		t.Fatalf("public_read key caused server to read %d bytes (expected <= %d)", cr.n, mcp.MaxMCPDefaultBodyBytes+64*1024)
	}
	var rpcResp struct {
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rpcResp); err != nil {
		t.Fatalf("decode rpc resp: %v", err)
	}
	if rpcResp.Error == nil || !strings.Contains(rpcResp.Error.Message, "media:write") {
		t.Fatalf("expected media:write 1 MiB rejection, got %+v", rpcResp.Error)
	}
}

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/schema"
)

func TestCLICodegenFromFileURLAndCheck(t *testing.T) {
	t.Setenv("OVERTCMS_URL", "")
	t.Setenv("OVERTCMS_API_KEY", "")

	contract := core.SiteSchemaContract{
		Site:              core.SiteSchemaInfo{Slug: "default", Name: "Default"},
		SchemaVersion:     3,
		SchemaFingerprint: "sha256:1234",
		PostTypes: []schema.PostType{
			{
				Slug:         "articles",
				SingularName: "Article",
				PluralName:   "Articles",
				Kind:         schema.PostTypeKindCollection,
				Fields: []schema.FieldDefinition{
					{Key: "title", Label: "Title", Type: schema.FieldTypeString, Required: true},
				},
			},
		},
	}
	rawJSON, err := json.Marshal(contract)
	if err != nil {
		t.Fatalf("marshal contract: %v", err)
	}

	tmpDir := t.TempDir()
	schemaPath := filepath.Join(tmpDir, "schema.json")
	if err := os.WriteFile(schemaPath, rawJSON, 0o600); err != nil {
		t.Fatalf("write schema.json: %v", err)
	}
	outPath := filepath.Join(tmpDir, "types.ts")

	// 1. Offline --from-file generation
	if err := runCodegen([]string{"--from-file", schemaPath, "--out", outPath}); err != nil {
		t.Fatalf("runCodegen --from-file: %v", err)
	}
	data, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read types.ts: %v", err)
	}
	if !strings.Contains(string(data), "export interface ArticlesData {") {
		t.Fatalf("unexpected generated output:\n%s", string(data))
	}

	// 2. --check passes when up to date
	if err := runCodegen([]string{"--from-file", schemaPath, "--out", outPath, "--check"}); err != nil {
		t.Fatalf("runCodegen --check should pass: %v", err)
	}

	// 3. --check fails when file drifts
	if err := os.WriteFile(outPath, append(data, []byte("\n// stale\n")...), 0o644); err != nil {
		t.Fatalf("mutate types.ts: %v", err)
	}
	if err := runCodegen([]string{"--from-file", schemaPath, "--out", outPath, "--check"}); err == nil {
		t.Fatal("expected --check to fail on stale output")
	}

	// 4. Remote --url mode verifies Authorization + X-OvertCMS-Site headers
	var gotAuth, gotSite string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/agent/v1/schema" {
			http.NotFound(w, r)
			return
		}
		gotAuth = r.Header.Get("Authorization")
		gotSite = r.Header.Get("X-OvertCMS-Site")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(rawJSON)
	}))
	defer srv.Close()

	outRemote := filepath.Join(tmpDir, "remote.ts")
	if err := runCodegen([]string{"--url", srv.URL, "--api-key", "ocms_test_secret", "--site", "blog", "--out", outRemote}); err != nil {
		t.Fatalf("runCodegen --url: %v", err)
	}
	if gotAuth != "Bearer ocms_test_secret" {
		t.Fatalf("got Authorization=%q, want Bearer ocms_test_secret", gotAuth)
	}
	if gotSite != "blog" {
		t.Fatalf("got X-OvertCMS-Site=%q, want blog", gotSite)
	}

	// 5. Cross-origin redirect must be rejected so Bearer token never leaks
	otherSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("cross-origin redirect target should never be contacted")
	}))
	defer otherSrv.Close()
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, otherSrv.URL+"/agent/v1/schema", http.StatusFound)
	}))
	defer redirSrv.Close()
	if err := runCodegen([]string{"--url", redirSrv.URL, "--api-key", "ocms_secret", "--out", outRemote}); err == nil {
		t.Fatal("expected cross-origin redirect to be rejected")
	}

	// 6. --check=true MUST fail on drifted output (NOT overwrite and pass!), and unknown flags rejected.
	if err := runCodegen([]string{"--from-file", schemaPath, "--out", outPath, "--check=true"}); err == nil {
		t.Fatal("expected --check=true to fail on stale file")
	}
	if err := runCodegen([]string{"--from-file", schemaPath, "--out", outPath, "--bogus-flag"}); err == nil {
		t.Fatal("expected unknown flag in --from-file mode to be rejected")
	}

	// 7. URL password must NEVER leak into returned error messages.
	err = runCodegen([]string{"--url", "http://alice:supersecretpass@127.0.0.1:1", "--out", outRemote})
	if err == nil {
		t.Fatal("expected connection error")
	}
	if strings.Contains(err.Error(), "supersecretpass") {
		t.Fatalf("password leaked into error message: %v", err)
	}

	// 8. --out --check must NOT treat --check as the --out path, and stray positional args
	// like --include-instructions false must fail in local-DB mode.
	if err := runCodegen([]string{"--from-file", schemaPath, "--out", "--check"}); err == nil {
		t.Fatal("expected --out --check to be rejected")
	}
	if code := run([]string{"codegen", "--include-instructions", "false", "--db-driver", "sqlite", "--db-dsn", filepath.Join(tmpDir, "missing.db")}); code != 1 {
		t.Fatalf("expected stray arg 'false' in local-DB codegen to exit 1, got %d", code)
	}

	// 9. Distinct exit codes — codegen --check drift MUST exit 2, while usage/runtime errors exit 1.
	if code := run([]string{"codegen", "--from-file", schemaPath, "--out", outPath, "--check"}); code != 2 {
		t.Fatalf("expected codegen --check drift to exit 2, got %d", code)
	}
	if code := run([]string{"codegen", "--from-file", schemaPath, "--out", outPath, "--bogus-flag"}); code != 1 {
		t.Fatalf("expected codegen flag error to exit 1, got %d", code)
	}

	// 10. Remote HTTP error bodies must strip ANSI/OSC/C1 terminal escape sequences.
	escSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("\x1b[31mRED\x1b[0m \x1b]0;pwn-title\x07\x9b2J\u009b31mbad\r\nrequest"))
	}))
	defer escSrv.Close()
	err = runCodegen([]string{"--url", escSrv.URL, "--out", outRemote})
	if err == nil {
		t.Fatal("expected HTTP 400 error")
	}
	if strings.ContainsAny(err.Error(), "\x1b\x07\r\n") || strings.IndexByte(err.Error(), 0x9b) >= 0 || strings.ContainsRune(err.Error(), '\u009b') {
		t.Fatalf("terminal escape sequences leaked into CLI error: %q", err.Error())
	}
	if !strings.Contains(err.Error(), "RED bad request") {
		t.Fatalf("expected sanitized message text, got: %q", err.Error())
	}
}

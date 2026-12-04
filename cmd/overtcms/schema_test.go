package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLISchemaPullDiffApplyAndCodegenWorkflow(t *testing.T) {
	t.Setenv("OVERTCMS_URL", "")
	t.Setenv("OVERTCMS_API_KEY", "")

	tmpDir := t.TempDir()
	dbPath := filepath.Join(tmpDir, "cms.db")
	schemaPath := filepath.Join(tmpDir, "schema.json")
	typesPath := filepath.Join(tmpDir, "cms.types.ts")

	// Write a declarative schema file from scratch and apply it to a fresh SQLite DB!
	desiredJSON := `{
  "format": "overtcms-schema",
  "formatVersion": 1,
  "components": [
    {
      "slug": "callout",
      "label": "Callout",
      "fields": [
        { "key": "title", "label": "Title", "type": "string", "required": true }
      ]
    }
  ],
  "postTypes": [
    {
      "slug": "articles",
      "singularName": "Article",
      "pluralName": "Articles",
      "kind": "collection",
      "fields": [
        { "key": "title", "label": "Title", "type": "string", "required": true },
        {
          "key": "body",
          "label": "Body",
          "type": "rich_html",
          "constraints": { "allowedComponents": ["callout"] }
        }
      ]
    }
  ]
}`
	if err := os.WriteFile(schemaPath, []byte(desiredJSON), 0o600); err != nil {
		t.Fatalf("write schema.json: %v", err)
	}

	// 1. Apply against a brand-new SQLite database
	code := run([]string{"schema", "apply", "--file", schemaPath, "--db-driver", "sqlite", "--db-dsn", dbPath})
	if code != 0 {
		t.Fatalf("schema apply failed with exit code %d", code)
	}

	// 2. Pull back into pulled.json
	pulledPath := filepath.Join(tmpDir, "pulled.json")
	if code := run([]string{"schema", "pull", "--out", pulledPath, "--db-driver", "sqlite", "--db-dsn", dbPath}); code != 0 {
		t.Fatalf("schema pull failed with exit code %d", code)
	}

	// 3. Diff pulled.json with --exit-code MUST exit 0 (no drift!)
	if code := run([]string{"schema", "diff", "--file", pulledPath, "--exit-code", "--db-driver", "sqlite", "--db-dsn", dbPath}); code != 0 {
		t.Fatalf("schema diff --exit-code expected 0, got %d", code)
	}

	// 4. Codegen directly from the pulled SchemaFile works seamlessly!
	if code := run([]string{"codegen", "--from-file", pulledPath, "--out", typesPath}); code != 0 {
		t.Fatalf("codegen --from-file pulled.json failed with exit code %d", code)
	}
	tsBytes, err := os.ReadFile(typesPath)
	if err != nil {
		t.Fatalf("read typesPath: %v", err)
	}
	tsSrc := string(tsBytes)
	if !strings.Contains(tsSrc, "export interface CalloutComponent {") || !strings.Contains(tsSrc, "export interface ArticlesData {") {
		t.Fatalf("expected CalloutComponent and ArticlesData in generated TS:\n%s", tsSrc)
	}

	// 5. Mutate schema file to add a field -> diff --exit-code MUST exit 2!
	pulledRaw, err := os.ReadFile(pulledPath)
	if err != nil {
		t.Fatalf("read pulled.json: %v", err)
	}
	modified := strings.Replace(string(pulledRaw), `"singularName": "Article"`, `"singularName": "Blog Article"`, 1)
	modPath := filepath.Join(tmpDir, "modified.json")
	if err := os.WriteFile(modPath, []byte(modified), 0o600); err != nil {
		t.Fatalf("write modified.json: %v", err)
	}
	if code := run([]string{"schema", "diff", "--file", modPath, "--exit-code", "--db-driver", "sqlite", "--db-dsn", dbPath}); code != 2 {
		t.Fatalf("schema diff --exit-code expected 2 on drift, got %d", code)
	}

	// 6. --exit-code=true MUST exit 2 on drift, and --dry-run=true MUST perform zero writes!
	if code := run([]string{"schema", "diff", "--file", modPath, "--exit-code=true", "--db-driver", "sqlite", "--db-dsn", dbPath}); code != 2 {
		t.Fatalf("schema diff --exit-code=true expected 2 on drift, got %d", code)
	}
	if code := run([]string{"schema", "apply", "--file", modPath, "--dry-run=true", "--db-driver", "sqlite", "--db-dsn", dbPath}); code != 0 {
		t.Fatalf("schema apply --dry-run=true expected exit 0, got %d", code)
	}
	// If --dry-run=true didn't mutate, diff against modPath MUST still exit 2!
	if code := run([]string{"schema", "diff", "--file", modPath, "--exit-code=true", "--db-driver", "sqlite", "--db-dsn", dbPath}); code != 2 {
		t.Fatalf("--dry-run=true mutated the target schema!")
	}

	// 7. Stray positional arguments in local-DB mode MUST fail with exit 1 (never silently prune or ignore flags!).
	emptySchemaPath := filepath.Join(tmpDir, "empty.json")
	if err := os.WriteFile(emptySchemaPath, []byte(`{"format":"overtcms-schema","formatVersion":1,"components":[],"postTypes":[]}`), 0o600); err != nil {
		t.Fatalf("write empty.json: %v", err)
	}
	if code := run([]string{"schema", "apply", "--file", emptySchemaPath, "--allow-breaking", "--prune", "false", "--db-driver", "sqlite", "--db-dsn", dbPath}); code != 1 {
		t.Fatalf("--prune false in local-DB mode expected exit 1, got %d", code)
	}
	// Verify articles post type was NOT deleted!
	if code := run([]string{"schema", "diff", "--file", pulledPath, "--exit-code", "--db-driver", "sqlite", "--db-dsn", dbPath}); code != 0 {
		t.Fatalf("--prune false deleted schema resources!")
	}
	if code := run([]string{"schema", "apply", "--file", modPath, "--json", "false", "--db-driver", "sqlite", "--db-dsn", dbPath}); code != 1 {
		t.Fatalf("--json false in local-DB mode expected exit 1, got %d", code)
	}
	// nextFlagValue must NOT swallow a following flag like --dry-run as a value,
	// and inapplicable subcommand flags (--out on apply/diff, --dry-run on pull/diff) must fail with exit 1 (not 2!).
	if code := run([]string{"schema", "apply", "--file", modPath, "--out", "--dry-run", "--db-driver", "sqlite", "--db-dsn", dbPath}); code != 1 {
		t.Fatalf("apply --out --dry-run expected exit 1, got %d", code)
	}
	if code := run([]string{"schema", "diff", "--file", modPath, "--exit-code=true", "--db-driver", "sqlite", "--db-dsn", dbPath}); code != 2 {
		t.Fatalf("apply --out --dry-run mutated the target schema!")
	}
	if code := run([]string{"schema", "pull", "--dry-run", "--db-driver", "sqlite", "--db-dsn", dbPath}); code != 1 {
		t.Fatalf("expected pull --dry-run to exit 1, got %d", code)
	}
	if code := run([]string{"schema", "diff", "--file", modPath, "--dry-run", "--db-driver", "sqlite", "--db-dsn", dbPath}); code != 1 {
		t.Fatalf("expected diff --dry-run to exit 1 (not 2), got %d", code)
	}
	// Usage/flag parse errors MUST return exit 1, reserving exit 2 exclusively for --exit-code drift!
	if code := run([]string{"schema"}); code != 1 {
		t.Fatalf("expected missing schema subcommand to exit 1, got %d", code)
	}
	if code := run([]string{"schema", "bogus"}); code != 1 {
		t.Fatalf("expected unknown schema subcommand to exit 1, got %d", code)
	}
	if code := run([]string{"schema", "diff", "--file"}); code != 1 {
		t.Fatalf("expected missing --file value to exit 1 (not 2), got %d", code)
	}
}

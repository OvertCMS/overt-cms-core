package main

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func TestCLIExportImportFlagIsolationAndPermissions(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "perm.db")
	outPath := filepath.Join(tmp, "secret-backup.ndjson")

	st, err := sqlite.Open(ctx, dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("migrate db: %v", err)
	}
	cfg := config.Default()
	cfg.DBDSN = dbPath
	cfg.MediaLocalDir = filepath.Join(tmp, "media")
	cfg.SecretKey = "0123456789abcdef0123456789abcdef"
	eng := core.NewEngine(st, cfg, nil)
	if _, _, err := eng.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap: %v", err)
	}
	_ = eng.Close()
	_ = st.Close()

	// export MUST reject --in flag
	if code := run([]string{"export", "--site=default", "--in=" + outPath, "--db-driver=sqlite", "--db-dsn=" + dbPath}); code == 0 {
		t.Fatal("expected export with --in flag to fail with non-zero exit code")
	}
	// import MUST reject --out flag
	if code := run([]string{"import", "--site=default", "--out=" + outPath, "--db-driver=sqlite", "--db-dsn=" + dbPath}); code == 0 {
		t.Fatal("expected import with --out flag to fail with non-zero exit code")
	}

	// export creates output file with 0600 permissions (not world-readable)
	if code := run([]string{"export", "--site=default", "--out=" + outPath, "--db-driver=sqlite", "--db-dsn=" + dbPath}); code != 0 {
		t.Fatalf("expected export to succeed, got code %d", code)
	}
	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatalf("stat export file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected export file mode 0600, got %04o", perm)
	}
}

func TestCLIMigrateRespectsExplicitEmptyEnvVar(t *testing.T) {
	t.Setenv("OVERTCMS_DB_DSN", "")
	if code := run([]string{"migrate"}); code == 0 {
		t.Fatal("expected migrate to fail when OVERTCMS_DB_DSN is explicitly set to empty string")
	}
}

func TestCLIServeFailsClosedOnInvalidMediaInit(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "s3fail.db")
	// An invalid virtual-hosted S3 bucket name passes config.Validate() (non-empty)
	// but fails media.NewS3Storage(); runServe must fail closed via NewEngineWithError.
	t.Setenv("OVERTCMS_DB_DRIVER", "sqlite")
	t.Setenv("OVERTCMS_DB_DSN", dbPath)
	t.Setenv("OVERTCMS_BIND", "127.0.0.1:0")
	t.Setenv("OVERTCMS_MEDIA_DRIVER", "s3")
	t.Setenv("OVERTCMS_S3_BUCKET", "INVALID_BUCKET_NAME!")
	t.Setenv("OVERTCMS_S3_ACCESS_KEY_ID", "test-access-key")
	t.Setenv("OVERTCMS_S3_SECRET_ACCESS_KEY", "test-secret-key")
	t.Setenv("OVERTCMS_SECRET_KEY", "0123456789abcdef0123456789abcdef")

	if code := run([]string{"serve"}); code == 0 {
		t.Fatal("expected serve to fail closed when S3 media storage initialization fails")
	}
}

func TestCLIFlagParsingHardening(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "r5cli.db")
	schemaFile := filepath.Join(tmp, "schema.json")
	if err := os.WriteFile(schemaFile, []byte(`{"version":1,"components":[],"postTypes":[]}`), 0o600); err != nil {
		t.Fatalf("write schema file: %v", err)
	}

	// Ensure env vars do not interfere with flag validation checks.
	t.Setenv("OVERTCMS_URL", "")
	t.Setenv("OVERTCMS_API_KEY", "")

	// 1. reset-password --password MUST NOT swallow the following flag (--clear-mfa).
	if code := run([]string{"reset-password", "--email", "owner@example.com", "--password", "--clear-mfa", "--db-driver=sqlite", "--db-dsn=" + dbPath}); code == 0 {
		t.Fatal("reset-password --password swallowed --clear-mfa")
	}
	if code := run([]string{"reset-password", "--email", "--clear-mfa", "--db-driver=sqlite", "--db-dsn=" + dbPath}); code == 0 {
		t.Fatal("reset-password --email swallowed --clear-mfa")
	}
	if code := run([]string{"reset-password", "--email=", "--db-driver=sqlite", "--db-dsn=" + dbPath}); code == 0 {
		t.Fatal("expected reset-password --email= to fail")
	}
	if code := run([]string{"reset-password", "--email=owner@example.com", "--password=", "--db-driver=sqlite", "--db-dsn=" + dbPath}); code == 0 {
		t.Fatal("expected reset-password --password= to fail")
	}

	// 2. --api-key without --url (or OVERTCMS_URL) MUST fail rather than silently hitting local DB.
	if code := run([]string{"schema", "diff", "--file", schemaFile, "--api-key", "secret-token", "--db-driver=sqlite", "--db-dsn=" + dbPath}); code == 0 {
		t.Fatal("expected schema diff --api-key without --url to fail")
	}
	if code := run([]string{"codegen", "--api-key", "secret-token", "--db-driver=sqlite", "--db-dsn=" + dbPath}); code == 0 {
		t.Fatal("expected codegen --api-key without --url to fail")
	}

	// 3. -- terminates flag parsing so trailing --prune / --check are rejected as positional args.
	if opts, rem, err := parseSchemaFlags([]string{"--file", schemaFile, "--", "--prune"}); err != nil {
		t.Fatalf("parseSchemaFlags unexpectedly errored: %v", err)
	} else if opts.prune {
		t.Fatal("expected -- to stop flag parsing before --prune")
	} else if len(rem) != 2 || rem[0] != "--" || rem[1] != "--prune" {
		t.Fatalf("expected [-- --prune] in remaining args, got %v", rem)
	}
	if code := run([]string{"schema", "apply", "--file", schemaFile, "--db-driver=sqlite", "--db-dsn=" + dbPath, "--", "--prune"}); code == 0 {
		t.Fatal("expected schema apply ... -- --prune to fail on unexpected positional arg")
	}
	if code := run([]string{"codegen", "--from-file", schemaFile, "--", "--check"}); code == 0 {
		t.Fatal("expected codegen ... -- --check to fail on unexpected positional arg")
	}

	// 4. empty --site= MUST fail across reindex, export, schema, and codegen.
	if code := run([]string{"reindex", "--site=", "--db-driver=sqlite", "--db-dsn=" + dbPath}); code == 0 {
		t.Fatal("expected reindex --site= to fail")
	}
	if code := run([]string{"export", "--site=", "--db-driver=sqlite", "--db-dsn=" + dbPath}); code == 0 {
		t.Fatal("expected export --site= to fail")
	}
	if code := run([]string{"schema", "pull", "--site=", "--db-driver=sqlite", "--db-dsn=" + dbPath}); code == 0 {
		t.Fatal("expected schema pull --site= to fail")
	}
	if code := run([]string{"codegen", "--site=", "--db-driver=sqlite", "--db-dsn=" + dbPath}); code == 0 {
		t.Fatal("expected codegen --site= to fail")
	}
}

func TestCLIRotateSecretsAndSecretFlagHardening(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "r6cli.db")

	// 1. rotate-secrets MUST respect `--` end-of-flags terminator and reject trailing `--json` as positional arg.
	if code := run([]string{"rotate-secrets", "--db-driver=sqlite", "--db-dsn=" + dbPath, "--", "--json"}); code == 0 {
		t.Fatal("expected rotate-secrets ... -- --json to fail on unexpected positional arg")
	}
	if code := run([]string{"rotate-secrets", "--json=maybe", "--db-driver=sqlite", "--db-dsn=" + dbPath}); code == 0 {
		t.Fatal("expected rotate-secrets --json=maybe to fail on invalid boolean flag")
	}

	// 2. nextSecretFlagValue MUST preserve leading/trailing whitespace and MUST NOT echo secret values in errors.
	idx := 0
	val, err := nextSecretFlagValue([]string{"--password", "  padded secret  "}, "--password", &idx)
	if err != nil {
		t.Fatalf("nextSecretFlagValue valid padded secret: %v", err)
	}
	if val != "  padded secret  " {
		t.Fatalf("expected leading/trailing spaces preserved, got %q", val)
	}
	idx = 0
	secretDash := "-MySuperSecretPassword123!"
	_, err = nextSecretFlagValue([]string{"--password", secretDash}, "--password", &idx)
	if err == nil {
		t.Fatal("expected nextSecretFlagValue to reject dash-prefixed space-separated password")
	}
	if errText := err.Error(); errText != "" && (len(errText) >= len(secretDash)) {
		for i := 0; i <= len(errText)-len(secretDash); i++ {
			if errText[i:i+len(secretDash)] == secretDash {
				t.Fatalf("nextSecretFlagValue leaked secret value in error message: %q", errText)
			}
		}
	}

	// 3. all-whitespace --password= MUST be rejected, and --api-key '-...' MUST NOT echo secret.
	if code := run([]string{"reset-password", "--email=owner@example.com", "--password=   ", "--db-driver=sqlite", "--db-dsn=" + dbPath}); code == 0 {
		t.Fatal("expected reset-password --password='   ' (all whitespace) to fail")
	}
	if _, _, err := parseSchemaFlags([]string{"--api-key", "-ocms_secret_leak_check"}); err == nil {
		t.Fatal("expected parseSchemaFlags --api-key '-...' to fail")
	} else if s := err.Error(); len(s) > 0 {
		needle := "-ocms_secret_leak_check"
		for i := 0; i <= len(s)-len(needle); i++ {
			if s[i:i+len(needle)] == needle {
				t.Fatalf("parseSchemaFlags leaked --api-key secret in error: %q", s)
			}
		}
	}

	// 4. 	// (a) Invisible-character-only passwords (ZWSP / Hangul Filler) MUST be rejected.
	if code := run([]string{"reset-password", "--email=owner@example.com", "--password=\u200b\u3164", "--db-driver=sqlite", "--db-dsn=" + dbPath}); code == 0 {
		t.Fatal("expected invisible-character-only --password= to fail")
	}
	// (b) Rejected positional args MUST NOT echo secret values.
	if _, err := config.LoadWithLookup([]string{"--", "--secret-key=supersecret_ci_leak"}, func(string) (string, bool) { return "", false }); err == nil {
		t.Fatal("expected positional arg after -- to fail")
	} else if s := err.Error(); len(s) > 0 {
		needle := "supersecret_ci_leak"
		for i := 0; i <= len(s)-len(needle); i++ {
			if s[i:i+len(needle)] == needle {
				t.Fatalf("config.Load leaked secret in positional-arg error: %q", s)
			}
		}
	}
	// (c) --url userinfo secrets (both username and password) MUST NOT be echoed in errors.
	if _, err := validateBaseURL("ftp://secret_user_tok:secret_pass_tok@example.com"); err == nil {
		t.Fatal("expected ftp:// URL to fail")
	} else {
		for _, secret := range []string{"secret_user_tok", "secret_pass_tok"} {
			s := err.Error()
			for i := 0; i <= len(s)-len(secret); i++ {
				if s[i:i+len(secret)] == secret {
					t.Fatalf("validateBaseURL leaked userinfo secret %q in error: %q", secret, s)
				}
			}
		}
	}
	// (d) OVERTCMS_API_KEY without OVERTCMS_URL/--url MUST fail on schema & codegen.
	t.Setenv("OVERTCMS_URL", "")
	t.Setenv("OVERTCMS_API_KEY", "ocms_env_secret")
	if code := run([]string{"schema", "pull", "--db-driver=sqlite", "--db-dsn=" + dbPath}); code == 0 {
		t.Fatal("expected schema pull with OVERTCMS_API_KEY and no URL to fail")
	}
	if code := run([]string{"codegen", "--db-driver=sqlite", "--db-dsn=" + dbPath}); code == 0 {
		t.Fatal("expected codegen with OVERTCMS_API_KEY and no URL to fail")
	}
	t.Setenv("OVERTCMS_API_KEY", "")

	// (e) Subcommand --help / -h / -help MUST exit 0 for every subcommand.
	for _, helpArgs := range [][]string{
		{"--help"},
		{"-help"},
		{"serve", "--help"},
		{"migrate", "--help"},
		{"export", "--help"},
		{"import", "--help"},
		{"reset-password", "--help"},
		{"reset-password", "-h"},
		{"rotate-secrets", "--help"},
		{"reindex", "--help"},
		{"schema", "--help"},
		{"schema", "pull", "--help"},
		{"schema", "diff", "-help"},
		{"schema", "apply", "-h"},
		{"codegen", "--help"},
		{"version", "--help"},
	} {
		if code := run(helpArgs); code != 0 {
			t.Fatalf("expected %v to exit 0, got %d", helpArgs, code)
		}
	}

	// (f) Read-only commands MUST NOT create empty SQLite DB files on disk.
	missingDB := filepath.Join(tmp, "never-created-readonly.db")
	if code := run([]string{"export", "--db-driver=sqlite", "--db-dsn=" + missingDB}); code == 0 {
		t.Fatal("expected export on missing SQLite DB to fail")
	}
	if _, err := os.Stat(missingDB); !os.IsNotExist(err) {
		t.Fatalf("read-only export created SQLite file %q", missingDB)
	}
	if code := run([]string{"codegen", "--db-driver=sqlite", "--db-dsn=" + missingDB}); code == 0 {
		t.Fatal("expected codegen on missing SQLite DB to fail")
	}
	if _, err := os.Stat(missingDB); !os.IsNotExist(err) {
		t.Fatalf("read-only codegen created SQLite file %q", missingDB)
	}

	// (g) Read-only commands MUST reject 0-byte SQLite files without modifying them,
	// and MUST NOT convert an existing rollback-journal (DELETE) DB to WAL mode.
	zeroDB := filepath.Join(tmp, "empty-zero.db")
	if err := os.WriteFile(zeroDB, nil, 0o600); err != nil {
		t.Fatalf("create zero-byte file: %v", err)
	}
	if code := run([]string{"export", "--db-driver=sqlite", "--db-dsn=" + zeroDB}); code == 0 {
		t.Fatal("expected export on 0-byte SQLite DB to fail")
	}
	if info, err := os.Stat(zeroDB); err != nil || info.Size() != 0 {
		t.Fatalf("read-only export modified 0-byte file: err=%v size=%d", err, info.Size())
	}

	// Create a valid migrated SQLite DB, then switch it to rollback-journal (DELETE) mode.
	ctx := context.Background()
	rollbackDB := filepath.Join(tmp, "rollback.db")
	stRB, err := sqlite.Open(ctx, rollbackDB)
	if err != nil {
		t.Fatalf("open rollback db: %v", err)
	}
	if err := stRB.Migrate(ctx); err != nil {
		t.Fatalf("migrate rollback db: %v", err)
	}
	cfgRB := config.Default()
	cfgRB.DBDSN = rollbackDB
	cfgRB.MediaLocalDir = filepath.Join(tmp, "media-rb")
	cfgRB.SecretKey = "0123456789abcdef0123456789abcdef"
	engRB := core.NewEngine(stRB, cfgRB, nil)
	if _, _, err := engRB.BootstrapDefaultSite(ctx); err != nil {
		t.Fatalf("bootstrap rollback db: %v", err)
	}
	_ = engRB.Close()
	_ = stRB.Close()

	rawDB, err := sql.Open("sqlite", rollbackDB)
	if err != nil {
		t.Fatalf("open raw sqlite: %v", err)
	}
	var mode string
	if err := rawDB.QueryRowContext(ctx, "PRAGMA journal_mode=DELETE").Scan(&mode); err != nil {
		t.Fatalf("switch journal_mode=DELETE: %v", err)
	}
	_ = rawDB.Close()

	outRB := filepath.Join(tmp, "rollback-export.ndjson")
	if code := run([]string{"export", "--site=default", "--out=" + outRB, "--db-driver=sqlite", "--db-dsn=" + rollbackDB}); code != 0 {
		t.Fatalf("expected read-only export on DELETE-journal DB to succeed, got code %d", code)
	}
	if _, err := os.Stat(rollbackDB + "-wal"); !os.IsNotExist(err) {
		t.Fatalf("read-only export created -wal sidecar on rollback-journal DB")
	}
	checkDB, err := sql.Open("sqlite", "file:"+rollbackDB+"?mode=ro")
	if err != nil {
		t.Fatalf("reopen rollback db ro: %v", err)
	}
	defer func() { _ = checkDB.Close() }()
	var afterMode string
	if err := checkDB.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&afterMode); err != nil {
		t.Fatalf("query journal_mode: %v", err)
	}
	if afterMode != "delete" {
		t.Fatalf("expected rollback-journal DB to remain in 'delete' mode, got %q", afterMode)
	}
}

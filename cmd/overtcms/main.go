package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/OvertCMS/overt-cms-core/internal/auth"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
	"github.com/OvertCMS/overt-cms-core/internal/domain"
	"github.com/OvertCMS/overt-cms-core/internal/server"
	"github.com/OvertCMS/overt-cms-core/internal/store"
	"github.com/OvertCMS/overt-cms-core/internal/store/postgres"
	"github.com/OvertCMS/overt-cms-core/internal/store/sqlite"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		printUsage()
		return 1
	}

	switch args[0] {
	case "serve":
		if err := runServe(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			fmt.Fprintf(os.Stderr, "overtcms serve error: %v\n", err)
			return 1
		}
		return 0
	case "migrate":
		if err := runMigrate(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			fmt.Fprintf(os.Stderr, "overtcms migrate error: %v\n", err)
			return 1
		}
		return 0
	case "export":
		if err := runExport(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			fmt.Fprintf(os.Stderr, "overtcms export error: %v\n", err)
			return 1
		}
		return 0
	case "import":
		if err := runImport(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			fmt.Fprintf(os.Stderr, "overtcms import error: %v\n", err)
			return 1
		}
		return 0
	case "reset-password":
		if err := runResetPassword(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			fmt.Fprintf(os.Stderr, "overtcms reset-password error: %v\n", err)
			return 1
		}
		return 0
	case "create-delivery-key":
		if err := runCreateDeliveryKey(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			fmt.Fprintf(os.Stderr, "overtcms create-delivery-key error: %v\n", err)
			return 1
		}
		return 0
	case "rotate-secrets":
		if err := runRotateSecrets(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			fmt.Fprintf(os.Stderr, "overtcms rotate-secrets error: %v\n", err)
			return 1
		}
		return 0
	case "codegen":
		if err := runCodegen(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			fmt.Fprintf(os.Stderr, "overtcms codegen error: %v\n", err)
			if errors.Is(err, errCodegenDrift) {
				return 2
			}
			return 1
		}
		return 0
	case "schema":
		return runSchema(args[1:])
	case "reindex":
		if err := runReindex(args[1:]); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			fmt.Fprintf(os.Stderr, "overtcms reindex error: %v\n", err)
			return 1
		}
		return 0
	case "version":
		if hasHelpFlag(args[1:]) {
			fmt.Fprintln(os.Stderr, "Usage: overtcms version\n\nPrint version and runtime build information.")
			return 0
		}
		fmt.Printf("overtcms %s (%s, %s/%s)\n", core.Version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return 0
	case "-h", "--help", "-help", "help":
		printUsage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", args[0])
		printUsage()
		return 1
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `OvertCMS Core — Pure-Go Headless CMS Engine

Usage:
  overtcms <command> [flags]

Commands:
  serve     Run migrations, bootstrap default site, and start configured HTTP/worker planes
  migrate   Run database migrations and exit
  export          Export a site's schema, media metadata, entries, and redirects as portable NDJSON
  import          Import a portable NDJSON archive into a site (supports --dry-run)
  reset-password      Break-glass password (and optional MFA) reset for a local user
  create-delivery-key Mint a read-only Delivery API key (public_read / delivery:read) for a frontend client
  rotate-secrets  Re-encrypt TOTP and webhook secrets from OVERTCMS_PREVIOUS_SECRET_KEY to OVERTCMS_SECRET_KEY
  codegen         Generate TypeScript types from a site schema (file, remote URL, or local DB)
  schema          Declarative GitOps schema sync: pull, diff, or apply a JSON schema file
  reindex         Rebuild entry field indexes (including _blocks) for a site
  version         Print version and runtime build information`)
}

func openStore(ctx context.Context, cfg config.Config) (store.Store, error) {
	switch cfg.DBDriver {
	case config.DriverSQLite:
		return sqlite.Open(ctx, cfg.DBDSN)
	case config.DriverPostgres:
		return postgres.OpenWithOptions(ctx, cfg.DBDSN, postgres.PoolOptions{
			MaxConns:         cfg.DBMaxConns,
			MinConns:         cfg.DBMinConns,
			MaxConnLifetime:  cfg.DBMaxConnLifetime,
			MigrationTimeout: cfg.DBMigrationTimeout,
		})
	default:
		return nil, fmt.Errorf("unsupported db driver %q", cfg.DBDriver)
	}
}

// hasHelpFlag reports whether args contains -h, --help, or -help before any "--" terminator.
func hasHelpFlag(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "-h" || a == "--help" || a == "-help" {
			return true
		}
	}
	return false
}

// openExistingStore opens a store for read-only CLI commands without creating an empty
// SQLite database file on disk, rewriting a 0-byte file, or flipping rollback-journal DBs to WAL.
func openExistingStore(ctx context.Context, cfg config.Config) (store.Store, error) {
	if cfg.DBDriver == config.DriverSQLite {
		return sqlite.OpenReadOnly(ctx, cfg.DBDSN)
	}
	return openStore(ctx, cfg)
}

func runMigrate(args []string) error {
	if hasHelpFlag(args) {
		fmt.Fprintln(os.Stderr, `Run database schema migrations and exit.

Usage:
  overtcms migrate [database flags]

Uses standard database flags/env vars (--db-driver, --db-dsn, --db-migration-timeout).`)
		return flag.ErrHelp
	}
	cfg, err := config.LoadWithLookup(args, os.LookupEnv)
	if err != nil {
		return err
	}
	logger := cfg.NewLogger(os.Stdout)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	st, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	if err := st.Migrate(ctx); err != nil {
		return err
	}

	logger.Info("migrations_completed", slog.String("driver", st.Driver()))
	return nil
}

// notifyContextWithForceExit returns a context canceled on SIGINT/SIGTERM and restores
// default OS signal handling immediately when the first signal arrives so a second
// SIGINT/SIGTERM during graceful shutdown forces immediate process termination.
func notifyContextWithForceExit(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, stop := signal.NotifyContext(parent, syscall.SIGINT, syscall.SIGTERM)
	done := make(chan struct{})
	var closeOnce sync.Once
	go func() {
		select {
		case <-ctx.Done():
			stop()
		case <-done:
		}
	}()
	return ctx, func() {
		stop()
		closeOnce.Do(func() { close(done) })
	}
}

func runServe(args []string) error {
	if hasHelpFlag(args) {
		fmt.Fprintln(os.Stderr, `Run migrations, bootstrap default site, and start configured HTTP/worker planes.

Usage:
  overtcms serve [flags]

Key flags (all configurable via OVERTCMS_* environment variables):
  --db-driver <sqlite|postgres>         Database driver (default: sqlite)
  --db-dsn <dsn>                        Database DSN (default: ./.data/overtcms.db)
  --planes <list>                       Enabled planes: delivery,agent,admin,worker
  --bind <addr>                         Combined HTTP bind address (default: :8080)
  --secret-key <secret>                 32+ byte secret key (prefer OVERTCMS_SECRET_KEY)
  --media-max-concurrent-streams <n>    Global delivery media stream cap (default: 256)`)
		return flag.ErrHelp
	}
	cfg, err := config.LoadWithLookup(args, os.LookupEnv)
	if err != nil {
		return err
	}
	logger := cfg.NewLogger(os.Stdout)

	ctx, stop := notifyContextWithForceExit(context.Background())
	defer stop()

	st, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	if err := st.Migrate(ctx); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}

	engine, err := core.NewEngineWithError(st, cfg, logger)
	if err != nil {
		return fmt.Errorf("init engine: %w", err)
	}
	defer func() { _ = engine.Close() }()
	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		return fmt.Errorf("bootstrap default site: %w", err)
	}

	// Auto-verify configured outbound SMTP asynchronously on startup so invitations,
	// security alerts, and password-reset emails work immediately without manual UI verification.
	// Tracked with a WaitGroup and canceled before engine.Close()/st.Close() run (LIFO defer order).
	var smtpWG sync.WaitGroup
	smtpCtx, cancelSMTP := context.WithCancel(ctx)
	defer func() {
		cancelSMTP()
		smtpWG.Wait()
	}()
	if cfg.SMTPHost != "" && cfg.SMTPFrom != "" {
		smtpWG.Add(1)
		go func() {
			defer smtpWG.Done()
			vctx, cancel := context.WithTimeout(smtpCtx, 15*time.Second)
			defer cancel()
			if _, _, err := engine.VerifySMTP(vctx, domain.Actor{Kind: domain.ActorKindSystem, ID: "startup", Name: "Startup"}, ""); err != nil {
				logger.Warn("startup_smtp_verification_failed", slog.Any("error", err))
			} else {
				logger.Info("startup_smtp_verified", slog.String("host", cfg.SMTPHost))
			}
		}()
	}

	srv, err := server.New(engine, cfg, logger)
	if err != nil {
		return fmt.Errorf("init server: %w", err)
	}

	logger.Info("overtcms_starting",
		slog.String("version", engine.Version()),
		slog.String("driver", st.Driver()),
		slog.Any("planes", cfg.Planes),
		slog.Bool("split_mode", cfg.IsSplitMode()),
	)

	if err := srv.Run(ctx); err != nil {
		return err
	}

	logger.Info("overtcms_stopped")
	return nil
}

func runReindex(args []string) error {
	if hasHelpFlag(args) {
		fmt.Fprintln(os.Stderr, `Rebuild entry field indexes (including _blocks) for a site.

Usage:
  overtcms reindex [--site <slug>] [database flags]`)
		return flag.ErrHelp
	}
	var (
		siteSlug  string
		remaining []string
	)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) {
				remaining = append(remaining, args[i:]...)
			}
			break
		}
		switch {
		case arg == "--site" || arg == "-site":
			v, fErr := nextFlagValue(args, arg, &i, false)
			if fErr != nil {
				return fmt.Errorf("reindex: %w", fErr)
			}
			siteSlug = v
		case strings.HasPrefix(arg, "--site=") || strings.HasPrefix(arg, "-site="):
			v, fErr := equalFlagValue(arg)
			if fErr != nil {
				return fmt.Errorf("reindex: %w", fErr)
			}
			siteSlug = v
		case arg == "--dry-run", strings.HasPrefix(arg, "--dry-run="), arg == "--out", strings.HasPrefix(arg, "--out="):
			return fmt.Errorf("reindex: flag %q is not supported by overtcms reindex", arg)
		default:
			remaining = append(remaining, arg)
		}
	}
	cfg, err := config.LoadWithLookup(remaining, os.LookupEnv)
	if err != nil {
		return err
	}
	logger := cfg.NewLogger(os.Stderr)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	st, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	if err := st.Migrate(ctx); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	engine, err := core.NewEngineWithError(st, cfg, logger)
	if err != nil {
		return fmt.Errorf("init engine: %w", err)
	}
	defer func() { _ = engine.Close() }()

	if siteSlug == "" {
		if site, sErr := engine.GetDefaultSite(ctx); sErr == nil && site != nil {
			siteSlug = site.Slug
		} else {
			siteSlug = engine.DefaultSiteSlug()
		}
	}
	summary, err := engine.ReindexSiteEntries(ctx, siteSlug)
	if err != nil {
		return err
	}
	b, _ := json.MarshalIndent(summary, "", "  ")
	fmt.Println(string(b))
	return nil
}

func runExport(args []string) error {
	if hasHelpFlag(args) {
		fmt.Fprintln(os.Stderr, `Export a site's (or all sites') schema, media metadata, entries, and redirects as portable NDJSON.

Usage:
  overtcms export [--site <slug> | --all-sites] [--out <path|->] [database flags]`)
		return flag.ErrHelp
	}
	siteSlug, outPath, _, allSites, remaining, err := splitPortableFlags(args, true)
	if err != nil {
		return err
	}
	cfg, err := config.LoadWithLookup(remaining, os.LookupEnv)
	if err != nil {
		return err
	}
	logger := cfg.NewLogger(os.Stderr)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	st, err := openExistingStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	engine, err := core.NewEngineWithError(st, cfg, logger)
	if err != nil {
		return fmt.Errorf("init engine: %w", err)
	}
	defer func() { _ = engine.Close() }()
	if siteSlug == "" {
		if site, sErr := engine.GetDefaultSite(ctx); sErr == nil && site != nil {
			siteSlug = site.Slug
		} else {
			siteSlug = engine.DefaultSiteSlug()
		}
	}

	var w io.Writer = os.Stdout
	var tmpFile *os.File
	var tmpPath string
	committed := false
	if outPath != "" && outPath != "-" {
		dir := filepath.Dir(outPath)
		f, err := os.CreateTemp(dir, ".overtcms-export-*.tmp")
		if err != nil {
			return fmt.Errorf("create temp output file for %q: %w", outPath, err)
		}
		tmpPath = f.Name()
		defer func() {
			if !committed && tmpPath != "" {
				_ = os.Remove(tmpPath) //nolint:gosec // operator-supplied CLI --out temp file cleanup
			}
		}()
		if err := f.Chmod(0o600); err != nil {
			_ = f.Close()
			return fmt.Errorf("chmod temp output file %q: %w", tmpPath, err)
		}
		tmpFile = f
		w = f
	}

	exportCtx := core.WithActor(ctx, domain.Actor{Kind: domain.ActorKindSystem, ID: "cli-export", Name: "CLI Export"})
	var summary any
	if allSites {
		summary, err = engine.ExportAllSitesNDJSON(exportCtx, w)
	} else {
		summary, err = engine.ExportSiteNDJSON(exportCtx, siteSlug, w)
	}
	if tmpFile != nil {
		var syncErr error
		if err == nil {
			syncErr = tmpFile.Sync()
		}
		closeErr := tmpFile.Close()
		if err != nil {
			return err
		}
		if syncErr != nil {
			return fmt.Errorf("sync output file %q: %w", outPath, syncErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close output file %q: %w", outPath, closeErr)
		}
		if err := os.Rename(tmpPath, outPath); err != nil { //nolint:gosec // operator-supplied CLI --out destination
			return fmt.Errorf("commit output file %q: %w", outPath, err)
		}
		committed = true
	} else if err != nil {
		return err
	}

	if tmpFile != nil {
		b, _ := json.MarshalIndent(summary, "", "  ")
		fmt.Println(string(b))
	}
	return nil
}

func runImport(args []string) error {
	if hasHelpFlag(args) {
		fmt.Fprintln(os.Stderr, `Import a portable NDJSON archive into a site (or all sites).

Usage:
  overtcms import [--site <slug> | --all-sites] [--in <path|->] [--dry-run] [database flags]`)
		return flag.ErrHelp
	}
	siteSlug, inPath, dryRun, allSites, remaining, err := splitPortableFlags(args, false)
	if err != nil {
		return err
	}
	cfg, err := config.LoadWithLookup(remaining, os.LookupEnv)
	if err != nil {
		return err
	}
	logger := cfg.NewLogger(os.Stderr)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	var st store.Store
	if dryRun {
		st, err = openExistingStore(ctx, cfg)
	} else {
		st, err = openStore(ctx, cfg)
	}
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	engine, err := core.NewEngineWithError(st, cfg, logger)
	if err != nil {
		return fmt.Errorf("init engine: %w", err)
	}
	defer func() { _ = engine.Close() }()
	if !dryRun {
		if err := st.Migrate(ctx); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
		if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
			return fmt.Errorf("bootstrap default site: %w", err)
		}
	}
	if siteSlug == "" {
		if site, sErr := engine.GetDefaultSite(ctx); sErr == nil && site != nil {
			siteSlug = site.Slug
		} else {
			siteSlug = engine.DefaultSiteSlug()
		}
	}

	var r io.Reader = os.Stdin
	if inPath != "" && inPath != "-" {
		f, err := os.Open(inPath) //nolint:gosec // operator-supplied CLI --in archive path
		if err != nil {
			return fmt.Errorf("open input file %q: %w", inPath, err)
		}
		defer func() { _ = f.Close() }()
		r = f
	}

	importCtx := core.WithActor(ctx, domain.Actor{Kind: domain.ActorKindSystem, ID: "cli-import", Name: "CLI Import"})
	if allSites {
		summaries, err := engine.ImportAllSitesNDJSON(importCtx, "", r, dryRun)
		if len(summaries) > 0 {
			b, _ := json.MarshalIndent(summaries, "", "  ")
			fmt.Println(string(b))
		}
		return err
	}
	summaries, err := engine.ImportAllSitesNDJSON(importCtx, siteSlug, r, dryRun)
	if len(summaries) == 1 && summaries[0] != nil {
		b, _ := json.MarshalIndent(summaries[0], "", "  ")
		fmt.Println(string(b))
	} else if len(summaries) > 1 {
		b, _ := json.MarshalIndent(summaries, "", "  ")
		fmt.Println(string(b))
	}
	return err
}

// splitPortableFlags extracts --site, --all-sites, --out (export only), --in (import only), and --dry-run
// from CLI args while passing all standard DB/config flags through to config.Load.
func splitPortableFlags(args []string, isExport bool) (site, filePath string, dryRun, allSites bool, remaining []string, err error) {
	remaining = make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) {
				remaining = append(remaining, args[i:]...)
			}
			break
		}
		switch {
		case arg == "--all-sites" || arg == "-all-sites":
			allSites = true
		case strings.HasPrefix(arg, "--all-sites="):
			parsed, pErr := strconv.ParseBool(strings.TrimPrefix(arg, "--all-sites="))
			if pErr != nil {
				return "", "", false, false, nil, fmt.Errorf("invalid --all-sites value: %w", pErr)
			}
			allSites = parsed
		case arg == "--site" || arg == "-site":
			v, fErr := nextFlagValue(args, arg, &i, false)
			if fErr != nil {
				return "", "", false, false, nil, fErr
			}
			site = v
		case strings.HasPrefix(arg, "--site=") || strings.HasPrefix(arg, "-site="):
			v, fErr := equalFlagValue(arg)
			if fErr != nil {
				return "", "", false, false, nil, fErr
			}
			site = v

		case arg == "--out" || arg == "-out":
			if !isExport {
				return "", "", false, false, nil, fmt.Errorf("flag %s is only valid for export (use --in for import)", arg)
			}
			v, fErr := nextFlagValue(args, arg, &i, true)
			if fErr != nil {
				return "", "", false, false, nil, fErr
			}
			filePath = v
		case strings.HasPrefix(arg, "--out=") || strings.HasPrefix(arg, "-out="):
			if !isExport {
				return "", "", false, false, nil, fmt.Errorf("flag %s is only valid for export (use --in for import)", arg)
			}
			v, fErr := equalFlagValue(arg)
			if fErr != nil {
				return "", "", false, false, nil, fErr
			}
			filePath = v

		case arg == "--in" || arg == "-in":
			if isExport {
				return "", "", false, false, nil, fmt.Errorf("flag %s is only valid for import (use --out for export)", arg)
			}
			v, fErr := nextFlagValue(args, arg, &i, true)
			if fErr != nil {
				return "", "", false, false, nil, fErr
			}
			filePath = v
		case strings.HasPrefix(arg, "--in=") || strings.HasPrefix(arg, "-in="):
			if isExport {
				return "", "", false, false, nil, fmt.Errorf("flag %s is only valid for import (use --out for export)", arg)
			}
			v, fErr := equalFlagValue(arg)
			if fErr != nil {
				return "", "", false, false, nil, fErr
			}
			filePath = v

		case arg == "--dry-run" || arg == "-dry-run":
			if isExport {
				return "", "", false, false, nil, fmt.Errorf("flag %s is only valid for import", arg)
			}
			dryRun = true
		case strings.HasPrefix(arg, "--dry-run="):
			if isExport {
				return "", "", false, false, nil, fmt.Errorf("flag %s is only valid for import", arg)
			}
			parsed, pErr := strconv.ParseBool(strings.TrimPrefix(arg, "--dry-run="))
			if pErr != nil {
				return "", "", false, false, nil, fmt.Errorf("invalid --dry-run value: %w", pErr)
			}
			dryRun = parsed
		case strings.HasPrefix(arg, "-dry-run="):
			if isExport {
				return "", "", false, false, nil, fmt.Errorf("flag %s is only valid for import", arg)
			}
			parsed, pErr := strconv.ParseBool(strings.TrimPrefix(arg, "-dry-run="))
			if pErr != nil {
				return "", "", false, false, nil, fmt.Errorf("invalid -dry-run value: %w", pErr)
			}
			dryRun = parsed

		default:
			remaining = append(remaining, arg)
		}
	}
	return site, filePath, dryRun, allSites, remaining, nil
}

func runResetPassword(args []string) error {
	if hasHelpFlag(args) {
		fmt.Fprintln(os.Stderr, `Break-glass password (and optional MFA) reset for a local user.

Usage:
  overtcms reset-password --email <email> [--password <pass>] [--clear-mfa] [--json] [database flags]`)
		return flag.ErrHelp
	}
	var (
		email     string
		password  string
		clearMFA  bool
		jsonOut   bool
		remaining []string
	)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) {
				remaining = append(remaining, args[i:]...)
			}
			break
		}
		switch {
		case arg == "--email" || arg == "-email":
			v, fErr := nextFlagValue(args, arg, &i, false)
			if fErr != nil {
				return fErr
			}
			email = v
		case strings.HasPrefix(arg, "--email=") || strings.HasPrefix(arg, "-email="):
			v, fErr := equalFlagValue(arg)
			if fErr != nil {
				return fErr
			}
			email = v
		case arg == "--password" || arg == "-password":
			v, fErr := nextSecretFlagValue(args, arg, &i)
			if fErr != nil {
				return fErr
			}
			password = v
		case strings.HasPrefix(arg, "--password=") || strings.HasPrefix(arg, "-password="):
			parts := strings.SplitN(arg, "=", 2)
			if !hasVisiblePasswordChar(parts[1]) {
				return fmt.Errorf("flag %s requires a non-empty visible value", parts[0])
			}
			password = parts[1]
		case arg == "--clear-mfa" || arg == "-clear-mfa" || strings.HasPrefix(arg, "--clear-mfa=") || strings.HasPrefix(arg, "-clear-mfa="):
			_, b, _, pErr := parseBoolFlag(arg)
			if pErr != nil {
				return pErr
			}
			clearMFA = b
		case arg == "--json" || arg == "-json" || strings.HasPrefix(arg, "--json=") || strings.HasPrefix(arg, "-json="):
			_, b, _, pErr := parseBoolFlag(arg)
			if pErr != nil {
				return pErr
			}
			jsonOut = b
		default:
			remaining = append(remaining, arg)
		}
	}
	if email == "" {
		return fmt.Errorf("--email is required (usage: overtcms reset-password --email <email> [--password <pass>] [--clear-mfa] [--json])")
	}

	cfg, err := config.LoadWithLookup(remaining, os.LookupEnv)
	if err != nil {
		return err
	}
	logger := cfg.NewLogger(os.Stderr)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	st, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	if err := st.Migrate(ctx); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	engine, err := core.NewEngineWithError(st, cfg, logger)
	if err != nil {
		return fmt.Errorf("init engine: %w", err)
	}
	defer func() { _ = engine.Close() }()

	res, err := engine.ResetPasswordCLI(ctx, core.ResetPasswordCLIInput{
		Email:    email,
		Password: password,
		ClearMFA: clearMFA,
	})
	if err != nil {
		return err
	}
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		return enc.Encode(res) //nolint:gosec // intentional break-glass CLI --json output of temporary reset password
	}
	fmt.Printf("Password reset for %s (%s)\n", res.Email, res.Role)
	if res.Generated {
		fmt.Printf("Temporary password (shown once): %s\n", res.Password)
	}
	if res.MFACleared {
		fmt.Println("Two-factor authentication (TOTP & passkeys) cleared.")
	}
	fmt.Println("All active sessions revoked.")
	return nil
}

func runCreateDeliveryKey(args []string) error {
	if hasHelpFlag(args) {
		fmt.Fprintln(os.Stderr, `Mint a strictly read-only Delivery API key (preset=public_read, scope=delivery:read) for a hosted or external frontend client.

Usage:
  overtcms create-delivery-key [--name <label>] [--site <slug>] [--json] [database flags]`)
		return flag.ErrHelp
	}
	var (
		name      string
		siteSlug  string
		jsonOut   bool
		remaining []string
	)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) {
				remaining = append(remaining, args[i:]...)
			}
			break
		}
		switch {
		case arg == "--name" || arg == "-name":
			v, fErr := nextFlagValue(args, arg, &i, false)
			if fErr != nil {
				return fErr
			}
			name = v
		case strings.HasPrefix(arg, "--name=") || strings.HasPrefix(arg, "-name="):
			v, fErr := equalFlagValue(arg)
			if fErr != nil {
				return fErr
			}
			name = v
		case arg == "--site" || arg == "-site":
			v, fErr := nextFlagValue(args, arg, &i, false)
			if fErr != nil {
				return fErr
			}
			siteSlug = v
		case strings.HasPrefix(arg, "--site=") || strings.HasPrefix(arg, "-site="):
			v, fErr := equalFlagValue(arg)
			if fErr != nil {
				return fErr
			}
			siteSlug = v
		case arg == "--json" || arg == "-json" || strings.HasPrefix(arg, "--json=") || strings.HasPrefix(arg, "-json="):
			_, b, _, pErr := parseBoolFlag(arg)
			if pErr != nil {
				return pErr
			}
			jsonOut = b
		default:
			remaining = append(remaining, arg)
		}
	}
	if strings.TrimSpace(name) == "" {
		name = "Hosted Client Delivery Key"
	}

	cfg, err := config.LoadWithLookup(remaining, os.LookupEnv)
	if err != nil {
		return err
	}
	if strings.TrimSpace(siteSlug) == "" {
		siteSlug = cfg.DefaultSiteSlug
	}
	if strings.TrimSpace(siteSlug) == "" {
		siteSlug = "default"
	}
	logger := cfg.NewLogger(os.Stderr)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	st, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	if err := st.Migrate(ctx); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	engine, err := core.NewEngineWithError(st, cfg, logger)
	if err != nil {
		return fmt.Errorf("init engine: %w", err)
	}
	defer func() { _ = engine.Close() }()

	if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
		return fmt.Errorf("bootstrap default site: %w", err)
	}

	res, err := engine.CreateAPIKey(ctx, siteSlug, domain.Actor{
		Kind: domain.ActorKindSystem,
		ID:   "cli:create-delivery-key",
		Name: "CLI Delivery Key Provisioner",
	}, core.CreateAPIKeyInput{
		Name:   name,
		Preset: auth.PresetPublicRead,
		Scopes: []string{auth.ScopeDeliveryRead},
	})
	if err != nil {
		return err
	}
	out := map[string]any{
		"keyId":        res.APIKey.ID,
		"name":         res.APIKey.Name,
		"prefix":       res.APIKey.KeyPrefix,
		"preset":       res.APIKey.Preset,
		"siteSlug":     siteSlug,
		"plaintextKey": res.PlaintextKey,
	}
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		return enc.Encode(out) //nolint:gosec // intentional CLI --json output of newly minted read-only delivery key
	}
	fmt.Printf("Created read-only Delivery API key %q (%s) for site %q\n", res.APIKey.Name, res.APIKey.ID, siteSlug)
	fmt.Printf("Delivery API Key (shown once): %s\n", res.PlaintextKey)
	return nil
}

func runRotateSecrets(args []string) error {
	if hasHelpFlag(args) {
		fmt.Fprintln(os.Stderr, `Re-encrypt stored TOTP and webhook secrets from OVERTCMS_PREVIOUS_SECRET_KEY to OVERTCMS_SECRET_KEY.

Usage:
  overtcms rotate-secrets [--json] [database flags]`)
		return flag.ErrHelp
	}
	jsonOut := false
	remaining := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) {
				remaining = append(remaining, args[i:]...)
			}
			break
		}
		if arg == "--json" || arg == "-json" || strings.HasPrefix(arg, "--json=") || strings.HasPrefix(arg, "-json=") {
			_, b, _, pErr := parseBoolFlag(arg)
			if pErr != nil {
				return pErr
			}
			jsonOut = b
			continue
		}
		remaining = append(remaining, arg)
	}

	cfg, err := config.LoadWithLookup(remaining, os.LookupEnv)
	if err != nil {
		return err
	}
	logger := cfg.NewLogger(os.Stderr)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	st, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	if err := st.Migrate(ctx); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	engine, err := core.NewEngineWithError(st, cfg, logger)
	if err != nil {
		return fmt.Errorf("init engine: %w", err)
	}
	defer func() { _ = engine.Close() }()

	summary, err := engine.RotateEncryptedSecrets(ctx)
	if summary != nil {
		if jsonOut {
			_ = json.NewEncoder(os.Stdout).Encode(summary)
		} else {
			fmt.Printf("Rotated encrypted secrets to current OVERTCMS_SECRET_KEY: totp=%d pending_totp=%d webhooks=%d already_current=%d failed=%d\n",
				summary.TOTPSecretsRotated, summary.PendingTOTPSecretsRotated, summary.WebhookSecretsRotated, summary.AlreadyCurrent, summary.FailedCount)
			fmt.Println("Note: API key HMAC hashes migrate lazily on next authenticated request while OVERTCMS_PREVIOUS_SECRET_KEY remains set.")
		}
	}
	if err != nil {
		return err
	}
	return nil
}

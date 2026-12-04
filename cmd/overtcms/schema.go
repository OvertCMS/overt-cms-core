package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/schemasync"
)

var errSchemaDiffDetected = errors.New("schema differences detected")

type schemaFlags struct {
	filePath      string
	outPath       string
	url           string
	apiKey        string
	siteSlug      string
	dryRun        bool
	allowBreaking bool
	prune         bool
	asJSON        bool
	exitCode      bool
	ifFingerprint string
	help          bool

	setFile          bool
	setOut           bool
	setAPIKey        bool
	setDryRun        bool
	setAllowBreaking bool
	setPrune         bool
	setJSON          bool
	setExitCode      bool
	setIfFingerprint bool
}

func printSchemaUsage() {
	fmt.Fprintln(os.Stderr, `Declarative schema GitOps synchronization for OvertCMS Core.

Usage:
  overtcms schema <pull|diff|apply> [flags]

Subcommands:
  pull    Export the current site schema to a clean declarative JSON file
  diff    Show planned schema changes between a local file and target site
  apply   Converge the target site schema to match a local declarative file

Target Options (defaults to local database via standard DB flags/env):
  --url <base-url>        Target a running OvertCMS Agent Plane (or OVERTCMS_URL env var)
  --api-key <key>         Bearer API key for --url (or OVERTCMS_API_KEY env var)
  --site <slug>           Site slug (default: default site)

Subcommand Flags:
  --out <path>            Output path for 'pull' (stdout if omitted or "-")
  --file <path>           Declarative schema JSON file for 'diff' and 'apply'
  --dry-run               Compute and print the plan without mutating ('apply')
  --allow-breaking        Confirm breaking schema changes or deletions ('apply')
  --prune                 Delete remote post types/components absent from --file ('diff', 'apply')
  --if-fingerprint <fp>   Fail apply if current schema fingerprint does not match <fp>
  --json                  Print machine-readable JSON output ('diff', 'apply')
  --exit-code             Exit with status 2 when 'diff' detects changes (CI drift check)`)
}

func parseSchemaFlags(args []string) (schemaFlags, []string, error) {
	var opts schemaFlags
	remaining := make([]string, 0, len(args))

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) {
				for j := i; j < len(args); j++ {
					remaining = append(remaining, args[j])
				}
			}
			break
		}
		switch {
		case arg == "-h" || arg == "--help" || arg == "-help" || arg == "help":
			opts.help = true
		case arg == "--file" || arg == "-file" || arg == "-f":
			v, err := nextFlagValue(args, arg, &i, false)
			if err != nil {
				return opts, nil, err
			}
			opts.filePath = v
			opts.setFile = true
		case strings.HasPrefix(arg, "--file=") || strings.HasPrefix(arg, "-file="):
			v, err := equalFlagValue(arg)
			if err != nil {
				return opts, nil, err
			}
			opts.filePath = v
			opts.setFile = true

		case arg == "--out" || arg == "-out" || arg == "-o":
			v, err := nextFlagValue(args, arg, &i, true)
			if err != nil {
				return opts, nil, err
			}
			opts.outPath = v
			opts.setOut = true
		case strings.HasPrefix(arg, "--out=") || strings.HasPrefix(arg, "-out="):
			v, err := equalFlagValue(arg)
			if err != nil {
				return opts, nil, err
			}
			opts.outPath = v
			opts.setOut = true

		case arg == "--url" || arg == "-url":
			v, err := nextFlagValue(args, arg, &i, false)
			if err != nil {
				return opts, nil, err
			}
			opts.url = v
		case strings.HasPrefix(arg, "--url=") || strings.HasPrefix(arg, "-url="):
			v, err := equalFlagValue(arg)
			if err != nil {
				return opts, nil, err
			}
			opts.url = v

		case arg == "--api-key" || arg == "-api-key":
			v, err := nextSecretFlagValue(args, arg, &i)
			if err != nil {
				return opts, nil, err
			}
			opts.apiKey = strings.TrimSpace(v)
			opts.setAPIKey = true
		case strings.HasPrefix(arg, "--api-key=") || strings.HasPrefix(arg, "-api-key="):
			v, err := equalFlagValue(arg)
			if err != nil {
				return opts, nil, err
			}
			opts.apiKey = v
			opts.setAPIKey = true

		case arg == "--site" || arg == "-site":
			v, err := nextFlagValue(args, arg, &i, false)
			if err != nil {
				return opts, nil, err
			}
			opts.siteSlug = v
		case strings.HasPrefix(arg, "--site=") || strings.HasPrefix(arg, "-site="):
			v, err := equalFlagValue(arg)
			if err != nil {
				return opts, nil, err
			}
			opts.siteSlug = v

		case arg == "--if-fingerprint" || arg == "-if-fingerprint":
			v, err := nextFlagValue(args, arg, &i, false)
			if err != nil {
				return opts, nil, err
			}
			opts.ifFingerprint = v
			opts.setIfFingerprint = true
		case strings.HasPrefix(arg, "--if-fingerprint=") || strings.HasPrefix(arg, "-if-fingerprint="):
			v, err := equalFlagValue(arg)
			if err != nil {
				return opts, nil, err
			}
			opts.ifFingerprint = v
			opts.setIfFingerprint = true

		case arg == "--dry-run" || arg == "-dry-run" || strings.HasPrefix(arg, "--dry-run=") || strings.HasPrefix(arg, "-dry-run="):
			_, b, _, err := parseBoolFlag(arg)
			if err != nil {
				return opts, nil, err
			}
			opts.dryRun = b
			opts.setDryRun = true
		case arg == "--allow-breaking" || arg == "-allow-breaking" || strings.HasPrefix(arg, "--allow-breaking=") || strings.HasPrefix(arg, "-allow-breaking="):
			_, b, _, err := parseBoolFlag(arg)
			if err != nil {
				return opts, nil, err
			}
			opts.allowBreaking = b
			opts.setAllowBreaking = true
		case arg == "--prune" || arg == "-prune" || strings.HasPrefix(arg, "--prune=") || strings.HasPrefix(arg, "-prune="):
			_, b, _, err := parseBoolFlag(arg)
			if err != nil {
				return opts, nil, err
			}
			opts.prune = b
			opts.setPrune = true
		case arg == "--json" || arg == "-json" || strings.HasPrefix(arg, "--json=") || strings.HasPrefix(arg, "-json="):
			_, b, _, err := parseBoolFlag(arg)
			if err != nil {
				return opts, nil, err
			}
			opts.asJSON = b
			opts.setJSON = true
		case arg == "--exit-code" || arg == "-exit-code" || strings.HasPrefix(arg, "--exit-code=") || strings.HasPrefix(arg, "-exit-code="):
			_, b, _, err := parseBoolFlag(arg)
			if err != nil {
				return opts, nil, err
			}
			opts.exitCode = b
			opts.setExitCode = true
		default:
			remaining = append(remaining, arg)
		}
	}

	if opts.help {
		return opts, remaining, nil
	}

	if opts.url == "" {
		if envURL := strings.TrimSpace(os.Getenv("OVERTCMS_URL")); envURL != "" {
			opts.url = envURL
		}
	}
	if opts.apiKey == "" {
		opts.apiKey = strings.TrimSpace(os.Getenv("OVERTCMS_API_KEY"))
	}
	if opts.apiKey != "" && opts.url == "" {
		return opts, nil, errors.New("--api-key / OVERTCMS_API_KEY requires --url (or OVERTCMS_URL)")
	}
	if opts.url != "" && len(remaining) > 0 {
		return opts, nil, fmt.Errorf("unexpected flag or argument (%d unexpected token(s))", len(remaining))
	}
	return opts, remaining, nil
}

func validateSchemaSubcommandFlags(sub string, opts schemaFlags) error {
	var disallowed []string
	check := func(set bool, name string) {
		if set {
			disallowed = append(disallowed, name)
		}
	}
	switch sub {
	case "pull":
		check(opts.setFile, "--file")
		check(opts.setDryRun, "--dry-run")
		check(opts.setAllowBreaking, "--allow-breaking")
		check(opts.setPrune, "--prune")
		check(opts.setIfFingerprint, "--if-fingerprint")
		check(opts.setJSON, "--json")
		check(opts.setExitCode, "--exit-code")
	case "diff":
		check(opts.setOut, "--out")
		check(opts.setDryRun, "--dry-run")
		check(opts.setAllowBreaking, "--allow-breaking")
		check(opts.setIfFingerprint, "--if-fingerprint")
	case "apply":
		check(opts.setOut, "--out")
		check(opts.setExitCode, "--exit-code")
	}
	if len(disallowed) > 0 {
		return fmt.Errorf("flag(s) %s are not supported by 'schema %s'", strings.Join(disallowed, ", "), sub)
	}
	return nil
}

func runSchema(args []string) int {
	if len(args) == 0 {
		printSchemaUsage()
		return 1
	}
	sub := args[0]
	if sub == "-h" || sub == "--help" || sub == "-help" || sub == "help" {
		printSchemaUsage()
		return 0
	}
	if sub != "pull" && sub != "diff" && sub != "apply" {
		fmt.Fprintf(os.Stderr, "unknown schema subcommand %q\n\n", sub)
		printSchemaUsage()
		return 1
	}

	opts, remaining, err := parseSchemaFlags(args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "overtcms schema %s error: %v\n", sub, err)
		return 1
	}
	if opts.help {
		printSchemaUsage()
		return 0
	}
	if err := validateSchemaSubcommandFlags(sub, opts); err != nil {
		fmt.Fprintf(os.Stderr, "overtcms schema %s error: %v\n", sub, err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	switch sub {
	case "pull":
		if err := runSchemaPull(ctx, opts, remaining); err != nil {
			fmt.Fprintf(os.Stderr, "overtcms schema pull error: %v\n", err)
			return 1
		}
		return 0
	case "diff":
		err := runSchemaDiff(ctx, opts, remaining)
		if errors.Is(err, errSchemaDiffDetected) {
			return 2
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "overtcms schema diff error: %v\n", err)
			return 1
		}
		return 0
	case "apply":
		if err := runSchemaApply(ctx, opts, remaining); err != nil {
			fmt.Fprintf(os.Stderr, "overtcms schema apply error: %v\n", err)
			return 1
		}
		return 0
	default:
		return 1
	}
}

func openSchemaSyncTarget(ctx context.Context, opts schemaFlags, remaining []string, migrateAndBootstrap bool) (schemasync.Target, func(), error) {
	if opts.url != "" {
		target, err := schemasync.NewHTTPTarget(opts.url, opts.apiKey, opts.siteSlug)
		if err != nil {
			return nil, func() {}, err
		}
		return target, func() {}, nil
	}

	cfg, err := config.LoadWithLookup(remaining, os.LookupEnv)
	if err != nil {
		return nil, func() {}, err
	}
	logger := cfg.NewLogger(os.Stderr)
	openFn := openExistingStore
	if migrateAndBootstrap {
		openFn = openStore
	}
	st, err := openFn(ctx, cfg)
	if err != nil {
		return nil, func() {}, err
	}
	engine, closeEngine, err := initCLIEngine(st, cfg, logger) //nolint:contextcheck // engine manages its own lifecycle context closed via closeEngine
	if err != nil {
		_ = st.Close()
		return nil, func() {}, err
	}
	cleanup := func() {
		closeEngine()
		_ = st.Close()
	}

	if migrateAndBootstrap {
		if err := st.Migrate(ctx); err != nil {
			cleanup()
			return nil, func() {}, fmt.Errorf("migrate: %w", err)
		}
		if _, _, err := engine.BootstrapDefaultSite(ctx); err != nil {
			cleanup()
			return nil, func() {}, fmt.Errorf("bootstrap default site: %w", err)
		}
	}

	siteSlug := opts.siteSlug
	if siteSlug == "" {
		if site, sErr := engine.GetDefaultSite(ctx); sErr == nil && site != nil {
			siteSlug = site.Slug
		} else {
			siteSlug = engine.DefaultSiteSlug()
		}
	}
	return &schemasync.EngineTarget{
		Engine:   engine,
		SiteSlug: siteSlug,
	}, cleanup, nil
}

func readDesiredSchemaFile(path string) (schemasync.SchemaFile, error) {
	if strings.TrimSpace(path) == "" {
		return schemasync.SchemaFile{}, errors.New("--file <path> is required")
	}
	raw, err := os.ReadFile(path) //nolint:gosec // operator-supplied CLI --file path
	if err != nil {
		return schemasync.SchemaFile{}, fmt.Errorf("read schema file %q: %w", path, err)
	}
	return schemasync.ParseSchemaFile(raw)
}

func runSchemaPull(ctx context.Context, opts schemaFlags, remaining []string) error {
	target, cleanup, err := openSchemaSyncTarget(ctx, opts, remaining, false)
	if err != nil {
		return err
	}
	defer cleanup()

	contract, err := target.GetSiteSchema(ctx)
	if err != nil {
		return err
	}
	sf := schemasync.FromContract(*contract)
	data, err := schemasync.MarshalSchemaFile(sf)
	if err != nil {
		return err
	}
	if opts.outPath == "" || opts.outPath == "-" {
		_, err := os.Stdout.Write(data)
		return err
	}
	return writeFileAtomic(opts.outPath, data, 0o644)
}

func runSchemaDiff(ctx context.Context, opts schemaFlags, remaining []string) error {
	desired, err := readDesiredSchemaFile(opts.filePath)
	if err != nil {
		return err
	}
	target, cleanup, err := openSchemaSyncTarget(ctx, opts, remaining, false)
	if err != nil {
		return err
	}
	defer cleanup()

	current, err := target.GetSiteSchema(ctx)
	if err != nil {
		return err
	}
	plan, err := schemasync.ComputePlan(*current, desired, schemasync.PlanOptions{Prune: opts.prune})
	if err != nil {
		return err
	}
	if opts.asJSON {
		b, mErr := json.MarshalIndent(plan, "", "  ")
		if mErr != nil {
			return mErr
		}
		fmt.Println(string(b))
	} else {
		fmt.Print(plan.FormatText())
	}
	if opts.exitCode && plan.HasChanges {
		return errSchemaDiffDetected
	}
	return nil
}

func runSchemaApply(ctx context.Context, opts schemaFlags, remaining []string) error {
	desired, err := readDesiredSchemaFile(opts.filePath)
	if err != nil {
		return err
	}
	target, cleanup, err := openSchemaSyncTarget(ctx, opts, remaining, !opts.dryRun)
	if err != nil {
		return err
	}
	defer cleanup()

	res, err := schemasync.Apply(ctx, target, desired, schemasync.ApplyOptions{
		DryRun:              opts.dryRun,
		AllowBreaking:       opts.allowBreaking,
		Prune:               opts.prune,
		ExpectedFingerprint: opts.ifFingerprint,
	})
	if res != nil {
		if opts.asJSON {
			b, mErr := json.MarshalIndent(res, "", "  ")
			if mErr == nil {
				fmt.Println(string(b))
			}
		} else if res.Plan != nil {
			fmt.Print(res.Plan.FormatText())
			if err == nil {
				if res.DryRun {
					fmt.Println("Dry run complete; no changes applied.")
				} else if res.Applied > 0 {
					fmt.Printf("Applied %d operation(s). Schema fingerprint: %s\n", res.Applied, sanitizeTerminalText(res.FinalFingerprint))
				}
			}
		}
	}
	return err
}

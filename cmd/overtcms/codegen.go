package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/OvertCMS/overt-cms-core/internal/codegen"
	"github.com/OvertCMS/overt-cms-core/internal/config"
	"github.com/OvertCMS/overt-cms-core/internal/core"
)

var errCodegenDrift = errors.New("generated types are out of date")

type codegenFlags struct {
	lang                string
	outPath             string
	fromFile            string
	url                 string
	apiKey              string
	setAPIKey           bool
	siteSlug            string
	check               bool
	includeInstructions bool
	help                bool
}

func printCodegenUsage() {
	fmt.Fprintln(os.Stderr, `Generate typed client interfaces from an OvertCMS schema contract.

Usage:
  overtcms codegen [flags]

Input Sources (pick one; defaults to local database via standard DB flags/env):
  --from-file <path>      Read a SiteSchemaContract JSON file offline
  --url <base-url>        Fetch GET /agent/v1/schema from a running OvertCMS server
  --api-key <key>         Bearer API key for --url (or OVERTCMS_API_KEY env var)
  --site <slug>           Site slug (default: default site)

Output Options:
  --lang <ts>             Target language (default: ts)
  --out <path>            Output file path (writes to stdout when omitted or "-")
  --check                 Exit with status 2 if --out file is missing or differs from generated output
  --include-instructions  Include editorial field instructions in JSDoc comments`)
}

func parseCodegenFlags(args []string) (codegenFlags, []string, error) {
	opts := codegenFlags{lang: "ts"}
	remaining := make([]string, 0, len(args))

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) {
				remaining = append(remaining, args[i:]...)
			}
			break
		}
		switch {
		case arg == "-h" || arg == "--help" || arg == "-help" || arg == "help":
			opts.help = true
		case arg == "--lang" || arg == "-lang":
			v, err := nextFlagValue(args, arg, &i, false)
			if err != nil {
				return opts, nil, err
			}
			opts.lang = strings.ToLower(v)
		case strings.HasPrefix(arg, "--lang=") || strings.HasPrefix(arg, "-lang="):
			v, err := equalFlagValue(arg)
			if err != nil {
				return opts, nil, err
			}
			opts.lang = strings.ToLower(v)

		case arg == "--out" || arg == "-out":
			v, err := nextFlagValue(args, arg, &i, true)
			if err != nil {
				return opts, nil, err
			}
			opts.outPath = v
		case strings.HasPrefix(arg, "--out=") || strings.HasPrefix(arg, "-out="):
			v, err := equalFlagValue(arg)
			if err != nil {
				return opts, nil, err
			}
			opts.outPath = v

		case arg == "--from-file" || arg == "-from-file":
			v, err := nextFlagValue(args, arg, &i, false)
			if err != nil {
				return opts, nil, err
			}
			opts.fromFile = v
		case strings.HasPrefix(arg, "--from-file=") || strings.HasPrefix(arg, "-from-file="):
			v, err := equalFlagValue(arg)
			if err != nil {
				return opts, nil, err
			}
			opts.fromFile = v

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

		case arg == "--check" || arg == "-check" || strings.HasPrefix(arg, "--check=") || strings.HasPrefix(arg, "-check="):
			_, b, _, err := parseBoolFlag(arg)
			if err != nil {
				return opts, nil, err
			}
			opts.check = b
		case arg == "--include-instructions" || arg == "-include-instructions" || strings.HasPrefix(arg, "--include-instructions=") || strings.HasPrefix(arg, "-include-instructions="):
			_, b, _, err := parseBoolFlag(arg)
			if err != nil {
				return opts, nil, err
			}
			opts.includeInstructions = b
		default:
			remaining = append(remaining, arg)
		}
	}

	if opts.help {
		return opts, remaining, nil
	}

	if opts.url == "" && opts.fromFile == "" {
		if envURL := strings.TrimSpace(os.Getenv("OVERTCMS_URL")); envURL != "" {
			opts.url = envURL
		}
	}
	if opts.apiKey == "" && opts.fromFile == "" {
		opts.apiKey = strings.TrimSpace(os.Getenv("OVERTCMS_API_KEY"))
	}
	if (opts.setAPIKey || opts.apiKey != "") && opts.url == "" {
		return opts, nil, errors.New("--api-key / OVERTCMS_API_KEY requires --url (or OVERTCMS_URL)")
	}
	if (opts.fromFile != "" || opts.url != "") && len(remaining) > 0 {
		return opts, nil, fmt.Errorf("unexpected flag or argument (%d unexpected token(s))", len(remaining))
	}
	return opts, remaining, nil
}

func runCodegen(args []string) error {
	opts, remaining, err := parseCodegenFlags(args)
	if err != nil {
		return err
	}
	if opts.help {
		printCodegenUsage()
		return nil
	}
	if opts.lang != "ts" && opts.lang != "typescript" {
		return fmt.Errorf("unsupported --lang %q (supported: ts)", opts.lang)
	}
	if opts.fromFile != "" && opts.url != "" {
		return errors.New("--from-file and --url are mutually exclusive")
	}
	if opts.check && (opts.outPath == "" || opts.outPath == "-") {
		return errors.New("--check requires --out <path>")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	contract, err := loadSchemaContractForCodegen(ctx, opts, remaining)
	if err != nil {
		return err
	}

	generated, err := codegen.GenerateTypeScript(*contract, codegen.Options{
		IncludeInstructions: opts.includeInstructions,
	})
	if err != nil {
		return fmt.Errorf("generate typescript: %w", err)
	}

	if opts.check {
		existing, readErr := os.ReadFile(opts.outPath) //nolint:gosec // operator-supplied CLI --out path
		if readErr != nil {
			if errors.Is(readErr, os.ErrNotExist) {
				return fmt.Errorf("%w: %q does not exist; run overtcms codegen", errCodegenDrift, opts.outPath)
			}
			return fmt.Errorf("codegen check failed reading %q: %w", opts.outPath, readErr)
		}
		if !bytes.Equal(existing, generated) {
			return fmt.Errorf("%w: %q differs from generated output; re-run overtcms codegen", errCodegenDrift, opts.outPath)
		}
		return nil
	}

	if opts.outPath == "" || opts.outPath == "-" {
		_, err := os.Stdout.Write(generated)
		return err
	}
	return writeFileAtomic(opts.outPath, generated, 0o644)
}

func loadSchemaContractForCodegen(ctx context.Context, opts codegenFlags, remaining []string) (*core.SiteSchemaContract, error) {
	if opts.fromFile != "" {
		raw, err := os.ReadFile(opts.fromFile) //nolint:gosec // operator-supplied CLI --from-file path
		if err != nil {
			return nil, fmt.Errorf("read schema file %q: %w", opts.fromFile, err)
		}
		var contract core.SiteSchemaContract
		if err := json.Unmarshal(raw, &contract); err != nil {
			return nil, fmt.Errorf("parse schema file %q: %w", opts.fromFile, err)
		}
		return &contract, nil
	}

	if opts.url != "" {
		return fetchRemoteSiteSchema(ctx, opts.url, opts.apiKey, opts.siteSlug)
	}

	cfg, err := config.LoadWithLookup(remaining, os.LookupEnv)
	if err != nil {
		return nil, err
	}
	logger := cfg.NewLogger(os.Stderr)
	st, err := openExistingStore(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer func() { _ = st.Close() }()

	engine, closeEngine, err := initCLIEngine(st, cfg, logger) //nolint:contextcheck // engine manages its own lifecycle context closed via closeEngine
	if err != nil {
		return nil, err
	}
	defer closeEngine()

	siteSlug := opts.siteSlug
	if siteSlug == "" {
		if site, sErr := engine.GetDefaultSite(ctx); sErr == nil && site != nil {
			siteSlug = site.Slug
		} else {
			siteSlug = engine.DefaultSiteSlug()
		}
	}
	return engine.GetSiteSchema(ctx, siteSlug)
}

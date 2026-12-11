<div align="center">
  <a href="https://overtcms.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="./.github/assets/logo-wordmark-dark.svg" />
      <source media="(prefers-color-scheme: light)" srcset="./.github/assets/logo-wordmark-light.svg" />
      <img src="./.github/assets/logo-wordmark-light.svg" alt="OvertCMS" width="280" />
    </picture>
  </a>

  <h1>OvertCMS™ Core</h1>

  <p>An open-source, pure-Go, headless-first CMS built for the agentic era—designed to scale cleanly from a single SQLite binary to multi-region PostgreSQL + Redis + CDN deployments.</p>

  <p>
    <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue.svg" alt="License: Apache 2.0" /></a>
    <a href="./go.mod"><img src="https://img.shields.io/badge/Go-Pure_Go_(CGO__ENABLED%3D0)-00ADD8?logo=go&logoColor=white" alt="Pure Go (CGO_ENABLED=0)" /></a>
    <a href="https://docs.overtcms.com"><img src="https://img.shields.io/badge/Docs-docs.overtcms.com-18181B" alt="Documentation" /></a>
    <a href="https://x.com/overtcms"><img src="https://img.shields.io/badge/X-%40overtcms-000000?logo=x&logoColor=white" alt="Follow @overtcms on X" /></a>
  </p>

  <p>
    <a href="https://overtcms.com"><strong>Website</strong></a> ·
    <a href="https://docs.overtcms.com"><strong>Documentation</strong></a> ·
    <a href="https://x.com/overtcms"><strong>X (@overtcms)</strong></a> ·
    <a href="https://github.com/OvertCMS/overt-cms-core/releases"><strong>Releases</strong></a> ·
    <a href="https://github.com/OvertCMS/overt-cms-core/pkgs/container/overt-cms-core"><strong>Container Packages</strong></a> ·
    <a href="./CONTRIBUTING.md"><strong>Contributing</strong></a>
  </p>
</div>

## Core Design Principles
- **Headless-First, Lego-Composable:** Standalone core engine (`overt-cms-core`); attachable Admin GUIs and Frontend Templates plug cleanly on top via documented APIs.
- **3 Isolated Planes Over 1 Engine:**
  - **Delivery Plane** (`/delivery/v1/...`) — Stateless, read-only published content for custom frontends & templates.
  - **Agent Plane** (`/agent/v1/...`, `/mcp`, `/.well-known/agent-cms.json`, `/llms.txt`) — Scoped API keys + native Streamable HTTP MCP for AI agents.
  - **Admin Plane** (`/admin-api/v1/...`) — Human auth, 2FA/Passkeys, OIDC SSO, 5-role RBAC, audit logs, and authoring for attachable Admin GUIs.
- **Instruction-First Schemas:** Native `instruction` metadata on Sites, Post Types, Reusable Components, Fields, and Select Options.
- **Canonical Semantic HTML5 + `<cms-block>`:** Clean HTML5 prose with schema-validated inline custom components—no Portable Text or Gutenberg comment lock-in.

## Connect via MCP (AI Assistants & IDEs)

OvertCMS ships a hosted, production **Streamable HTTP MCP server** authenticated with **OAuth 2.1 + PKCE + CIMD** (25 tools, 4 guided prompts, 1 docs resource), as well as an official stdio bridge (`@overtcms/mcp`) for local/self-hosted instances.

- **Remote MCP Endpoint:** `https://mcp.overtcms.com/mcp`
- **Official MCP Registry:** `com.overtcms/mcp`
- **Connector Docs:** [docs.overtcms.com/agents/connectors](https://docs.overtcms.com/agents/connectors)

### Quick Setup

- **Agent Skill (`skills.sh` / OpenClaw / Hermes / Claude Code / Codex / Cursor):**
  ```bash
  npx skills add OvertCMS/overt-cms-core
  ```
- **Claude Code:**
  ```bash
  claude mcp add --transport http overtcms https://mcp.overtcms.com/mcp
  ```
- **OpenAI Codex CLI:**
  ```bash
  codex mcp add overtcms --url https://mcp.overtcms.com/mcp
  ```
- **OpenClaw:**
  ```bash
  openclaw mcp add overtcms --url https://mcp.overtcms.com/mcp
  ```
- **Hermes Agent:**
  ```bash
  hermes mcp add overtcms --url https://mcp.overtcms.com/mcp --auth oauth
  ```
- **Gemini CLI:**
  ```bash
  gemini extensions install https://github.com/OvertCMS/overt-cms-core
  ```
- **Cursor / Windsurf / Cline / Zed / Claude Desktop (`mcp.json`):**
  ```json
  {
    "mcpServers": {
      "overtcms": {
        "url": "https://mcp.overtcms.com/mcp"
      }
    }
  }
  ```
- **Stdio Bridge (for clients that require stdio or self-hosted instances):**
  ```bash
  npx -y @overtcms/mcp
  ```

### Available Tool Groups

- **Cloud & Site Provisioning:** List workspaces and projects, create CMS projects or sandboxes, install starter templates, provision Hosted Frontend Clients, and configure custom domains.
- **Schema Design:** Inspect and evolve collections, singletons, typed fields, relations, and reusable components with optimistic concurrency checks.
- **Content & Editorial Workflows:** Search, list, create, update, batch-edit, schedule, publish, unpublish, trash, and restore entries with version history.
- **Media, SEO & AI Discoverability:** Upload/manage media assets, configure site metadata, manage redirects, and control `llms.txt` visibility.

## Quickstart

```bash
# Single-port local mode (SQLite + local media)
# Set OVERTCMS_SECRET_KEY to a persistent secret and OVERTCMS_SETUP_TOKEN to
# a separate first-boot secret. Generate each with openssl rand -hex 32.
OVERTCMS_DB_DRIVER=sqlite \
OVERTCMS_DB_DSN=./.data/overtcms.db \
OVERTCMS_MEDIA_LOCAL_DIR=./.data/media \
OVERTCMS_SETUP_TOKEN="$OVERTCMS_SETUP_TOKEN" \
OVERTCMS_SECRET_KEY="$OVERTCMS_SECRET_KEY" \
OVERTCMS_COOKIE_SECURE=false \
OVERTCMS_BIND=127.0.0.1:8080 \
  go run ./cmd/overtcms serve
```

For PostgreSQL with Docker Compose, save a deployment-specific `POSTGRES_PASSWORD` and `OVERTCMS_SECRET_KEY` in the project's gitignored `.env` file. Generate each value separately with `openssl rand -hex 32` and keep them across restarts. Then run `docker compose up`. For an existing PostgreSQL volume, use its current database password or rotate the database role password before changing this setting.

Compose stores uploads in the named `media` volume. When upgrading an existing container without a media mount, copy its `/data/media` files into the volume before recreating the service.

Before first boot, set `OVERTCMS_SETUP_TOKEN` to a separate random secret of at least 32 bytes (for Compose, put it in `.env`). Claim the instance by posting JSON with `email`, `password`, and `setupToken` to `/admin-api/v1/auth/setup` over localhost or HTTPS. The credential works only until the first owner is created. Remove it from the environment afterward. Existing installations with an owner can leave it unset.

## CLI: Schema Sync, TypeScript Codegen & Portability

`overtcms` ships as a single pure-Go binary with built-in GitOps and operator workflows:

```bash
# Pull, diff, and apply declarative schemas against a remote server (or local DB)
overtcms schema pull --url https://cms.example.com --api-key "$OVERTCMS_API_KEY" --out schema.json
overtcms schema diff --url https://cms.example.com --api-key "$OVERTCMS_API_KEY" --file schema.json --exit-code
overtcms schema apply --url https://cms.example.com --api-key "$OVERTCMS_API_KEY" --file schema.json --dry-run

# Generate strict TypeScript types (with --check for CI drift gates)
overtcms codegen --lang ts --url https://cms.example.com --api-key "$OVERTCMS_API_KEY" --out src/cms.d.ts
overtcms codegen --lang ts --from-file schema.json --out src/cms.d.ts --check

# Rebuild field & embedded-block indexes, export/import NDJSON archives, rotate secrets
overtcms reindex --site default
overtcms export --site default --out site.ndjson
overtcms import --site default --in site.ndjson --dry-run
```

CLI and Admin API exports support up to 64 MiB and 100,000 NDJSON records per archive, including metadata. Export reports an error if the site exceeds either restore limit. For CLI output to a file, `overtcms export --out site.ndjson` replaces the destination only after a successful export.

Schema mutations support optimistic concurrency via `If-Schema-Fingerprint` and strict `If-Schema-Fingerprint-Mode: exact` enforcement (preventing concurrent capability gains from being overwritten during GitOps applies or MCP updates), with durable resumable background reindexing for large content collections.

## API Reference

Each plane serves its own OpenAPI 3.1 document:

| Plane | Spec URL | Source |
|---|---|---|
| Delivery | `/delivery/v1/openapi.json` | [`internal/openapi/delivery.json`](./internal/openapi/delivery.json) |
| Agent | `/agent/v1/openapi.json` | [`internal/openapi/agent.json`](./internal/openapi/agent.json) |
| Admin | `/admin-api/v1/openapi.json` | [`internal/openapi/admin.json`](./internal/openapi/admin.json) |

Open them in Swagger Editor, Scalar, Redoc, Postman or Insomnia, or generate typed clients from them. The specs are maintained by hand; `go test ./internal/openapi/` fails if any plane gains, loses or renames a route without the matching spec change.

## Releases & Container Packages

Pre-built pure-Go binaries (`linux`, `darwin`, `windows` for `amd64` and `arm64`) with SHA-256 checksums and signed SLSA build provenance attestations are published on [GitHub Releases](https://github.com/OvertCMS/overt-cms-core/releases) whenever a `v*` version tag is pushed.

Multi-arch distroless container images (`linux/amd64`, `linux/arm64`) are published to [GitHub Container Registry](https://github.com/OvertCMS/overt-cms-core/pkgs/container/overt-cms-core):

```bash
docker pull ghcr.io/overtcms/overt-cms-core:latest
```

## License & Governance

- **License:** [Apache License 2.0](./LICENSE) (see also [NOTICE](./NOTICE))
- **Trademarks:** OvertCMS™ brand usage is governed by [TRADEMARK.md](./TRADEMARK.md)
- **Security:** Report vulnerabilities privately per [SECURITY.md](./SECURITY.md)
- **Contributing:** See [CONTRIBUTING.md](./CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](./CODE_OF_CONDUCT.md)

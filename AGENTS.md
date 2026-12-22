# OvertCMS Core — Engineering Instructions (`AGENTS.md`)

`overt-cms-core` (`github.com/OvertCMS/overt-cms-core`) is the standalone, open-source, pure-Go headless CMS engine of **OvertCMS**—built for AI agents and human editors, scaling from a single SQLite binary to multi-replica PostgreSQL + Redis + CDN deployments.

## Non-Negotiable Architecture Rules

1. **Pure-Go Invariants (`CGO_ENABLED=0`):**
   - Every package must build cleanly with `CGO_ENABLED=0` (`modernc.org/sqlite` for SQLite, `github.com/jackc/pgx/v5` for PostgreSQL, `golang.org/x/net/html` for HTML5).
   - Zero `import "C"`, zero `"unsafe"`, zero package-level `func init()`, and zero `context.TODO()` in `cmd/` and `internal/`.

2. **One Authoritative Domain Engine (`internal/core/`):**
   - All business logic (sites, schema registry, validation, canonical HTML5, entry lifecycle, idempotency, references, media, auth/MFA/OIDC/RBAC, visibility/SEO/AEO, redirects, webhooks, audit logs, outbox, portable export/import, and resumable schema reindexing) lives in `internal/core/`.
   - The HTTP planes (`internal/plane/*`) and MCP server (`internal/mcp/`) are thin protocol/auth adapters—never duplicate domain logic in transport handlers.

3. **Strict 3-Plane Isolation (+ Optional Worker & Metrics):**
   - **Delivery Plane (`/delivery/v1/...`, `/robots.txt`, `/sitemap.xml`, `/rss.xml`, `/llms.txt`, `/llms-full.txt`):** Read-only published content, visibility artifacts, redirects, media streaming (`OVERTCMS_MEDIA_MAX_CONCURRENT_STREAMS`), single-entry signed preview tokens (`X-Preview-Token`, `Cache-Control: private, no-store`), and public headless form submission endpoints (`/delivery/v1/forms/{slug}[/submissions]`). Zero login/session/user/key endpoints.
   - **Agent Plane (`/agent/v1/...`, `/mcp`, `/.well-known/agent-cms.json`, `/llms.txt`):** Scoped API keys only (`public_read`, `agent_drafter`, `agent_publisher`, `schema_admin`). Native Streamable HTTP MCP server exposing 15 `cms_*` tools. Zero human login, cookies/CSRF, interactive 2FA, or user/role management endpoints.
   - **Admin Plane (`/admin-api/v1/...`):** Human auth (Argon2id + TOTP/WebAuthn 2FA + OIDC SSO + rotating HttpOnly refresh cookies + 5-role RBAC), invitations, API keys, webhooks, visibility, audit logs, kill switch, collab presence/locks, and authoring.
   - **Worker & Metrics:** Background outbox/webhook delivery, scheduled publishing, and resumable `schema_reindex_jobs` (`internal/worker/`); optional dedicated Prometheus listener on `OVERTCMS_METRICS_BIND` (`internal/metrics/`).

4. **Canonical Package Layout:**
   ```text
   cmd/overtcms/           # Single-binary CLI: serve, migrate, export, import, reset-password,
                           # rotate-secrets, codegen, schema (pull|diff|apply), reindex, version
   internal/auth/          # Scoped API keys (HMAC-SHA-256), Argon2id, JWT, TOTP, WebAuthn, OIDC, RBAC
   internal/cache/         # L1/L2 response cache, Redis/Valkey client, ephemeral store (CAS/SetNX)
   internal/codegen/       # Deterministic TypeScript type generator (64-bit collision hash)
   internal/collab/        # Real-time WebSocket presence, soft locks, and ticket auth
   internal/config/        # Env & CLI flag loading, defaults, strict startup validation
   internal/core/          # Authoritative domain engine and services
   internal/domain/        # Domain models, typed API errors (applied: false), visibility & audit types
   internal/mailer/        # Outbound SMTP client with TLS modes and verification
   internal/mcp/           # Native Streamable HTTP MCP server (15 cms_* tools)
   internal/media/         # Pluggable storage (local, S3/R2), magic-byte sniffer, SSRF-safe sideloader
   internal/metrics/       # Prometheus metrics registry and dedicated listener
   internal/openapi/       # Hand-maintained OpenAPI 3.1 specs (delivery/agent/admin) + route-coverage test
   internal/plane/
     admin/                # Plane 3 HTTP router & handlers
     agent/                # Plane 2 HTTP router, /agent/v1/prompt, discovery docs, /mcp mount
     delivery/             # Plane 1 HTTP router, L2 cache middleware, media stream limiter
     entryapi/             # Shared entry request/response DTO helpers across Agent & Admin
     httpx/                # Shared HTTP middleware (auth, CSRF, rate limits, If-Schema-Fingerprint)
   internal/ratelimit/     # Sliding-window rate limiters (memory & Redis-backed)
   internal/schema/        # Post types, components, 19 field types, SHA-256 fingerprint, drift classifier
   internal/schemasync/    # Declarative GitOps schema parser, planner, and local/HTTP applier
   internal/server/        # Multi-listener HTTP bootstrap (combined or split binds) & graceful shutdown
   internal/store/         # Canonical store & SchemaMutationTx interfaces
     sqlite/               # Pure-Go SQLite store (WAL writer/reader pools, OpenReadOnly, migrations)
     postgres/             # Pure-Go pgx/v5 PostgreSQL store & migrations
     storetest/            # Shared cross-store contract test suite (SQLite + PostgreSQL parity)
   internal/validate/      # Deterministic validator for 19 primitives, JSON NUL check, HTML5 canonicalizer,
                           # <cms-block> validation, and bodyPatches
   internal/worker/        # Background worker (scheduled publish, webhooks, CDN purge, schema reindex)
   specs/tla/              # Formal TLA+ safety specs (EntryLifecycle, AuthSessionFamily, IdempotencyLease)
   tests/                  # Cross-plane integration tests (SQLite & PostgreSQL)
   ```

5. **Correctness, Concurrency & Security Invariants:**
   - **Canonical 4xx Errors:** Every `4xx` response returns `"applied": false`, `code`, `message`, and structured `issues[]` echoing field `label`, `constraint`, editorial `instruction`, and `searchEndpoint` where applicable.
   - **Transactional Schema & Visibility Mutations:** Schema, site metadata, and visibility updates serialize via `RunSchemaMutationTx`. Both Agent and Admin planes (and MCP write tools) honor `If-Schema-Fingerprint` and `If-Schema-Fingerprint-Mode: exact`.
   - **Store Parity (SQLite & PostgreSQL):** Both backends must pass `internal/store/storetest`. Never introduce SQLite-only or Postgres-only behavioral drift (e.g., NUL bytes in JSON are rejected at validation; filterable index text is truncated safely at 2000 UTF-8 bytes; poison reindex jobs dead-letter at 10 attempts).
   - **Null & Pagination Semantics:** `PATCH` ignores `null` unless fields are listed in `clearFields` or `X-Null-Semantics: clear` is sent. Never use `OFFSET` pagination on collections—use cursor/keyset pagination only.
   - **HTML & Media Safety:** Never parse or sanitize HTML with regex—always use `golang.org/x/net/html`. Never trust upload `Content-Type` headers—always sniff magic bytes.
   - **Read-Only CLI Discipline:** Read-only CLI commands (`export`, `import --dry-run`, `codegen`, `schema pull/diff`) must open SQLite via `sqlite.OpenReadOnly` (`mode=ro`, `query_only=ON`) without creating files, rewriting 0-byte files, or altering rollback-journal modes.
   - **OpenAPI Sync:** Whenever HTTP routes are added, removed, or renamed on any plane, update the matching spec in `internal/openapi/{delivery,agent,admin}.json` (`go test ./internal/openapi/` enforces exact route coverage).

## Verification Gate (Required Before Opening or Merging a PR)

```bash
# Formatting & pure-Go invariants (all four counts must be 0)
test -z "$(gofmt -l .)"
grep -rn 'import "C"\|"unsafe"\|func init(\|context\.TODO(' cmd/ internal/

# Build, static analysis, and vulnerability scan
CGO_ENABLED=0 go build ./...
go vet ./...
golangci-lint run ./...
govulncheck ./...

# Full race-enabled shuffled test suite (SQLite)
CGO_ENABLED=1 go test -race -shuffle=on -count=1 ./...

# PostgreSQL parity tests (when OVERTCMS_TEST_POSTGRES_DSN is configured)
CGO_ENABLED=1 go test -race -count=1 ./internal/store/postgres/...
CGO_ENABLED=1 go test -race -count=1 ./tests -run TestPostgres
```

- Never skip, weaken, or delete meaningful behavioral tests to make a gate pass.
- All commits must include a DCO sign-off (`git commit -s` → `Signed-off-by: Name <email>`).

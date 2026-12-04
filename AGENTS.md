# OvertCMS Core — Engineering Instructions (`AGENTS.md`)

`overt-cms-core` is the standalone, open-source, pure-Go Headless CMS Core (Track A) of **OvertCMS**—built for the agentic era and scalable from a single SQLite binary to Bloomberg-scale PostgreSQL + Redis + CDN deployments.

## Non-Negotiable Architecture Rules

1. **Pure Go Only (`CGO_ENABLED=0`):** Every build and test must compile cleanly with `CGO_ENABLED=0`. No CGo dependencies (`modernc.org/sqlite` for SQLite, `github.com/jackc/pgx/v5` for PostgreSQL, `golang.org/x/net/html` for HTML5).
2. **One Authoritative Core Domain Engine:** All business logic (schema registry, validation, canonical HTML5, lifecycle, idempotency, references, media, auth/RBAC, audit, outbox) lives under `internal/core/`. The 3 planes (`internal/plane/delivery`, `internal/plane/agent`, `internal/plane/admin`) are **thin protocol/security adapters**—never duplicate domain logic in HTTP handlers.
3. **Strict 3-Plane Isolation:**
   - **Delivery Plane (`/delivery/v1/...`):** Strictly read-only published content, redirects, sitemap, and single-entry signed preview tokens (`X-Preview-Token`, `Cache-Control: private, no-store`). ZERO write endpoints, ZERO login/session/user/key endpoints.
   - **Agent Plane (`/agent/v1/...`, `/mcp`, `/.well-known/agent-cms.json`, `/llms.txt`):** Scoped API keys ONLY. ZERO human login, ZERO cookies/CSRF, ZERO 2FA interactive flows, ZERO user/role management endpoints.
   - **Admin Plane (`/admin-api/v1/...`):** Human identity (Argon2id + TOTP/WebAuthn 2FA + OIDC SSO + rotating HttpOnly sessions + 5 built-in roles), team management, API key issuance, webhooks, audit logs, kill switch, and authoring.
4. **Canonical Package Layout:**
   ```
   cmd/overtcms/           # CLI entrypoint (`serve`, `migrate`, `export`, `import`, `version`)
   internal/config/        # Env & flag configuration (single-port OR 3-plane split binds)
   internal/domain/        # Pure domain models, typed errors (`applied: false`), constants
   internal/schema/        # Post types, reusable components, field definitions, deterministic SHA-256 fingerprint, drift classifier
   internal/validate/      # Deterministic validator for all 19 primitives + HTML5 canonicalizer + <cms-block> + bodyPatches
   internal/store/         # Repository interfaces + SQLite (`internal/store/sqlite`) + PostgreSQL (`internal/store/postgres`) + migrations
   internal/media/         # Pluggable storage (`local`, `s3`), pure-Go magic-byte sniffer & dimensions, SSRF-safe sideloader
   internal/auth/          # Scoped API keys (HMAC-SHA-256), Argon2id, TOTP/WebAuthn 2FA, OIDC, sessions, 5-role RBAC
   internal/core/          # Authoritative services (Site, Schema, Entry, Batch, Media, Auth, Outbox, Worker)
   internal/plane/delivery/# Plane 1 HTTP router & handlers
   internal/plane/agent/   # Plane 2 HTTP router, `/agent/v1/prompt`, `/.well-known/agent-cms.json`, `/llms.txt`, 11-tool `/mcp`
   internal/plane/admin/   # Plane 3 HTTP router & handlers
   internal/server/        # Multi-listener server bootstrap (1-port default or isolated plane binds) + graceful shutdown
   ```
5. **Reliability & Truthfulness:**
   - Every `4xx` error returns the canonical JSON envelope with `"applied": false`, `code`, `message`, and field-level `issues[]` echoing human `label`, `constraint`, the field's own `instruction`, and `searchEndpoint` where applicable.
   - `PATCH` never treats `null` as delete by default; only `clearFields` clears optional fields (unless `X-Null-Semantics: clear` is explicitly sent).
   - Never use `OFFSET` pagination on collections—cursor/keyset pagination only.
   - Never use regex to parse or sanitize HTML—use `golang.org/x/net/html`.
   - Never trust `Content-Type` headers for uploads—always sniff magic bytes.
6. **Verification Gate (Required for Every Batch):**
   - `gofmt -l .` returns empty
   - `CGO_ENABLED=0 go build ./...` passes
   - `go vet ./...` passes
   - `go test -race -count=1 ./...` passes (against SQLite AND PostgreSQL when `OVERTCMS_TEST_POSTGRES_DSN` is set)
   - No skipped/weakened tests to make gates pass.

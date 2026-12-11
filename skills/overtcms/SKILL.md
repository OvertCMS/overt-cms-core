---
name: overtcms
description: Connect and operate OvertCMS via MCP across AI coding agents and personal assistants to create CMS projects or sandboxes, design typed content schemas, draft and publish content, manage media and SEO/llms.txt, and deploy live hosted frontend sites.
license: Apache-2.0
metadata:
  author: OvertCMS
  homepage: https://overtcms.com
  docs: https://docs.overtcms.com/agents/connectors
  mcp_endpoint: https://mcp.overtcms.com/mcp
  mcp_registry: com.overtcms/mcp
---

# OvertCMS Agent Skill

Use this skill whenever the user wants to set up, connect, manage, or build on **OvertCMS** (Managed Cloud or self-hosted) using the Model Context Protocol (MCP).

## 1. Connect the OvertCMS MCP Server

OvertCMS exposes a hosted **Streamable HTTP MCP server** authenticated with **OAuth 2.1 + PKCE + Dynamic Client Registration (RFC 7591) + CIMD**:

- **Remote Endpoint:** `https://mcp.overtcms.com/mcp`
- **Official MCP Registry ID:** `com.overtcms/mcp`
- **Docs:** `https://docs.overtcms.com/agents/connectors`

If OvertCMS MCP tools (`cloud_*` / `cms_*`) are not yet connected in the current agent, configure them with the matching command:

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
- **Hermes Agent (Nous Research):**
  ```bash
  hermes mcp add overtcms --url https://mcp.overtcms.com/mcp --auth oauth
  ```
- **Gemini CLI:**
  ```bash
  gemini extensions install https://github.com/OvertCMS/overt-cms-core
  ```
- **Cursor / Windsurf / Cline / Zed / VS Code (`mcp.json`):**
  ```json
  {
    "mcpServers": {
      "overtcms": {
        "url": "https://mcp.overtcms.com/mcp"
      }
    }
  }
  ```
- **Stdio Bridge (for stdio-only clients or self-hosted instances):**
  ```bash
  npx -y @overtcms/mcp
  ```
  For a self-hosted OvertCMS Core instance, set `OVERTCMS_URL` (e.g. `https://cms.example.com`) and `OVERTCMS_API_KEY` (`ocms_...`), or enable self-hosted OAuth 2.1 on the server with `OVERTCMS_MCP_OAUTH_ENABLED=true` and `OVERTCMS_MCP_OAUTH_ISSUER=https://cms.example.com`.

## 2. Recommended End-to-End Workflows

### Orient Before Mutating
1. Call `cloud_get_account` or `cloud_list_projects` first to discover authorized workspaces, plan limits, and running projects.
2. If the user needs a new site, call `cloud_create_project` (or create a 24-hour sandbox for quick experiments). You can also inspect and install ready-made schemas/frontends with `cloud_list_templates` and `cloud_install_template`.

### Design & Inspect Content Schemas
1. Always call `cms_get_context` first to inspect site settings, active schema fingerprint, collections, singletons, and editorial instructions.
2. Call `cms_get_post_type_schema` before creating or updating entries so every field name, type, validation constraint, relation target, and field-level `instruction` is respected.
3. Use `cms_manage_schema` to create or evolve collections, singletons, and reusable components. Pass `confirmBreakingChange: true` only after confirming destructive schema changes with the user.

### Author, Edit & Publish Content
1. Use `cms_query_entries` and `cms_get_entry` (including version diffs) to read existing content before editing.
2. Use `cms_search_reference_options` to resolve relation fields accurately instead of guessing IDs.
3. Default to creating new content as **drafts** via `cms_create_entry` (use `dryRun: true` to validate complex payloads first) unless the user explicitly asks to publish immediately.
4. For updates, use `cms_update_entry` with optimistic version locking (`expectedVersion`) and `idempotencyKey`. For bulk updates or state changes (up to 50 items), use `cms_batch_entries`.
5. Use `cms_transition_entry` to publish, schedule, unpublish, archive, trash, or restore entries.

### Media, SEO & AI Search Visibility
1. Upload assets via `cms_upload_media` (direct upload or URL sideload).
2. Configure site metadata, `robots.txt`, `sitemap.xml`, `llms.txt`, and structured visibility rules with `cms_manage_site` and `cms_manage_visibility`.
3. Manage HTTP redirects with `cms_manage_redirects`.

### Deploy a Live Hosted Frontend Site
When the user wants a live public website backed by their OvertCMS project:
1. Prefer `cloud_manage_clients` with `sourceType: "inline"` (recommended frameworks: `astro` for content sites/blogs/docs or `static` for lightweight HTML/CSS/JS) or `sourceType: "template"` / `sourceType: "github"`.
2. OvertCMS automatically wires `OVERTCMS_DELIVERY_URL` and a scoped read-only `OVERTCMS_DELIVERY_API_KEY` into the hosted client environment—no manual key copying required.
3. Use `cloud_get_client_starter_kit` when generating custom frontend code (Astro, Next.js, Vite) to get exact Delivery API endpoints and TypeScript types.
4. Iterate on live inline sites with `cloud_manage_clients` (`action: "get_files"` and `action: "update_files"`), inspect build logs if needed, and attach custom domains with `cloud_manage_domains`.

## 3. Tool Overview

- **Cloud (`cloud_*`):** `cloud_get_account`, `cloud_list_projects`, `cloud_create_project`, `cloud_manage_project`, `cloud_list_templates`, `cloud_install_template`, `cloud_list_github_repos`, `cloud_get_client_starter_kit`, `cloud_manage_clients`, `cloud_manage_domains`, `cloud_manage_backups`.
- **CMS (`cms_*`):** `cms_get_context`, `cms_get_post_type_schema`, `cms_search_reference_options`, `cms_query_entries`, `cms_get_entry`, `cms_create_entry`, `cms_update_entry`, `cms_batch_entries`, `cms_transition_entry`, `cms_upload_media`, `cms_manage_schema`, `cms_manage_site`, `cms_manage_visibility`, `cms_manage_redirects`.

## 4. Safety & UX Guidelines

- **Confirm destructive operations:** Always ask the user before deleting a project, sandbox, hosted client, custom domain, or collection schema (`confirm: true` / `confirmBreakingChange: true`).
- **Confirm public publishing:** Do not publish drafts or make breaking visibility changes live unless the user requested it.
- **Keep responses clean:** Refer to workspaces, projects, collections, and sites by their human-readable names and live URLs rather than exposing raw internal IDs.

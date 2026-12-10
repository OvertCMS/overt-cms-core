# `@overtcms/mcp`

Zero-dependency stdio-to-Streamable-HTTP MCP bridge for local and self-hosted OvertCMS deployments. Works with **Node.js (>= 18)** and **Bun (>= 1.0)**.

> **Using OvertCMS Managed Cloud?** You do not need this package — connect directly to `https://mcp.overtcms.com/mcp` with OAuth 2.1.

## Usage (Node.js / `npx`)

```json
{
  "mcpServers": {
    "overtcms": {
      "command": "npx",
      "args": ["-y", "@overtcms/mcp"],
      "env": {
        "OVERTCMS_URL": "http://localhost:8080",
        "OVERTCMS_API_KEY": "ocms_live_..."
      }
    }
  }
}
```

## Usage (Bun / `bunx`)

```json
{
  "mcpServers": {
    "overtcms": {
      "command": "bunx",
      "args": ["--bun", "@overtcms/mcp"],
      "env": {
        "OVERTCMS_URL": "http://localhost:8080",
        "OVERTCMS_API_KEY": "ocms_live_..."
      }
    }
  }
}
```

## Environment Variables

- `OVERTCMS_URL`: Base URL of your OvertCMS instance (defaults to `http://localhost:8080`; `/mcp` is appended automatically if omitted).
- `OVERTCMS_API_KEY`: Scoped OvertCMS Agent API key (`ocms_live_...` or `ocms_test_...`).
- `OVERTCMS_SITE`: Optional multi-site slug forwarded as `X-OvertCMS-Site`.

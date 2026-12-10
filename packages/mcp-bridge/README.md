# `@overtcms/mcp`

Zero-dependency stdio-to-Streamable-HTTP MCP bridge for local and self-hosted OvertCMS deployments.

## Usage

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

## Environment Variables

- `OVERTCMS_URL`: Base URL of your OvertCMS instance (defaults to `http://localhost:8080`; `/mcp` is appended automatically if omitted).
- `OVERTCMS_API_KEY`: Scoped OvertCMS Agent API key (`ocms_live_...` or `ocms_test_...`).
- `OVERTCMS_SITE`: Optional multi-site slug forwarded as `X-OvertCMS-Site`.

#!/usr/bin/env node
/**
 * @overtcms/mcp — Zero-dependency stdio-to-Streamable-HTTP MCP bridge.
 *
 * Bridges newline-delimited JSON-RPC 2.0 messages on stdin/stdout to any
 * OvertCMS Streamable HTTP MCP endpoint (/mcp), supporting both local
 * self-hosted instances (OVERTCMS_URL + OVERTCMS_API_KEY) and remote endpoints.
 */

import readline from "node:readline";

const rawUrl = (process.env.OVERTCMS_URL || "http://localhost:8080").trim().replace(/\/+$/, "");
const mcpUrl = rawUrl.endsWith("/mcp") ? rawUrl : `${rawUrl}/mcp`;
const apiKey = (process.env.OVERTCMS_API_KEY || process.env.OVERTCMS_TOKEN || "").trim();
const siteSlug = (process.env.OVERTCMS_SITE || "").trim();

const rl = readline.createInterface({
  input: process.stdin,
  crlfDelay: Infinity,
});

function writeLine(obj) {
  process.stdout.write(`${JSON.stringify(obj)}\n`);
}

async function forwardMessage(line) {
  const trimmed = line.trim();
  if (!trimmed) return;

  let parsed;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err) {
    writeLine({
      jsonrpc: "2.0",
      id: null,
      error: { code: -32700, message: `parse error: ${err.message}` },
    });
    return;
  }

  const headers = {
    "Content-Type": "application/json",
    Accept: "application/json",
  };
  if (apiKey) {
    headers.Authorization = `Bearer ${apiKey}`;
  }
  if (siteSlug) {
    headers["X-OvertCMS-Site"] = siteSlug;
  }

  try {
    const res = await fetch(mcpUrl, {
      method: "POST",
      headers,
      body: trimmed,
    });

    // JSON-RPC notification -> 202 Accepted with empty body (no stdout line emitted).
    if (res.status === 202 || res.status === 204) {
      return;
    }

    const text = await res.text();
    if (!res.ok) {
      if (parsed && Object.prototype.hasOwnProperty.call(parsed, "id")) {
        writeLine({
          jsonrpc: "2.0",
          id: parsed.id,
          error: {
            code: -32000,
            message: `OvertCMS MCP HTTP ${res.status}: ${text.slice(0, 400)}`,
          },
        });
      }
      return;
    }

    if (text.trim()) {
      process.stdout.write(`${text.trim()}\n`);
    }
  } catch (err) {
    if (parsed && Object.prototype.hasOwnProperty.call(parsed, "id")) {
      writeLine({
        jsonrpc: "2.0",
        id: parsed.id,
        error: {
          code: -32000,
          message: `Failed to reach ${mcpUrl}: ${err.message}`,
        },
      });
    }
  }
}

// Serialize stdin lines sequentially to preserve JSON-RPC ordering cleanly.
let queue = Promise.resolve();
rl.on("line", (line) => {
  queue = queue.then(() => forwardMessage(line));
});

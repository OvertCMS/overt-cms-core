import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import http from "node:http";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const binPath = path.resolve(__dirname, "../bin/overtcms-mcp.mjs");

test("bridges JSON-RPC initialize and forwards Authorization and X-OvertCMS-Site headers", async () => {
  let gotAuth = "";
  let gotSite = "";
  const srv = http.createServer((req, res) => {
    gotAuth = req.headers.authorization || "";
    gotSite = req.headers["x-overtcms-site"] || "";
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      const msg = JSON.parse(raw);
      if (msg.id === undefined) {
        res.writeHead(202);
        res.end();
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { ok: true, method: msg.method } }));
    });
  });

  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const { port } = srv.address();

  try {
    const child = spawn(process.execPath, [binPath], {
      env: {
        ...process.env,
        OVERTCMS_URL: `http://127.0.0.1:${port}`,
        OVERTCMS_API_KEY: "ocms_live_test_secret",
        OVERTCMS_SITE: "docs",
      },
      stdio: ["pipe", "pipe", "pipe"],
    });

    const lines = [];
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      for (const l of chunk.split("\n")) {
        if (l.trim()) lines.push(JSON.parse(l));
      }
    });

    child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);
    child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" })}\n`);
    child.stdin.end();

    await new Promise((resolve) => child.on("close", resolve));

    assert.equal(gotAuth, "Bearer ocms_live_test_secret");
    assert.equal(gotSite, "docs");
    assert.equal(lines.length, 1);
    assert.equal(lines[0].id, 1);
    assert.equal(lines[0].result.ok, true);
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
});

test("persists Mcp-Session-Id across calls and unwraps text/event-stream JSON-RPC payloads", async () => {
  const seenSessions = [];
  const srv = http.createServer((req, res) => {
    seenSessions.push(req.headers["mcp-session-id"] || "");
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      const msg = JSON.parse(raw);
      if (msg.id === 1) {
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Mcp-Session-Id": "sess_abc123",
        });
        res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { initialized: true } }));
        return;
      }
      res.writeHead(200, { "Content-Type": "text/event-stream" });
      res.end(`event: message\ndata: ${JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { sse: true } })}\n\n`);
    });
  });

  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const { port } = srv.address();

  try {
    const child = spawn(process.execPath, [binPath], {
      env: { ...process.env, OVERTCMS_URL: `http://127.0.0.1:${port}` },
      stdio: ["pipe", "pipe", "pipe"],
    });

    const lines = [];
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      for (const l of chunk.split("\n")) {
        if (l.trim()) lines.push(JSON.parse(l));
      }
    });

    child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" })}\n`);
    child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" })}\n`);
    child.stdin.end();

    await new Promise((resolve) => child.on("close", resolve));

    assert.deepEqual(seenSessions, ["", "sess_abc123"]);
    assert.equal(lines.length, 2);
    assert.equal(lines[1].id, 2);
    assert.equal(lines[1].result.sse, true);
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
});

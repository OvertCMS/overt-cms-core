import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createAgentClient } from "../../dist/agent.js";

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

describe("@overtcms/sdk/agent client", () => {
  it("sends canonical headers, normalizes expectedETag -> expectedEtag, and respects idempotent retry rules", async () => {
    const requests = [];
    let failFirstPost = true;
    const agent = createAgentClient({
      baseUrl: "https://demo.overtcms.app",
      apiKey: "ocms_agw_test",
      site: "demo",
      schemaFingerprint: "sha256:fp1",
      schemaFingerprintMode: "exact",
      retries: 1,
      retryDelayMs: 1,
      fetch: async (url, init) => {
        const hdrs = new Headers(init.headers);
        const body = typeof init.body === "string" ? JSON.parse(init.body) : undefined;
        requests.push({ method: init.method, url: String(url), headers: hdrs, body });
        if (init.method === "POST" && String(url).endsWith("/entries") && failFirstPost) {
          failFirstPost = false;
          return jsonResponse(
            { error: { code: "service_unavailable", message: "try again", retryable: true, applied: false } },
            503,
          );
        }
        if (init.method === "PATCH") {
          return jsonResponse({ changed: true, entry: { id: "e1", version: 2, status: "draft", draftData: {} } });
        }
        return jsonResponse({ entry: { id: "e1", version: 1, status: "draft", draftData: {} } }, 201);
      },
    });

    // POST with idempotencyKey retries on 503.
    const created = await agent.collection("posts").create(
      { data: { title: "Hello" } },
      { idempotencyKey: "idem-create-1" },
    );
    assert.equal(created.entry.id, "e1");
    assert.equal(requests.length, 2);
    assert.equal(requests[0].headers.get("idempotency-key"), "idem-create-1");
    assert.equal(requests[0].headers.get("if-schema-fingerprint"), "sha256:fp1");
    assert.equal(requests[0].headers.get("if-schema-fingerprint-mode"), "exact");

    // PATCH normalizes expectedETag -> expectedEtag and forwards If-Match & X-Null-Semantics.
    const updated = await agent.collection("posts").update(
      "e1",
      {
        expectedVersion: 1,
        expectedETag: "etag-v1",
        data: { title: "Updated" },
        bodyPatches: { body: [{ op: "append_after", anchorHtml: "<p>Intro</p>", insertHtml: "<p>More</p>" }] },
      },
      { ifMatch: '"etag-v1"', nullSemantics: "clear" },
    );
    assert.equal(updated.changed, true);
    const patchReq = requests[2];
    assert.equal(patchReq.body.expectedEtag, "etag-v1");
    assert.equal("expectedETag" in patchReq.body, false);
    assert.equal(patchReq.headers.get("if-match"), '"etag-v1"');
    assert.equal(patchReq.headers.get("x-null-semantics"), "clear");
  });

  it("does NOT retry non-idempotent POST without idempotencyKey", async () => {
    let calls = 0;
    const agent = createAgentClient({
      baseUrl: "https://demo.overtcms.app",
      apiKey: "ocms_agw_test",
      retries: 2,
      retryDelayMs: 1,
      fetch: async () => {
        calls++;
        return jsonResponse(
          { error: { code: "service_unavailable", message: "down", retryable: true, applied: false } },
          503,
        );
      },
    });

    await assert.rejects(() => agent.collection("posts").create({ data: { title: "No Retry" } }));
    assert.equal(calls, 1);
  });

  it("smart media.upload switches between multipart and 3-step upload-intent based on threshold", async () => {
    const calls = [];
    const agent = createAgentClient({
      baseUrl: "https://demo.overtcms.app",
      apiKey: "ocms_agw_test",
      site: "demo",
      multipartThresholdBytes: 10,
      fetch: async (url, init) => {
        const u = String(url);
        const hdrs = new Headers(init.headers);
        calls.push({ method: init.method, url: u, headers: hdrs, isFormData: init.body instanceof FormData });

        if (u.endsWith("/agent/v1/media") && init.method === "POST") {
          return jsonResponse({ asset: { id: "small-1", status: "ready" }, deduplicated: false }, 201);
        }
        if (u.endsWith("/agent/v1/media/upload-intent")) {
          return jsonResponse(
            {
              asset: { id: "large-1", status: "pending_upload" },
              upload: {
                method: "PUT",
                url: "/agent/v1/media/large-1/upload?token=tok123",
                headers: { "Content-Type": "image/png" },
                expiresAt: "2026-01-01T01:00:00Z",
              },
            },
            201,
          );
        }
        if (u.includes("/agent/v1/media/large-1/upload?token=tok123")) {
          return jsonResponse({ uploaded: true, id: "large-1" });
        }
        if (u.endsWith("/agent/v1/media/large-1/complete")) {
          return jsonResponse({ asset: { id: "large-1", status: "ready" }, deduplicated: false });
        }
        return jsonResponse({});
      },
    });

    // Small payload (5 bytes <= 10) -> single multipart POST
    const small = await agent.media.upload(new Uint8Array([1, 2, 3, 4, 5]), {
      filename: "tiny.png",
      contentType: "image/png",
      alt: "Tiny",
    });
    assert.equal(small.asset.id, "small-1");
    assert.equal(calls.length, 1);
    assert.equal(calls[0].isFormData, true);

    // Large payload (16 bytes > 10) -> 3-step upload-intent -> PUT -> complete
    const large = await agent.media.upload(new Uint8Array(16), {
      filename: "big.png",
      contentType: "image/png",
      idempotencyKey: "up-big-1",
    });
    assert.equal(large.asset.id, "large-1");
    assert.equal(calls.length, 4);
    assert.equal(calls[1].url, "https://demo.overtcms.app/agent/v1/media/upload-intent");
    assert.equal(calls[2].method, "PUT");
    assert.equal(calls[2].url, "https://demo.overtcms.app/agent/v1/media/large-1/upload?token=tok123");
    assert.equal(calls[2].headers.get("x-overtcms-site"), "demo");
    assert.equal(calls[2].headers.get("authorization"), null);
    assert.equal(calls[3].url, "https://demo.overtcms.app/agent/v1/media/large-1/complete");
    assert.equal(calls[3].headers.get("idempotency-key"), "up-big-1:complete");
  });

  it("does NOT leak OvertCMS headers to external S3/R2 presigned PUT URLs", async () => {
    let putHeaders;
    const agent = createAgentClient({
      baseUrl: "https://demo.overtcms.app",
      apiKey: "ocms_agw_test",
      site: "demo",
      fetch: async (_url, init) => {
        putHeaders = new Headers(init.headers);
        return new Response(null, { status: 200 });
      },
    });

    await agent.media.uploadBytes(
      "https://bucket.example.com/upload?X-Amz-Signature=abc",
      new Uint8Array([1, 2, 3]),
      { "Content-Type": "image/png" },
    );
    assert.equal(putHeaders.get("authorization"), null);
    assert.equal(putHeaders.get("x-overtcms-site"), null);
    assert.equal(putHeaders.get("content-type"), "image/png");
  });
});

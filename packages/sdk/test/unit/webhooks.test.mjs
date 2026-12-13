import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import {
  computeWebhookSignature,
  OVERTCMS_WEBHOOK_EVENTS,
  parseStrictWebhookTimestamp,
  parseWebhookPayload,
  verifyWebhookRequest,
  verifyWebhookSignature,
  WEBHOOK_HEADER_DELIVERY_ID,
  WEBHOOK_HEADER_EVENT,
  WEBHOOK_HEADER_SIGNATURE,
  WEBHOOK_HEADER_TIMESTAMP,
} from "../../dist/webhooks.js";

describe("@overtcms/sdk/webhooks", () => {
  it("computes HMAC-SHA-256 matching Node crypto / Go server byte-for-byte", async () => {
    const secret = "whsec_test_secret_123";
    const ts = "1735689600";
    const rawBody = JSON.stringify({
      event: "entry.published",
      siteId: "site-1",
      resourceType: "entry",
      resourceId: "entry-1",
      timestamp: "2025-01-01T00:00:00Z",
      data: { postType: "posts", slug: "hello", locale: "en", status: "published" },
    });

    const expected = `sha256=${createHmac("sha256", secret).update(`${ts}.${rawBody}`).digest("hex")}`;
    const actual = await computeWebhookSignature(secret, ts, rawBody);
    assert.equal(actual, expected);
  });

  it("strictly parses ASCII-digit-only timestamps", () => {
    assert.equal(parseStrictWebhookTimestamp("1735689600"), 1735689600);
    assert.equal(parseStrictWebhookTimestamp(" 1735689600 "), 1735689600);
    assert.equal(parseStrictWebhookTimestamp(""), null);
    assert.equal(parseStrictWebhookTimestamp("123.456"), null);
    assert.equal(parseStrictWebhookTimestamp("-1735689600"), null);
    assert.equal(parseStrictWebhookTimestamp("1735689600abc"), null);
    assert.equal(parseStrictWebhookTimestamp("17356 89600"), null);
    assert.equal(parseStrictWebhookTimestamp("+1735689600"), null);
  });

  it("verifies valid signatures and rejects tampered payloads, bad timestamps, and replays", async () => {
    const secret = "whsec_replay_test";
    const nowSec = 1_750_000_000;
    const ts = String(nowSec);
    const body = '{"event":"site.updated","siteId":"s1","resourceType":"site","resourceId":"s1","timestamp":"2026-01-01T00:00:00Z","data":{"slug":"default"}}';
    const sig = await computeWebhookSignature(secret, ts, body);

    const ok = await verifyWebhookSignature({
      secret,
      timestamp: ts,
      rawBody: body,
      signature: sig,
      now: nowSec * 1000 + 60_000,
      maxAgeSeconds: 300,
    });
    assert.equal(ok.valid, true);
    assert.equal(ok.timestamp, nowSec);

    // Tampered body
    const tampered = await verifyWebhookSignature({
      secret,
      timestamp: ts,
      rawBody: `${body} `,
      signature: sig,
      now: nowSec * 1000,
    });
    assert.equal(tampered.valid, false);
    assert.equal(tampered.reason, "signature_mismatch");

    // Expired timestamp
    const expired = await verifyWebhookSignature({
      secret,
      timestamp: ts,
      rawBody: body,
      signature: sig,
      now: (nowSec + 301) * 1000,
      maxAgeSeconds: 300,
    });
    assert.equal(expired.valid, false);
    assert.equal(expired.reason, "timestamp_out_of_range");

    // Malformed float timestamp
    const badTs = await verifyWebhookSignature({
      secret,
      timestamp: "1750000000.5",
      rawBody: body,
      signature: sig,
      now: nowSec * 1000,
    });
    assert.equal(badTs.valid, false);
    assert.equal(badTs.reason, "invalid_timestamp");
  });

  it("verifies Web Standard Request objects and covers all 15 canonical events", async () => {
    assert.equal(OVERTCMS_WEBHOOK_EVENTS.length, 15);
    const secret = "whsec_request_test";
    const nowSec = 1_760_000_000;
    const rawBody = JSON.stringify({
      event: "entry.published",
      siteId: "site-1",
      resourceType: "entry",
      resourceId: "ent-9",
      timestamp: "2026-01-01T00:00:00Z",
      data: { postType: "posts", slug: "launch", locale: "en", status: "published", version: 3 },
    });
    const sig = await computeWebhookSignature(secret, String(nowSec), rawBody);

    const req = new Request("https://site.example.com/api/revalidate", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        [WEBHOOK_HEADER_SIGNATURE]: sig,
        [WEBHOOK_HEADER_TIMESTAMP]: String(nowSec),
        [WEBHOOK_HEADER_EVENT]: "entry.published",
        [WEBHOOK_HEADER_DELIVERY_ID]: "deliv-1",
      },
      body: rawBody,
    });

    const verified = await verifyWebhookRequest(req, {
      secret,
      now: nowSec * 1000,
    });
    assert.equal(verified.valid, true);
    if (verified.valid) {
      assert.equal(verified.event, "entry.published");
      assert.equal(verified.deliveryId, "deliv-1");
      assert.equal(verified.payload.event, "entry.published");
      assert.equal(verified.payload.data.slug, "launch");
    }

    const parsed = parseWebhookPayload(rawBody);
    assert.equal(parsed.resourceId, "ent-9");
  });
});

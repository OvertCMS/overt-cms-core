import assert from "node:assert/strict";
import test from "node:test";
import { createClient } from "../../dist/index.js";
import { createAgentClient } from "../../dist/agent.js";
import {
  computeWebhookSignature,
  OVERTCMS_WEBHOOK_EVENTS,
  verifyWebhookSignature,
} from "../../dist/webhooks.js";

test("delivery client sends X-OvertCMS-Preview: draft for list, get, and singleton", async () => {
  const seen = [];
  const client = createClient({
    baseUrl: "https://cms.example.com",
    apiKey: "ocms_live_secret",
    site: "docs",
    fetch: async (url, init) => {
      const headers = new Headers(init?.headers);
      seen.push({
        url: String(url),
        preview: headers.get("x-overtcms-preview"),
        site: headers.get("x-overtcms-site"),
        auth: headers.get("authorization"),
      });
      if (String(url).includes("/singletons/") || String(url).endsWith("/hello")) {
        return new Response(
          JSON.stringify({
            entry: {
              id: "e1",
              postType: "posts",
              locale: "en",
              slug: "hello",
              publicUrl: "/hello",
              updatedAt: "2026-12-24T00:00:00Z",
              data: { title: "Draft Title" },
            },
            preview: true,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ items: [], hasMore: false }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    },
  });

  await client.collection("posts").list({ draftPreview: true });
  const single = await client.collection("posts").get("hello", { draftPreview: true });
  const singleton = await client.singleton("homepage").get({ draftPreview: true });

  assert.equal(seen.length, 3);
  for (const call of seen) {
    assert.equal(call.preview, "draft");
    assert.equal(call.site, "docs");
    assert.equal(call.auth, "Bearer ocms_live_secret");
  }
  assert.equal(single.preview, true);
  assert.equal(singleton.preview, true);
});

test("delivery client fetches public form and submits with idempotency and visitor IP", async () => {
  const seen = [];
  const client = createClient({
    baseUrl: "https://cms.example.com",
    site: "marketing",
    fetch: async (url, init) => {
      const headers = new Headers(init?.headers);
      seen.push({
        method: init?.method,
        url: String(url),
        site: headers.get("x-overtcms-site"),
        idem: headers.get("idempotency-key"),
        visitorIp: headers.get("x-overtcms-visitor-ip"),
        body: init?.body ? JSON.parse(String(init.body)) : undefined,
      });
      if (init?.method === "GET") {
        return new Response(
          JSON.stringify({
            form: {
              slug: "contact",
              name: "Contact",
              status: "active",
              fields: [{ key: "email", type: "email", required: true }],
              successMessage: "Thanks!",
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(
        JSON.stringify({
          submission: { id: "sub_1", formSlug: "contact", createdAt: "2026-12-24T00:00:00Z" },
          message: "Thanks!",
          duplicate: false,
        }),
        { status: 201, headers: { "Content-Type": "application/json" } },
      );
    },
  });

  const form = await client.getForm("contact");
  assert.equal(form.slug, "contact");
  assert.equal(form.fields.length, 1);

  const res = await client.submitForm(
    "contact",
    { email: "ada@example.com", message: "Hello" },
    { idempotencyKey: "req-123", visitorIp: "203.0.113.10" },
  );
  assert.equal(res.submission.id, "sub_1");
  assert.equal(res.duplicate, false);
  assert.equal(seen[1].method, "POST");
  assert.equal(seen[1].idem, "req-123");
  assert.equal(seen[1].visitorIp, "203.0.113.10");
  assert.equal(seen[1].site, "marketing");
  assert.deepEqual(seen[1].body, { email: "ada@example.com", message: "Hello" });
});

test("agent client manages forms and lists submissions", async () => {
  const requests = [];
  const agent = createAgentClient({
    baseUrl: "https://cms.example.com",
    apiKey: "ocms_live_agent",
    fetch: async (url, init) => {
      requests.push({ method: init?.method, url: String(url) });
      const u = String(url);
      if (init?.method === "GET" && u.endsWith("/agent/v1/forms")) {
        return new Response(JSON.stringify({ forms: [{ id: "f1", slug: "contact", name: "Contact", status: "active", fields: [], settings: {}, version: 1, siteId: "s1", createdAt: "", updatedAt: "" }] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (init?.method === "GET" && u.includes("/submissions")) {
        return new Response(
          JSON.stringify({
            form: { id: "f1", slug: "contact", name: "Contact", status: "active", fields: [], settings: {}, version: 1, siteId: "s1", createdAt: "", updatedAt: "" },
            submissions: [{ id: "sub1", siteId: "s1", formId: "f1", status: "new", starred: false, data: { email: "a@b.com" }, meta: {}, createdAt: "", updatedAt: "" }],
            counts: { new: 1, read: 0, spam: 0, archived: 0, starred: 0, total: 1 },
            discoveredKeys: ["email"],
            hasMore: false,
          }),
          {
            status: 200,
            headers: { "Content-Type": "application/json" },
          },
        );
      }
      if (init?.method === "DELETE") {
        return new Response(JSON.stringify({ deleted: true, slug: "contact" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ form: { id: "f1", slug: "contact", name: "Contact", status: "active", fields: [], settings: {}, version: 1, siteId: "s1", createdAt: "", updatedAt: "" } }), {
        status: init?.method === "POST" ? 201 : 200,
        headers: { "Content-Type": "application/json" },
      });
    },
  });

  const list = await agent.forms.list();
  assert.equal(list.length, 1);
  const created = await agent.forms.create({ slug: "contact", name: "Contact" });
  assert.equal(created.slug, "contact");
  const got = await agent.forms.get("contact");
  assert.equal(got.id, "f1");
  const updated = await agent.forms.update("contact", { status: "paused" });
  assert.equal(updated.slug, "contact");
  const subs = await agent.forms.listSubmissions("contact", { status: "new", starred: true, limit: 25 });
  assert.equal(subs.submissions.length, 1);
  assert.equal(subs.items.length, 1);
  assert.equal(subs.counts?.total, 1);
  assert.deepEqual(subs.discoveredKeys, ["email"]);
  assert.ok(requests.at(-1).url.includes("status=new"));
  assert.ok(requests.at(-1).url.includes("starred=true"));
  const del = await agent.forms.delete("contact");
  assert.equal(del.deleted, true);
});

test("webhooks module includes headless form events", async () => {
  for (const ev of ["form.created", "form.updated", "form.deleted", "form.submitted"]) {
    assert.ok(OVERTCMS_WEBHOOK_EVENTS.includes(ev), `missing ${ev}`);
  }
  const secret = "whsec_forms_test";
  const ts = String(Math.floor(Date.now() / 1000));
  const rawBody = JSON.stringify({
    event: "form.submitted",
    siteId: "s1",
    resourceType: "form_submission",
    resourceId: "sub_1",
    timestamp: "2026-12-24T00:00:00Z",
    data: { formSlug: "contact", submissionId: "sub_1" },
  });
  const sig = await computeWebhookSignature(secret, ts, rawBody);
  const res = await verifyWebhookSignature({ secret, timestamp: ts, rawBody, signature: sig });
  assert.equal(res.valid, true);
});

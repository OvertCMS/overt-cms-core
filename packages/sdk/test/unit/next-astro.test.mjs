import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  buildNextMetadata,
  buildNextRedirects,
  buildNextSitemap,
  createDisableDraftModeHandler,
  createDraftModeHandler,
  createNextClient,
  createRevalidateHandler,
  DEFAULT_PREVIEW_COOKIE_NAME,
  getPreviewTokenFromCookies,
  validateSafeRelativeRedirect,
} from "../../dist/next.js";
import {
  computeWebhookSignature,
  WEBHOOK_HEADER_DELIVERY_ID,
  WEBHOOK_HEADER_EVENT,
  WEBHOOK_HEADER_SIGNATURE,
  WEBHOOK_HEADER_TIMESTAMP,
} from "../../dist/webhooks.js";
import { overtcmsLoader } from "../../dist/astro.js";

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

describe("@overtcms/sdk/next", () => {
  it("injects deterministic Next.js cache tags and disables cache on previewToken", async () => {
    const fetchInits = [];
    const cms = createNextClient({
      baseUrl: "https://demo.overtcms.app",
      site: "blog",
      revalidate: 120,
      fetch: async (url, init) => {
        fetchInits.push({ url: String(url), init });
        if (String(url).includes("/singletons/homepage")) {
          return jsonResponse({ entry: { id: "h1", postType: "homepage", locale: "en", slug: "homepage", publicUrl: "/", updatedAt: "2026-01-01T00:00:00Z", data: {} } });
        }
        if (String(url).includes("/posts/hello")) {
          return jsonResponse({ entry: { id: "p1", postType: "posts", locale: "en", slug: "hello", publicUrl: "/posts/hello", updatedAt: "2026-01-01T00:00:00Z", data: {} }, preview: true });
        }
        return jsonResponse({ items: [], hasMore: false });
      },
    });

    assert.equal(cms.tags.site(), "overtcms:site:blog");
    assert.equal(cms.tags.type("posts"), "overtcms:type:posts");
    assert.equal(cms.tags.entry("posts", "hello"), "overtcms:slug:posts:hello");
    assert.equal(cms.tags.singleton("homepage"), "overtcms:singleton:homepage");

    await cms.collection("posts").list();
    assert.deepEqual(fetchInits[0].init.next, {
      revalidate: 120,
      tags: ["overtcms:site:blog", "overtcms:type:posts"],
    });

    await cms.collection("posts").get("hello");
    assert.deepEqual(fetchInits[1].init.next.tags, [
      "overtcms:site:blog",
      "overtcms:type:posts",
      "overtcms:slug:posts:hello",
    ]);

    // Preview token MUST force cache: "no-store" and omit next cache config.
    await cms.collection("posts").get("hello", { previewToken: "pv_live_token" });
    assert.equal(fetchInits[2].init.cache, "no-store");
    assert.equal(fetchInits[2].init.next, undefined);

    await cms.singleton("homepage").get();
    assert.deepEqual(fetchInits[3].init.next.tags, [
      "overtcms:site:blog",
      "overtcms:singleton:homepage",
      "overtcms:type:homepage",
    ]);
  });

  it("verifies webhooks and revalidates exact cache tags in createRevalidateHandler", async () => {
    const secret = "whsec_next_reval";
    const nowSec = 1_760_000_000;
    const body = JSON.stringify({
      event: "entry.published",
      siteId: "s1",
      resourceType: "entry",
      resourceId: "e1",
      timestamp: "2026-01-01T00:00:00Z",
      data: { postType: "posts", slug: "hello-world", locale: "en", status: "published" },
    });
    const sig = await computeWebhookSignature(secret, String(nowSec), body);

    const revalidatedTags = [];
    let callbackEvent = null;

    const handler = createRevalidateHandler({
      secret,
      site: "blog",
      now: () => nowSec * 1000,
      revalidateTag: (tag) => {
        revalidatedTags.push(tag);
      },
      revalidatePath: () => {},
      onEvent: (verified) => {
        callbackEvent = verified.event;
      },
    });

    const res = await handler(
      new Request("https://app.example.com/api/revalidate", {
        method: "POST",
        headers: {
          [WEBHOOK_HEADER_SIGNATURE]: sig,
          [WEBHOOK_HEADER_TIMESTAMP]: String(nowSec),
          [WEBHOOK_HEADER_EVENT]: "entry.published",
          [WEBHOOK_HEADER_DELIVERY_ID]: "d-1",
        },
        body,
      }),
    );
    assert.equal(res.status, 200);
    const payload = await res.json();
    assert.equal(payload.revalidated, true);
    assert.equal(callbackEvent, "entry.published");
    assert.ok(revalidatedTags.includes("overtcms:site:blog"));
    assert.ok(revalidatedTags.includes("overtcms:type:posts"));
    assert.ok(revalidatedTags.includes("overtcms:slug:posts:hello-world"));
    assert.ok(revalidatedTags.includes("overtcms:sitemap"));

    // Forged signature rejected with 401
    const badRes = await handler(
      new Request("https://app.example.com/api/revalidate", {
        method: "POST",
        headers: {
          [WEBHOOK_HEADER_SIGNATURE]: "sha256=deadbeef",
          [WEBHOOK_HEADER_TIMESTAMP]: String(nowSec),
        },
        body,
      }),
    );
    assert.equal(badRes.status, 401);
  });

  it("enforces live preview token check and strict open-redirect protection in Draft Mode handlers", async () => {
    assert.equal(validateSafeRelativeRedirect("/posts/hello?x=1"), "/posts/hello?x=1");
    assert.equal(validateSafeRelativeRedirect("https://evil.example/phish"), null);
    assert.equal(validateSafeRelativeRedirect("//evil.example/phish"), null);
    assert.equal(validateSafeRelativeRedirect("/\\evil.example"), null);
    assert.equal(validateSafeRelativeRedirect("javascript:alert(1)"), null);

    let draftEnabled = false;
    const cookieJar = new Map();
    const cookiesFn = async () => ({
      get: (name) => (cookieJar.has(name) ? { value: cookieJar.get(name) } : undefined),
      set: (name, value) => cookieJar.set(name, value),
      delete: (name) => cookieJar.delete(name),
    });
    const draftModeFn = async () => ({
      enable: () => {
        draftEnabled = true;
      },
      disable: () => {
        draftEnabled = false;
      },
    });

    const enableHandler = createDraftModeHandler({
      baseUrl: "https://demo.overtcms.app",
      fetch: async (_url, init) => {
        const tok = new Headers(init.headers).get("x-preview-token");
        if (tok === "pv_valid") {
          return jsonResponse({
            entry: { id: "e1", postType: "posts", locale: "en", slug: "hello", publicUrl: "/posts/hello", updatedAt: "2026-01-01T00:00:00Z", data: {} },
            preview: true,
          });
        }
        return jsonResponse(
          { error: { code: "invalid_preview_token", message: "bad token", retryable: false, applied: false } },
          401,
        );
      },
      draftMode: draftModeFn,
      cookies: cookiesFn,
    });

    // Open redirect rejected
    const evilRes = await enableHandler(
      new Request("https://app.example.com/api/draft?token=pv_valid&postType=posts&slug=hello&redirect=//evil.example"),
    );
    assert.equal(evilRes.status, 400);
    assert.equal(draftEnabled, false);

    // Invalid token rejected BEFORE enabling draft mode
    const badTokRes = await enableHandler(
      new Request("https://app.example.com/api/draft?token=pv_bad&postType=posts&slug=hello&redirect=/posts/hello"),
    );
    assert.equal(badTokRes.status, 401);
    assert.equal(draftEnabled, false);

    // Valid token enables draft mode, sets HttpOnly SameSite=Lax cookie, and redirects
    const okRes = await enableHandler(
      new Request("https://app.example.com/api/draft?token=pv_valid&postType=posts&slug=hello&redirect=/posts/hello"),
    );
    assert.equal(okRes.status, 307);
    assert.equal(okRes.headers.get("location"), "/posts/hello");
    assert.match(okRes.headers.get("set-cookie") ?? "", /HttpOnly/);
    assert.match(okRes.headers.get("set-cookie") ?? "", /SameSite=Lax/);
    assert.equal(draftEnabled, true);
    assert.equal(
      await getPreviewTokenFromCookies({ cookies: cookiesFn }),
      "pv_valid",
    );

    const disableHandler = createDisableDraftModeHandler({
      draftMode: draftModeFn,
      cookies: cookiesFn,
    });
    const disRes = await disableHandler(
      new Request("https://app.example.com/api/disable-draft?redirect=/posts/hello"),
    );
    assert.equal(disRes.status, 307);
    assert.equal(draftEnabled, false);
    assert.equal(cookieJar.has(DEFAULT_PREVIEW_COOKIE_NAME), false);
  });

  it("builds Next.js metadata, sitemap, and redirects", async () => {
    const meta = buildNextMetadata(
      {
        id: "p1",
        postType: "posts",
        locale: "en",
        slug: "hello-world",
        publicUrl: "https://demo.overtcms.app/posts/hello-world",
        updatedAt: "2026-01-01T00:00:00Z",
        data: {
          title: "Hello World",
          excerpt: "Intro summary",
          coverImage: { assetId: "img-1", alt: "Cover" },
        },
      },
      {
        site: { slug: "default", name: "Overt Demo", baseUrl: "https://demo.overtcms.app", defaultLocale: "en", locales: ["en"] },
        seo: { allowIndexing: true, titleTemplate: "%s | Overt Demo", twitterHandle: "@overtcms", sitemapEnabled: true, rssEnabled: true },
        aeo: { enabled: true, llmsTxtEnabled: true, llmsFullEnabled: true, crawlerPolicy: "allow_all" },
        jsonLd: [],
        endpoints: { robotsTxt: "/robots.txt", sitemapXml: "/sitemap.xml", sitemapJson: "/delivery/v1/sitemap.json", rssXml: "/rss.xml", llmsTxt: "/delivery/v1/llms.txt", llmsFullTxt: "/llms-full.txt", visibility: "/delivery/v1/visibility", redirects: "/delivery/v1/redirects" },
      },
    );
    assert.equal(meta.title, "Hello World | Overt Demo");
    assert.equal(meta.description, "Intro summary");
    assert.equal(meta.alternates.canonical, "https://demo.overtcms.app/posts/hello-world");
    assert.equal(meta.openGraph.images[0].url, "https://demo.overtcms.app/delivery/v1/media/img-1");

    const sm = await buildNextSitemap({
      sitemap: async () => [{ url: "https://demo.overtcms.app/posts/a", postType: "posts", slug: "a", updatedAt: "2026-01-01T00:00:00Z" }],
    });
    assert.deepEqual(sm, [{ url: "https://demo.overtcms.app/posts/a", lastModified: "2026-01-01T00:00:00Z" }]);

    const redirs = await buildNextRedirects({
      redirects: async () => [
        { id: "r1", siteId: "s", fromPath: "/old", toPath: "/new", statusCode: 301, createdAt: "2026-01-01T00:00:00Z" },
        { id: "r2", siteId: "s", fromPath: "/tmp", toPath: "/dest", statusCode: 302, createdAt: "2026-01-01T00:00:00Z" },
      ],
    });
    assert.deepEqual(redirs, [
      { source: "/old", destination: "/new", permanent: true },
      { source: "/tmp", destination: "/dest", permanent: false },
    ]);
  });
});

describe("@overtcms/sdk/astro loader", () => {
  it("syncs entries, skips unchanged digests, prunes removed entries, and attaches rendered HTML", async () => {
    let run = 0;
    const loader = overtcmsLoader({
      baseUrl: "https://demo.overtcms.app",
      collection: "posts",
      htmlField: "body",
      fetch: async () => {
        run++;
        if (run === 1) {
          return jsonResponse({
            items: [
              {
                id: "p1",
                postType: "posts",
                locale: "en",
                slug: "first",
                publicUrl: "/posts/first",
                updatedAt: "2026-01-01T00:00:00Z",
                data: { title: "First", body: "<h2 id=\"intro\">Intro</h2><p>Hi</p>" },
                projections: {
                  body: { headings: [{ level: 2, id: "intro", text: "Intro" }] },
                },
              },
              {
                id: "p2",
                postType: "posts",
                locale: "en",
                slug: "second",
                publicUrl: "/posts/second",
                updatedAt: "2026-01-01T00:00:00Z",
                data: { title: "Second", body: "<p>Two</p>" },
              },
            ],
            hasMore: false,
          });
        }
        // Run 2: "first" unchanged, "second" unpublished/removed
        return jsonResponse({
          items: [
            {
              id: "p1",
              postType: "posts",
              locale: "en",
              slug: "first",
              publicUrl: "/posts/first",
              updatedAt: "2026-01-01T00:00:00Z",
              data: { title: "First", body: "<h2 id=\"intro\">Intro</h2><p>Hi</p>" },
              projections: {
                body: { headings: [{ level: 2, id: "intro", text: "Intro" }] },
              },
            },
          ],
          hasMore: false,
        });
      },
    });

    assert.equal(loader.name, "overtcms-loader");
    const map = new Map();
    let setCalls = 0;
    const store = {
      get: (id) => map.get(id),
      set: (entry) => {
        setCalls++;
        map.set(entry.id, entry);
        return true;
      },
      delete: (id) => map.delete(id),
      keys: () => map.keys(),
    };
    const logs = [];
    const ctx = {
      store,
      logger: { info: (m) => logs.push(m), warn: () => {}, error: () => {} },
      generateDigest: (d) => JSON.stringify(d),
      parseData: async ({ data }) => data,
    };

    await loader.load(ctx);
    assert.equal(map.size, 2);
    assert.equal(setCalls, 2);
    assert.deepEqual(map.get("first").rendered, {
      html: '<h2 id="intro">Intro</h2><p>Hi</p>',
      metadata: { headings: [{ depth: 2, slug: "intro", text: "Intro" }] },
    });

    // Second incremental run: "first" skipped (setCalls stays 2), "second" pruned!
    await loader.load(ctx);
    assert.equal(map.size, 1);
    assert.equal(map.has("second"), false);
    assert.equal(setCalls, 2);
  });
});

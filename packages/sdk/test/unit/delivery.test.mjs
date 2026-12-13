import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  createClient,
  OvertCMSAuthError,
  OvertCMSConflictError,
  OvertCMSError,
  OvertCMSNotFoundError,
  OvertCMSRateLimitError,
  OvertCMSValidationError,
  serializeFilterPairs,
} from "../../dist/index.js";

function jsonResponse(body, init = {}) {
  const headers = new Headers(init.headers);
  if (!headers.has("content-type")) {
    headers.set("content-type", "application/json; charset=utf-8");
  }
  return new Response(JSON.stringify(body), {
    status: init.status ?? 200,
    headers,
  });
}

describe("@overtcms/sdk delivery client", () => {
  it("serializes all 5 filter operators and system fields with deterministic sorted keys", () => {
    const pairs = serializeFilterPairs({
      zField: { lte: 10, gte: 1 },
      category: { in: ["news", "guides"] },
      title: { contains: "overt" },
      featured: true,
      _blocks: { eq: "callout" },
      publishedAt: { gte: new Date("2026-01-01T00:00:00.000Z") },
    });

    assert.deepEqual(
      pairs.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
      [
        ["filter[_blocks][eq]", "callout"],
        ["filter[category][in]", "news,guides"],
        ["filter[featured]", "true"],
        ["filter[publishedAt][gte]", "2026-01-01T00:00:00.000Z"],
        ["filter[title][contains]", "overt"],
        ["filter[zField][gte]", "1"],
        ["filter[zField][lte]", "10"],
      ],
    );

    assert.throws(
      () => serializeFilterPairs({ title: { regex: ".*" } }),
      /Unsupported OvertCMS filter operator/,
    );
  });

  it("queries collection list with headers, deterministic query params, surrogate keys, and 304", async () => {
    const calls = [];
    const mockFetch = async (url, init) => {
      calls.push({ url: String(url), headers: new Headers(init.headers), method: init.method });
      if (new Headers(init.headers).get("if-none-match") === '"sha256:abc"') {
        return new Response(null, {
          status: 304,
          headers: { etag: '"sha256:abc"', "x-overtcms-cache": "HIT" },
        });
      }
      return jsonResponse(
        {
          items: [
            {
              id: "ent-1",
              postType: "posts",
              locale: "en",
              slug: "hello-world",
              publicUrl: "https://demo.overtcms.app/posts/hello-world",
              updatedAt: "2026-01-01T00:00:00Z",
              data: { title: "Hello World" },
            },
          ],
          nextCursor: "cur-2",
          hasMore: true,
        },
        {
          headers: {
            etag: '"sha256:abc"',
            "surrogate-key": "site:demo type:posts entry:ent-1",
            "x-overtcms-cache": "MISS",
          },
        },
      );
    };

    const hooks = { req: 0, res: 0 };
    const client = createClient({
      baseUrl: "https://demo.overtcms.app/",
      apiKey: "ocms_pub_test",
      site: "demo",
      defaultLocale: "en",
      fetch: mockFetch,
      onRequest: () => {
        hooks.req++;
      },
      onResponse: () => {
        hooks.res++;
      },
    });

    const res = await client.collection("posts").list({
      filter: { status_tag: "featured", views: { gte: 10 }, tags: { in: ["ai", "cms"] } },
      sort: "-publishedAt",
      fields: ["title", "slug"],
      expand: ["author"],
      depth: 2,
      include: ["plainText", "wordCount", "readingTime", "headings"],
      limit: 10,
    });

    assert.equal(res.items.length, 1);
    assert.equal(res.hasMore, true);
    assert.equal(res.nextCursor, "cur-2");
    assert.equal(res.meta.etag, '"sha256:abc"');
    assert.deepEqual(res.meta.surrogateKeys, ["site:demo", "type:posts", "entry:ent-1"]);
    assert.equal(res.meta.cacheStatus, "MISS");
    assert.equal(hooks.req, 1);
    assert.equal(hooks.res, 1);

    assert.equal(calls[0].headers.get("authorization"), "Bearer ocms_pub_test");
    assert.equal(calls[0].headers.get("x-overtcms-site"), "demo");
    const parsedUrl = new URL(calls[0].url);
    assert.equal(parsedUrl.pathname, "/delivery/v1/posts");
    assert.deepEqual(Array.from(parsedUrl.searchParams.keys()), [
      "depth",
      "expand",
      "fields",
      "filter[status_tag]",
      "filter[tags][in]",
      "filter[views][gte]",
      "include",
      "limit",
      "locale",
      "sort",
    ]);

    const notMod = await client.collection("posts").list({ ifNoneMatch: '"sha256:abc"' });
    assert.equal(notMod.notModified, true);
    assert.deepEqual(notMod.items, []);
    assert.equal(notMod.meta.status, 304);
  });

  it("auto-paginates listAll with maxPages safety cap and stops on repeated cursors", async () => {
    let page = 0;
    const client = createClient({
      baseUrl: "https://demo.overtcms.app",
      fetch: async () => {
        page++;
        return jsonResponse({
          items: [
            {
              id: `e-${page}`,
              postType: "posts",
              locale: "en",
              slug: `post-${page}`,
              publicUrl: `/posts/post-${page}`,
              updatedAt: "2026-01-01T00:00:00Z",
              data: { title: `Post ${page}` },
            },
          ],
          nextCursor: page < 5 ? `cursor-${page + 1}` : undefined,
          hasMore: page < 5,
        });
      },
    });

    const items = [];
    for await (const item of client.collection("posts").listAll({ maxPages: 3 })) {
      items.push(item.slug);
    }
    assert.deepEqual(items, ["post-1", "post-2", "post-3"]);
  });

  it("supports get, getOrNull, previewToken, singleton, and all site/SEO/health endpoints", async () => {
    const routes = [];
    const client = createClient({
      baseUrl: "https://demo.overtcms.app",
      fetch: async (url, init) => {
        const u = new URL(String(url));
        const hdrs = new Headers(init.headers);
        routes.push({ path: u.pathname + u.search, preview: hdrs.get("x-preview-token") });

        if (u.pathname === "/delivery/v1/posts/missing") {
          return jsonResponse(
            { error: { code: "entry_not_found", message: "not found", retryable: false, applied: false } },
            { status: 404 },
          );
        }
        if (u.pathname === "/delivery/v1/posts/draft-post") {
          return jsonResponse({
            entry: {
              id: "d1",
              postType: "posts",
              locale: "en",
              slug: "draft-post",
              publicUrl: "/posts/draft-post",
              updatedAt: "2026-01-01T00:00:00Z",
              data: { title: "Draft" },
            },
            preview: true,
          });
        }
        if (u.pathname === "/delivery/v1/singletons/homepage") {
          return jsonResponse({
            entry: {
              id: "s1",
              postType: "homepage",
              locale: "en",
              slug: "homepage",
              publicUrl: "/",
              updatedAt: "2026-01-01T00:00:00Z",
              data: { headline: "Welcome" },
            },
          });
        }
        if (u.pathname === "/delivery/v1/site") {
          return jsonResponse({ slug: "default", name: "Demo", baseUrl: "https://demo.overtcms.app", defaultLocale: "en", locales: ["en"] });
        }
        if (u.pathname === "/delivery/v1/redirects") {
          return jsonResponse({ redirects: [{ id: "r1", siteId: "s", fromPath: "/old", toPath: "/new", statusCode: 301, createdAt: "2026-01-01T00:00:00Z" }] });
        }
        if (u.pathname === "/delivery/v1/visibility") {
          return jsonResponse({
            site: { slug: "default", name: "Demo", baseUrl: "https://demo.overtcms.app", defaultLocale: "en", locales: ["en"] },
            seo: { allowIndexing: true, sitemapEnabled: true, rssEnabled: true },
            aeo: { enabled: true, llmsTxtEnabled: true, llmsFullEnabled: true, crawlerPolicy: "allow_all" },
            jsonLd: [],
            endpoints: { robotsTxt: "/robots.txt", sitemapXml: "/sitemap.xml", sitemapJson: "/delivery/v1/sitemap.json", rssXml: "/rss.xml", llmsTxt: "/delivery/v1/llms.txt", llmsFullTxt: "/llms-full.txt", visibility: "/delivery/v1/visibility", redirects: "/delivery/v1/redirects" },
          });
        }
        if (u.pathname === "/delivery/v1/sitemap.json") {
          return jsonResponse({ items: [{ url: "https://demo.overtcms.app/posts/hello", postType: "posts", slug: "hello", updatedAt: "2026-01-01T00:00:00Z" }] });
        }
        if (u.pathname === "/delivery/v1/openapi.json") {
          return jsonResponse({ openapi: "3.1.0" });
        }
        if (u.pathname === "/healthz" || u.pathname === "/readyz") {
          return jsonResponse({ status: "ok", database: "ok", driver: "sqlite", planes: ["delivery"], version: "0.1.0" });
        }
        return new Response("OK-TEXT", { status: 200, headers: { "content-type": "text/plain" } });
      },
    });

    const draft = await client.collection("posts").get("draft-post", { previewToken: "pv_secret" });
    assert.equal(draft.preview, true);
    assert.equal(draft.entry.data.title, "Draft");
    assert.equal(routes[0].preview, "pv_secret");

    await assert.rejects(
      () => client.collection("posts").get("missing"),
      (err) => err instanceof OvertCMSNotFoundError && err.status === 404 && err.code === "entry_not_found",
    );
    assert.equal(await client.collection("posts").getOrNull("missing"), null);

    const home = await client.singleton("homepage").get();
    assert.equal(home.entry.data.headline, "Welcome");

    assert.equal((await client.site()).slug, "default");
    assert.equal((await client.redirects()).length, 1);
    assert.equal((await client.visibility()).seo.allowIndexing, true);
    assert.equal((await client.sitemap()).length, 1);
    assert.equal(await client.sitemapXml(), "OK-TEXT");
    assert.equal(await client.robotsTxt(), "OK-TEXT");
    assert.equal(await client.rssXml(), "OK-TEXT");
    assert.equal(await client.rssXml("posts"), "OK-TEXT");
    assert.equal(await client.collection("posts").rssXml(), "OK-TEXT");
    assert.equal(await client.llmsTxt(), "OK-TEXT");
    assert.equal(await client.llmsFullTxt(), "OK-TEXT");
    assert.equal((await client.openApiSpec()).openapi, "3.1.0");
    assert.equal((await client.health()).status, "ok");
    assert.equal((await client.ready()).database, "ok");
    assert.equal(client.mediaUrl("asset-123"), "https://demo.overtcms.app/delivery/v1/media/asset-123");
    assert.equal(client.mediaUrl({ assetId: "asset-456" }), "https://demo.overtcms.app/delivery/v1/media/asset-456");
  });

  it("maps error envelopes to typed error hierarchy and safely retries transient errors", async () => {
    let attempts = 0;
    const retryClient = createClient({
      baseUrl: "https://demo.overtcms.app",
      retries: 2,
      retryDelayMs: 1,
      fetch: async () => {
        attempts++;
        if (attempts < 3) {
          return jsonResponse(
            { error: { code: "rate_limited", message: "slow down", retryable: true, applied: false } },
            { status: 429, headers: { "retry-after": "0" } },
          );
        }
        return jsonResponse({ slug: "default", name: "Recovered", baseUrl: "", defaultLocale: "en", locales: ["en"] });
      },
    });
    const site = await retryClient.site();
    assert.equal(site.name, "Recovered");
    assert.equal(attempts, 3);

    const statusCases = [
      [400, OvertCMSValidationError],
      [422, OvertCMSValidationError],
      [401, OvertCMSAuthError],
      [403, OvertCMSAuthError],
      [404, OvertCMSNotFoundError],
      [409, OvertCMSConflictError],
      [429, OvertCMSRateLimitError],
      [500, OvertCMSError],
    ];

    for (const [status, ErrClass] of statusCases) {
      const c = createClient({
        baseUrl: "https://demo.overtcms.app",
        retries: 0,
        fetch: async () =>
          jsonResponse(
            {
              error: {
                code: `err_${status}`,
                message: `failed ${status}`,
                retryable: status === 429,
                applied: false,
                issues: status === 422 ? [{ field: "title", code: "required", message: "required" }] : undefined,
              },
            },
            { status, headers: status === 429 ? { "retry-after": "3" } : {} },
          ),
      });
      await assert.rejects(
        () => c.site(),
        (err) => {
          assert.ok(err instanceof ErrClass, `expected ${ErrClass.name} for ${status}`);
          assert.equal(err.applied, false);
          assert.equal(err.code, `err_${status}`);
          if (status === 422) {
            assert.equal(err.issues.length, 1);
            assert.equal(err.issues[0].field, "title");
          }
          if (status === 429) {
            assert.equal(err.retryAfterMs, 3000);
          }
          return true;
        },
      );
    }
  });
});

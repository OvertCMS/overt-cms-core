import { after, before, describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createServer as createHttpServer } from "node:http";
import { createServer as createNetServer } from "node:net";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import {
  createClient,
  OvertCMSConflictError,
  OvertCMSNotFoundError,
} from "../../dist/index.js";
import { createAgentClient } from "../../dist/agent.js";
import { verifyWebhookRequest } from "../../dist/webhooks.js";

const SDK_ROOT = resolve(import.meta.dirname, "../..");
const REPO_ROOT = resolve(SDK_ROOT, "../..");
const CLI_PATH = join(SDK_ROOT, "dist/cli.js");

// Valid minimal 1x1 red PNG (68 bytes) and 1x1 blue PNG (68 bytes) so Go's magic-byte
// sniffer, image decoder, and SHA-256 deduplication validate both uploads authentically.
const PNG_RED_1X1 = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8DwHwAFBQIAX8jx0gAAAABJRU5ErkJggg==",
  "base64",
);
const PNG_BLUE_1X1 = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPj/HwADBwIAMCbHYQAAAABJRU5ErkJggg==",
  "base64",
);

async function getFreePort() {
  return new Promise((resolvePort, reject) => {
    const srv = createNetServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      srv.close(() => resolvePort(addr.port));
    });
  });
}

async function waitForReady(baseUrl, timeoutMs = 15_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`${baseUrl}/readyz`);
      if (res.ok) {
        return;
      }
    } catch {
      // Server still booting
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`OvertCMS server at ${baseUrl} did not become ready within ${timeoutMs}ms`);
}

describe("Live Go <-> JS Contract Integration (@overtcms/sdk against overt-cms-core)", () => {
  let workDir;
  let serverBin;
  let serverProc;
  let baseUrl;
  let serverLogs = "";

  before(async () => {
    workDir = mkdtempSync(join(tmpdir(), "overtcms-sdk-e2e-"));
    serverBin = join(workDir, "overtcms");

    execFileSync("go", ["build", "-o", serverBin, "./cmd/overtcms"], {
      cwd: REPO_ROOT,
      env: { ...process.env, CGO_ENABLED: "0" },
      stdio: "pipe",
    });

    const port = await getFreePort();
    baseUrl = `http://127.0.0.1:${port}`;
    const dbPath = join(workDir, "cms.db");
    const mediaDir = join(workDir, "media");

    serverProc = spawn(serverBin, ["serve"], {
      cwd: workDir,
      env: {
        ...process.env,
        OVERTCMS_BIND: `127.0.0.1:${port}`,
        OVERTCMS_DB_DRIVER: "sqlite",
        OVERTCMS_DB_DSN: dbPath,
        OVERTCMS_MEDIA_DRIVER: "local",
        OVERTCMS_MEDIA_LOCAL_DIR: mediaDir,
        OVERTCMS_AUTH_REQUIRED: "false",
        OVERTCMS_WEBHOOK_ALLOW_PRIVATE_IPS: "true",
        OVERTCMS_SECRET_KEY: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      },
      stdio: ["ignore", "pipe", "pipe"],
    });

    serverProc.stdout.on("data", (chunk) => {
      serverLogs += chunk.toString();
    });
    serverProc.stderr.on("data", (chunk) => {
      serverLogs += chunk.toString();
    });

    await waitForReady(baseUrl);
  });

  after(async () => {
    if (serverProc && !serverProc.killed) {
      serverProc.kill("SIGTERM");
      await new Promise((resolveExit) => {
        const timer = setTimeout(() => {
          serverProc.kill("SIGKILL");
          resolveExit();
        }, 3000);
        serverProc.once("exit", () => {
          clearTimeout(timer);
          resolveExit();
        });
      });
    }
    if (workDir) {
      rmSync(workDir, { recursive: true, force: true });
    }
  });

  it("exercises Agent Plane, Delivery Plane, Media, Webhooks, and CLI typegen end-to-end", async () => {
    const agent = createAgentClient({
      baseUrl,
      defaultLocale: "en",
      retries: 1,
    });
    const delivery = createClient({
      baseUrl,
      defaultLocale: "en",
      retries: 1,
    });

    // --- 1. Discovery, Health, Site & Schema Setup ---
    const disc = await agent.discovery();
    assert.equal(disc.cms, "overt-cms-core");
    assert.equal(disc.capabilities.batch, true);

    const health = await agent.health();
    assert.equal(health.status, "ready");
    assert.equal(health.database, "ok");

    const liveness = await delivery.health();
    assert.equal(liveness.status, "ok");
    const readiness = await delivery.ready();
    assert.equal(readiness.status, "ready");

    const promptMd = await agent.prompt();
    assert.ok(promptMd.length > 50);
    const promptJson = await agent.prompt({ format: "json" });
    assert.equal(promptJson.schemaFingerprint, disc.schemaFingerprint);

    const updatedSite = await agent.site.update({
      name: "OvertCMS Demo",
      baseUrl: "https://demo.overtcms.app",
    });
    assert.equal(updatedSite.name, "OvertCMS Demo");

    // Create reusable component `callout`
    const { component: callout } = await agent.schema.createComponent({
      slug: "callout",
      label: "Callout",
      instruction: "Use for short informational callout boxes.",
      fields: [
        { key: "title", label: "Title", type: "string", required: true, requiredOn: "draft" },
        { key: "tone", label: "Tone", type: "select", constraints: { options: [{ value: "info", label: "Info" }, { value: "warn", label: "Warning" }] } },
      ],
    });
    assert.equal(callout.slug, "callout");

    // Create `authors` collection
    await agent.schema.createPostType({
      slug: "authors",
      singularName: "Author",
      pluralName: "Authors",
      kind: "collection",
      urlTemplate: "/authors/{slug}",
      displayField: "name",
      slugSourceField: "name",
      fields: [
        { key: "name", label: "Name", type: "string", required: true, requiredOn: "draft", filterable: true, sortable: true },
        { key: "bio", label: "Bio", type: "text" },
      ],
    });

    // Create `categories` self-referencing collection for tree queries
    await agent.schema.createPostType({
      slug: "categories",
      singularName: "Category",
      pluralName: "Categories",
      kind: "collection",
      urlTemplate: "/categories/{slug}",
      displayField: "name",
      slugSourceField: "name",
      fields: [
        { key: "name", label: "Name", type: "string", required: true, requiredOn: "draft", filterable: true, sortable: true },
        { key: "parent", label: "Parent", type: "reference", filterable: true, constraints: { targets: ["categories"] } },
      ],
    });

    // Create `posts` collection with rich_html, reference, image, filterable number/string/select
    await agent.schema.createPostType({
      slug: "posts",
      singularName: "Post",
      pluralName: "Posts",
      kind: "collection",
      urlTemplate: "/posts/{slug}",
      displayField: "title",
      slugSourceField: "title",
      fields: [
        { key: "title", label: "Title", type: "string", required: true, requiredOn: "draft", filterable: true, sortable: true },
        { key: "excerpt", label: "Excerpt", type: "text", filterable: true },
        {
          key: "body",
          label: "Body",
          type: "rich_html",
          required: true,
          requiredOn: "publish",
          constraints: { allowedComponents: ["callout"] },
        },
        { key: "category", label: "Category", type: "select", filterable: true, constraints: { options: [{ value: "guides", label: "Guides" }, { value: "news", label: "News" }, { value: "releases", label: "Releases" }] } },
        { key: "rating", label: "Rating", type: "number", filterable: true, sortable: true },
        { key: "author", label: "Author", type: "reference", filterable: true, constraints: { targets: ["authors"] } },
        { key: "cover", label: "Cover", type: "image" },
      ],
    });

    // Create `homepage` singleton
    await agent.schema.createPostType({
      slug: "homepage",
      singularName: "Homepage",
      pluralName: "Homepage",
      kind: "singleton",
      urlTemplate: "/",
      displayField: "headline",
      fields: [
        { key: "headline", label: "Headline", type: "string", required: true, requiredOn: "draft" },
        { key: "tagline", label: "Tagline", type: "text" },
      ],
    });

    // --- 2. Media Uploads: Multipart AND 3-step Presigned Upload ---
    const smallUpload = await agent.media.upload(PNG_RED_1X1, {
      filename: "red.png",
      contentType: "image/png",
      alt: "Red pixel",
      multipartThresholdBytes: 1024,
    });
    assert.equal(smallUpload.asset.status, "ready");
    assert.equal(smallUpload.asset.kind, "image");
    assert.equal(smallUpload.asset.mimeType, "image/png");

    // Force 3-step upload-intent -> PUT -> complete by setting threshold below byteSize!
    const largeUpload = await agent.media.upload(PNG_BLUE_1X1, {
      filename: "blue.png",
      contentType: "image/png",
      alt: "Blue pixel",
      multipartThresholdBytes: 10,
    });
    assert.equal(largeUpload.asset.status, "ready");
    assert.notEqual(largeUpload.asset.id, smallUpload.asset.id);

    // Fetch raw bytes through Delivery Plane mediaUrl and verify exact match!
    const mediaResp = await fetch(delivery.mediaUrl(largeUpload.asset.id));
    assert.equal(mediaResp.status, 200);
    assert.equal(mediaResp.headers.get("content-type"), "image/png");
    const downloadedBytes = Buffer.from(await mediaResp.arrayBuffer());
    assert.deepEqual(downloadedBytes, PNG_BLUE_1X1);

    // --- 3. Content Authoring, Optimistic Locking, bodyPatches, Preview Token ---
    const authorRes = await agent.collection("authors").create({
      slug: "ada-lovelace",
      data: { name: "Ada Lovelace", bio: "Pioneer" },
    });
    const author = await agent.collection("authors").publish(authorRes.entry.id, {
      expectedVersion: authorRes.entry.version,
    });

    // Self-referencing tree entries
    const rootCatRes = await agent.collection("categories").create({
      slug: "engineering",
      data: { name: "Engineering" },
    });
    const rootCat = await agent.collection("categories").publish(rootCatRes.entry.id, {
      expectedVersion: rootCatRes.entry.version,
    });
    const childCatRes = await agent.collection("categories").create({
      slug: "databases",
      data: { name: "Databases", parent: rootCat.id },
    });
    const childCat = await agent.collection("categories").publish(childCatRes.entry.id, {
      expectedVersion: childCatRes.entry.version,
    });

    // Create post 1 with idempotency key & <cms-block type="callout">
    const post1Create = await agent.collection("posts").create(
      {
        slug: "getting-started",
        data: {
          title: "Getting Started with OvertCMS",
          excerpt: "Complete SDK guide",
          body: '<h2>Overview</h2><p>Initial body paragraph.</p><cms-block type="callout" data-props=\'{"title":"Tip","tone":"info"}\'></cms-block>',
          category: "guides",
          rating: 95,
          author: author.id,
          cover: { assetId: smallUpload.asset.id, alt: "Red pixel" },
        },
      },
      { idempotencyKey: "sdk-e2e-create-post-1" },
    );
    const post1 = post1Create.entry;

    // Verify operation receipt lookup
    const op = await agent.operations.get("sdk-e2e-create-post-1");
    assert.equal(op.status, "completed");

    // Patch post 1 with bodyPatches
    const post1Patched = await agent.collection("posts").update(post1.id, {
      expectedVersion: post1.version,
      bodyPatches: {
        body: [
          {
            op: "replace_exact",
            oldHtml: "<p>Initial body paragraph.</p>",
            newHtml: "<p>Updated body paragraph with more detail.</p><h3>Next Steps</h3><p>Ship fast.</p>",
          },
        ],
      },
      commitMessage: "Expand overview",
    });
    assert.equal(post1Patched.changed, true);
    assert.equal(post1Patched.entry.version, post1.version + 1);

    // Stale expectedVersion MUST throw OvertCMSConflictError (409)!
    await assert.rejects(
      () =>
        agent.collection("posts").update(post1.id, {
          expectedVersion: post1.version,
          data: { title: "Stale write" },
        }),
      (err) => err instanceof OvertCMSConflictError && err.status === 409,
    );

    // Publish post 1, then create a draft edit to test preview token!
    const post1Published = await agent.collection("posts").publish(post1.id, {
      expectedVersion: post1Patched.entry.version,
    });
    assert.equal(post1Published.status, "published");
    await agent.collection("posts").update(post1.id, {
      expectedVersion: post1Published.version,
      data: { title: "Getting Started (Draft Revision)" },
    });
    const previewTok = await agent.collection("posts").createPreviewToken(post1.id, { ttlSeconds: 300 });
    assert.ok(previewTok.token.startsWith("pv_"));

    // Create & publish post 2 and post 3 for filter/pagination tests
    const post2 = (
      await agent.collection("posts").create({
        slug: "release-notes",
        data: {
          title: "Release Notes v1",
          excerpt: "What is new",
          body: "<h2>Highlights</h2><p>Fast pure-Go engine.</p>",
          category: "releases",
          rating: 80,
          author: author.id,
        },
      })
    ).entry;
    const post2Published = await agent.collection("posts").publish(post2.id, {
      expectedVersion: post2.version,
    });

    const post3 = (
      await agent.collection("posts").create({
        slug: "edge-news",
        data: {
          title: "Edge Runtime News",
          excerpt: "Web standards everywhere",
          body: "<h2>Edge</h2><p>Zero runtime dependencies.</p>",
          category: "news",
          rating: 60,
          author: author.id,
        },
      })
    ).entry;
    await agent.collection("posts").publish(post3.id, {
      expectedVersion: post3.version,
    });

    // Update & publish singleton homepage
    const homeUpdated = await agent.singleton("homepage").update({
      data: { headline: "Welcome to OvertCMS", tagline: "Built for AI agents and humans" },
    });
    await agent.collection("homepage").publish(homeUpdated.entry.id, {
      expectedVersion: homeUpdated.entry.version,
    });

    // Create redirect & update visibility
    const redir = await agent.redirects.create({
      fromPath: "/old-guide",
      toPath: "/posts/getting-started",
      statusCode: 301,
    });
    assert.equal(redir.fromPath, "/old-guide");

    const visBefore = await agent.visibility.get();
    await agent.visibility.update({
      aeo: { ...visBefore.visibility.aeo, summary: "Official OvertCMS demo site." },
    });

    // --- 4. Delivery Plane Verification ---
    // Filter operators: eq, in, contains, gte, lte, _blocks
    const eqRes = await delivery.collection("posts").list({
      filter: { category: "guides" },
    });
    assert.equal(eqRes.items.length, 1);
    assert.equal(eqRes.items[0].slug, post1Published.slug);
    assert.ok(eqRes.meta.etag);
    assert.ok(eqRes.meta.surrogateKeys.includes("site:default"));
    assert.ok(eqRes.meta.surrogateKeys.includes("type:posts"));

    // Conditional If-None-Match -> 304 notModified
    const notMod = await delivery.collection("posts").list({
      filter: { category: "guides" },
      ifNoneMatch: eqRes.meta.etag,
    });
    assert.equal(notMod.notModified, true);
    assert.equal(notMod.meta.status, 304);

    const inRes = await delivery.collection("posts").list({
      filter: { category: { in: ["guides", "releases"] } },
    });
    assert.equal(inRes.items.length, 2);

    const containsRes = await delivery.collection("posts").list({
      filter: { title: { contains: "Release" } },
    });
    assert.equal(containsRes.items.length, 1);
    assert.equal(containsRes.items[0].slug, post2Published.slug);

    const rangeRes = await delivery.collection("posts").list({
      filter: { rating: { gte: 70, lte: 90 } },
    });
    assert.equal(rangeRes.items.length, 1);
    assert.equal(rangeRes.items[0].slug, post2Published.slug);

    const blocksRes = await delivery.collection("posts").list({
      filter: { _blocks: { eq: "callout" } },
    });
    assert.equal(blocksRes.items.length, 1);
    assert.equal(blocksRes.items[0].slug, post1Published.slug);

    // listAll cursor pagination (limit: 1 across 3 published posts)
    const allSlugs = [];
    for await (const entry of delivery.collection("posts").listAll({ limit: 1 })) {
      allSlugs.push(entry.slug);
    }
    assert.equal(allSlugs.length, 3);

    // Tree query
    const treeRes = await delivery.collection("categories").tree();
    assert.equal(treeRes.items.length, 1);
    assert.equal(treeRes.items[0].slug, rootCat.slug);
    assert.equal(treeRes.items[0].children?.length, 1);
    assert.equal(treeRes.items[0].children[0].slug, childCat.slug);

    // Expand + HTML projections on published entry vs draft preview
    const livePost = await delivery.collection("posts").get(post1Published.slug, {
      expand: ["author"],
      depth: 1,
      include: ["plainText", "wordCount", "readingTime", "headings"],
    });
    assert.equal(livePost.preview, false);
    assert.equal(livePost.entry.data.title, "Getting Started with OvertCMS");
    assert.equal(livePost.entry.data.author.slug, author.slug);
    assert.ok(livePost.entry.projections.body.wordCount > 0);
    assert.equal(livePost.entry.projections.body.headings.length, 2);

    const previewPost = await delivery.collection("posts").get(post1Published.slug, {
      previewToken: previewTok.token,
    });
    assert.equal(previewPost.preview, true);
    assert.equal(previewPost.entry.data.title, "Getting Started (Draft Revision)");

    // 404 -> OvertCMSNotFoundError
    await assert.rejects(
      () => delivery.collection("posts").get("does-not-exist"),
      (err) => err instanceof OvertCMSNotFoundError && err.status === 404,
    );

    // Singleton, site, redirects, visibility, sitemap, robots, rss, llms
    const homeDelivery = await delivery.singleton("homepage").get();
    assert.equal(homeDelivery.entry.data.headline, "Welcome to OvertCMS");

    assert.equal((await delivery.site()).name, "OvertCMS Demo");
    assert.equal((await delivery.redirects()).length, 1);
    assert.equal((await delivery.visibility()).aeo.summary, "Official OvertCMS demo site.");
    assert.ok((await delivery.sitemap()).length >= 4);
    assert.match(await delivery.sitemapXml(), /<urlset/);
    assert.match(await delivery.robotsTxt(), /User-agent:/);
    assert.match(await delivery.rssXml(), /<rss/);
    assert.match(await delivery.rssXml("posts"), /Getting Started with OvertCMS/);
    assert.match(await delivery.llmsTxt(), /OvertCMS Demo/);
    assert.match(await delivery.llmsFullTxt(), /OvertCMS Demo/);

    // --- 5. Real Go-Signed Webhook Verification ---
    let receivedRequest;
    const webhookServer = createHttpServer((req, res) => {
      const chunks = [];
      req.on("data", (c) => chunks.push(c));
      req.on("end", () => {
        const body = Buffer.concat(chunks);
        const headers = new Headers();
        for (const [k, v] of Object.entries(req.headers)) {
          if (typeof v === "string") headers.set(k, v);
        }
        receivedRequest = new Request(`http://127.0.0.1${req.url}`, {
          method: req.method,
          headers,
          body,
        });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end('{"ok":true}');
      });
    });

    await new Promise((r) => webhookServer.listen(0, "127.0.0.1", r));
    const whPort = webhookServer.address().port;
    try {
      const createWhRes = await fetch(`${baseUrl}/admin-api/v1/sites/default/webhooks`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: "SDK Contract Receiver",
          url: `http://127.0.0.1:${whPort}/hook`,
          events: ["*"],
        }),
      });
      assert.equal(createWhRes.status, 201, `webhook create failed: ${serverLogs}`);
      const { webhook, signingSecret } = await createWhRes.json();
      assert.ok(signingSecret.startsWith("whsec_"));

      const testWhRes = await fetch(
        `${baseUrl}/admin-api/v1/sites/default/webhooks/${webhook.id}/test`,
        { method: "POST" },
      );
      assert.equal(testWhRes.status, 200);
      assert.ok(receivedRequest, "expected real Go server to deliver signed webhook");

      const verified = await verifyWebhookRequest(receivedRequest, {
        secret: signingSecret,
      });
      assert.equal(verified.valid, true);
      if (verified.valid) {
        assert.equal(verified.event, "webhook.test");
        assert.equal(verified.payload.data.test, true);
      }
    } finally {
      webhookServer.close();
    }

    // --- 6. Live CLI `typegen` + Go `codegen` Parity + `tsc --noEmit` Compilation ---
    const liveTypesPath = join(workDir, "live-schema.ts");
    execFileSync(process.execPath, [CLI_PATH, "typegen", "--url", baseUrl, "--out", liveTypesPath], {
      stdio: "pipe",
    });
    const sdkGenerated = readFileSync(liveTypesPath, "utf8");

    // Compare against Go's `overtcms codegen --url <baseUrl>` — must match 100% including OvertSchema!
    const goGenerated = execFileSync(serverBin, ["codegen", "--url", baseUrl], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    const normalizedSdk = sdkGenerated.replace(
      "// Code generated by overtcms typegen. DO NOT EDIT.\n",
      "// Code generated by overtcms codegen. DO NOT EDIT.\n",
    );
    assert.equal(normalizedSdk, goGenerated, "SDK typegen output must match Go codegen byte-for-byte including OvertSchema");

    // Verify `overtcms schema pull` declarative JSON file works directly with `npx overtcms codegen --lang=ts --from-file=...`
    const pulledSchemaPath = join(workDir, "overtcms.schema.json");
    execFileSync(serverBin, ["schema", "pull", "--url", baseUrl, "--out", pulledSchemaPath], {
      stdio: "pipe",
    });
    const fromPulledPath = join(workDir, "from-pulled.ts");
    execFileSync(
      process.execPath,
      [CLI_PATH, "codegen", "--lang=ts", "--from-file", pulledSchemaPath, "--out", fromPulledPath],
      { stdio: "pipe" },
    );
    const fromPulled = readFileSync(fromPulledPath, "utf8");
    assert.match(fromPulled, /export const OVERTCMS_SCHEMA_VERSION = 0 as const;/);
    assert.match(fromPulled, /export interface OvertSchema \{/);

    // Compile a strict TypeScript consumer against the live generated schema!
    const consumerTs = join(workDir, "live-consumer.ts");
    writeFileSync(
      consumerTs,
      `import { createClient } from ${JSON.stringify(join(SDK_ROOT, "dist/index.js"))};
import { createAgentClient } from ${JSON.stringify(join(SDK_ROOT, "dist/agent.js"))};
import type { OvertSchema } from "./live-schema.js";

const cms = createClient<OvertSchema>({ baseUrl: ${JSON.stringify(baseUrl)} });
const ag = createAgentClient<OvertSchema>({ baseUrl: ${JSON.stringify(baseUrl)} });

async function verifyTypes() {
  const list = await cms.collection("posts").list();
  const title: string = list.items[0]!.data.title;
  const rating: number | undefined = list.items[0]!.data.rating;
  const home = await cms.singleton("homepage").get();
  const headline: string = home.entry.data.headline;
  await ag.collection("authors").create({ data: { name: "Grace" } });
  return { title, rating, headline };
}
void verifyTypes;
`,
    );
    execFileSync(
      join(SDK_ROOT, "node_modules/.bin/tsc"),
      ["--noEmit", "--strict", "--module", "NodeNext", "--moduleResolution", "NodeNext", "--target", "ES2022", consumerTs],
      { stdio: "pipe" },
    );

    // Verify `overtcms inspect` against live server
    const inspectOut = execFileSync(process.execPath, [CLI_PATH, "inspect", "--url", baseUrl], {
      encoding: "utf8",
    });
    assert.match(inspectOut, /OvertCMS Demo/);
    assert.match(inspectOut, /Collections \(3\)/);
    assert.match(inspectOut, /Singletons \(1\)/);
    assert.match(inspectOut, /Components \(1\)/);
  });
});

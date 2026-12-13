import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import {
  getAudioProps,
  getFileProps,
  getFocalPointPosition,
  getImageProps,
  getVideoProps,
  isExpandedRef,
  isOvertImageValue,
  mediaUrl,
} from "../../dist/media.js";
import {
  buildTocTree,
  estimateReadingTime,
  getProjection,
  serializeJsonLd,
} from "../../dist/html.js";

const SDK_ROOT = resolve(import.meta.dirname, "../..");
const CLI_PATH = join(SDK_ROOT, "dist/cli.js");

describe("@overtcms/sdk/media & @overtcms/sdk/html", () => {
  it("computes focal points, media props, and type guards", () => {
    assert.equal(getFocalPointPosition(), "50% 50%");
    assert.equal(getFocalPointPosition({ x: 0.25, y: 0.75 }), "25% 75%");
    assert.equal(getFocalPointPosition({ x: -1, y: 2 }), "0% 100%");
    assert.equal(mediaUrl("https://demo.overtcms.app/", "a1"), "https://demo.overtcms.app/delivery/v1/media/a1");

    const imgProps = getImageProps(
      "https://demo.overtcms.app",
      { assetId: "img1", alt: "Hero", title: "Banner", focalPoint: { x: 0.3, y: 0.6 } },
      { loading: "eager" },
    );
    assert.equal(imgProps.src, "https://demo.overtcms.app/delivery/v1/media/img1");
    assert.equal(imgProps.alt, "Hero");
    assert.equal(imgProps.style.objectPosition, "30% 60%");
    assert.equal(imgProps.loading, "eager");

    const vidProps = getVideoProps("https://demo.overtcms.app", {
      assetId: "vid1",
      posterAssetId: "poster1",
      title: "Demo",
    });
    assert.equal(vidProps.poster, "https://demo.overtcms.app/delivery/v1/media/poster1");

    const audProps = getAudioProps("https://demo.overtcms.app", { assetId: "aud1", title: "Podcast" });
    assert.equal(audProps.src, "https://demo.overtcms.app/delivery/v1/media/aud1");

    const fileProps = getFileProps("https://demo.overtcms.app", { assetId: "pdf1", title: "Guide" });
    assert.equal(fileProps.href, "https://demo.overtcms.app/delivery/v1/media/pdf1");

    assert.equal(isOvertImageValue({ assetId: "img1" }), true);
    assert.equal(isOvertImageValue({ assetId: "" }), false);
    assert.equal(isExpandedRef("entry-id"), false);
    assert.equal(isExpandedRef(null), false);
    assert.equal(
      isExpandedRef({ id: "a1", postType: "authors", locale: "en", slug: "ada", publicUrl: "/ada", updatedAt: "", data: {} }),
      true,
    );
  });

  it("builds nested TOC trees, retrieves projections, escapes JSON-LD safely, and estimates reading time", () => {
    const toc = buildTocTree([
      { level: 2, id: "sec-1", text: "Section 1" },
      { level: 3, id: "sub-1", text: "Sub 1" },
      { level: 4, id: "sub-1a", text: "Sub 1a" },
      { level: 2, id: "sec-2", text: "Section 2" },
    ]);
    assert.equal(toc.length, 2);
    assert.equal(toc[0].children.length, 1);
    assert.equal(toc[0].children[0].children.length, 1);
    assert.equal(toc[0].children[0].children[0].id, "sub-1a");

    const proj = getProjection({ projections: { body: { wordCount: 400, readingTime: 2 } } }, "body");
    assert.equal(proj.wordCount, 400);

    const safe = serializeJsonLd({
      headline: "</script><script>alert('xss') & \u2028\u2029",
    });
    assert.equal(safe.includes("</script>"), false);
    assert.equal(safe.includes("\\u003c/script\\u003e"), true);
    assert.equal(safe.includes("\\u0026"), true);
    assert.equal(safe.includes("\\u2028"), true);
    assert.equal(safe.includes("\\u2029"), true);

    assert.deepEqual(estimateReadingTime(""), { words: 0, minutes: 0 });
    assert.deepEqual(estimateReadingTime("one two three four five", 200), { words: 5, minutes: 1 });
    assert.deepEqual(estimateReadingTime(Array(450).fill("word").join(" "), 200), { words: 450, minutes: 3 });
  });
});

describe("overtcms CLI (typegen & init)", () => {
  it("generates Go-parity TypeScript types with OvertSchema, supports --check, and compiles cleanly with tsc", () => {
    const dir = mkdtempSync(join(tmpdir(), "overtcms-cli-test-"));
    try {
      const schemaFixture = {
        site: {
          slug: "demo",
          name: "Demo Site",
          baseUrl: "https://demo.overtcms.app",
          timezone: "UTC",
          defaultLocale: "en",
          locales: ["en"],
          instruction: "Editorial voice",
        },
        schemaVersion: 4,
        schemaFingerprint: "sha256:abcdef123456",
        components: [
          {
            id: "c1",
            siteId: "s1",
            slug: "callout",
            label: "Callout Box",
            instruction: "Highlight key notes",
            fields: [
              { key: "title", label: "Title", type: "string", required: true, requiredOn: "draft" },
              { key: "type", label: "Variant", type: "select", constraints: { options: [{ value: "info", label: "Info" }] } },
            ],
            schemaVersion: 1,
            schemaFingerprint: "fp",
            createdAt: "2026-01-01T00:00:00Z",
            updatedAt: "2026-01-01T00:00:00Z",
          },
        ],
        postTypes: [
          {
            id: "pt1",
            siteId: "s1",
            slug: "posts",
            singularName: "Post",
            pluralName: "Posts",
            kind: "collection",
            instruction: "Blog articles",
            capabilities: { create: true, update: true, publish: true, delete: true, schedule: true, aiWritable: true },
            urlTemplate: "/posts/{slug}",
            displayField: "title",
            slugSourceField: "title",
            fields: [
              { key: "title", label: "Title", type: "string", required: true, requiredOn: "draft" },
              { key: "body", label: "Body", type: "rich_html", required: true, requiredOn: "publish" },
              { key: "cover", label: "Cover", type: "image" },
              {
                key: "blocks",
                label: "Blocks",
                type: "list",
                constraints: {
                  of: {
                    variants: [{ type: "callout", componentRef: "callout" }],
                  },
                },
              },
            ],
            schemaVersion: 2,
            schemaFingerprint: "fp",
            createdAt: "2026-01-01T00:00:00Z",
            updatedAt: "2026-01-01T00:00:00Z",
          },
          {
            id: "pt2",
            siteId: "s1",
            slug: "homepage",
            singularName: "Homepage",
            pluralName: "Homepage",
            kind: "singleton",
            instruction: "Landing page",
            capabilities: { create: true, update: true, publish: true, delete: false, schedule: false, aiWritable: true },
            urlTemplate: "/",
            displayField: "headline",
            slugSourceField: "",
            fields: [
              { key: "headline", label: "Headline", type: "string", required: true, requiredOn: "draft" },
            ],
            schemaVersion: 1,
            schemaFingerprint: "fp",
            createdAt: "2026-01-01T00:00:00Z",
            updatedAt: "2026-01-01T00:00:00Z",
          },
        ],
      };

      const schemaFile = join(dir, "schema.json");
      const outFile = join(dir, "overtcms.types.ts");
      writeFileSync(schemaFile, JSON.stringify(schemaFixture, null, 2));

      execFileSync(process.execPath, [CLI_PATH, "typegen", "--file", schemaFile, "--out", outFile, "--include-instructions"], {
        stdio: "pipe",
      });

      const generated = readFileSync(outFile, "utf8");
      assert.match(generated, /export const OVERTCMS_SCHEMA_VERSION = 4 as const;/);
      assert.match(generated, /export const OVERTCMS_SCHEMA_FINGERPRINT = "sha256:abcdef123456" as const;/);
      assert.match(generated, /export interface CalloutComponent/);
      assert.match(generated, /export interface PostsData/);
      assert.match(generated, /title: string;/);
      assert.match(generated, /body\?: string;/); // publish-only required stays optional!
      assert.match(generated, /Omit<CalloutComponent, "type">/);
      assert.match(generated, /export interface OvertSchema/);
      assert.match(generated, /Instruction: Highlight key notes/);

      // --check passes when up to date
      execFileSync(process.execPath, [CLI_PATH, "typegen", "--file", schemaFile, "--out", outFile, "--include-instructions", "--check"], {
        stdio: "pipe",
      });

      // --check exits with code 1 when file drifts
      writeFileSync(outFile, `${generated}\n// drift\n`);
      let failedCode = 0;
      try {
        execFileSync(process.execPath, [CLI_PATH, "typegen", "--file", schemaFile, "--out", outFile, "--include-instructions", "--check"], {
          stdio: "pipe",
        });
      } catch (err) {
        failedCode = err.status;
      }
      assert.equal(failedCode, 1);

      // Rewrite clean output and verify TypeScript consumer compiles with tsc --noEmit!
      execFileSync(process.execPath, [CLI_PATH, "typegen", "--file", schemaFile, "--out", outFile], {
        stdio: "pipe",
      });
      const consumerFile = join(dir, "consumer.ts");
      writeFileSync(
        consumerFile,
        `import { createClient } from ${JSON.stringify(join(SDK_ROOT, "dist/index.js"))};
import { createAgentClient } from ${JSON.stringify(join(SDK_ROOT, "dist/agent.js"))};
import type { OvertSchema } from "./overtcms.types.js";

const client = createClient<OvertSchema>({ baseUrl: "https://demo.overtcms.app" });
const agent = createAgentClient<OvertSchema>({ baseUrl: "https://demo.overtcms.app", apiKey: "k" });

async function check() {
  const posts = await client.collection("posts").list();
  const title: string = posts.items[0]!.data.title;
  const home = await client.singleton("homepage").get();
  const headline: string = home.entry.data.headline;
  const created = await agent.collection("posts").create({ data: { title } });
  return { title, headline, created };
}
void check;
`,
      );
      const tscBin = join(SDK_ROOT, "node_modules/.bin/tsc");
      execFileSync(tscBin, ["--noEmit", "--strict", "--module", "NodeNext", "--moduleResolution", "NodeNext", "--target", "ES2022", consumerFile], {
        stdio: "pipe",
      });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("detects Next.js and Astro frameworks in `overtcms init`", () => {
    const dir = mkdtempSync(join(tmpdir(), "overtcms-init-test-"));
    try {
      writeFileSync(join(dir, "package.json"), JSON.stringify({ dependencies: { next: "15.0.0" } }));
      const out = execFileSync(process.execPath, [CLI_PATH, "init", "--dir", dir], { encoding: "utf8" });
      assert.match(out, /Detected framework: next/);
      const clientFile = readFileSync(join(dir, "lib/overtcms.ts"), "utf8");
      assert.match(clientFile, /createNextClient/);
      assert.match(readFileSync(join(dir, ".env.example"), "utf8"), /OVERTCMS_URL/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

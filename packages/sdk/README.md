# `@overtcms/sdk`

Official zero-dependency JavaScript & TypeScript SDK and CLI for [OvertCMS](https://overtcms.com).

Built exclusively on Web Standards (`fetch`, `URL`, `URLSearchParams`, `Headers`, `FormData`, `Blob`, `AbortSignal`, `crypto.subtle`) so every runtime module works identically on **Node.js >= 18**, **Bun >= 1.0**, **Deno**, **Cloudflare Workers**, **Vercel Edge**, and **browsers**.

## Highlights

- **Zero runtime dependencies** (`dependencies: {}`), dual **ESM + CJS** builds, and full `.d.ts` declarations.
- **100% Delivery Plane coverage** (`@overtcms/sdk`): typed collections, deterministic sorted filter queries (`eq`, `in`, `contains`, `gte`, `lte`, `_blocks`), keyset pagination (`listAll`), self-referencing `tree()`, batched `expand`, HTML projections (`plainText`, `wordCount`, `readingTime`, `headings`), `ETag` / `If-None-Match` (`304 Not Modified`), `Surrogate-Key` parsing, signed draft previews (`X-Preview-Token`), singletons, site/redirects/visibility/SEO/AEO/health endpoints, and safe retries.
- **100% Agent / Write Plane coverage** (`@overtcms/sdk/agent`): discovery, schema CRUD, site/visibility/redirects management, entry CRUD & lifecycle transitions, `bodyPatches`, optimistic locking (`expectedVersion` / `If-Match`), `Idempotency-Key`, `If-Schema-Fingerprint`, batch operations, version history & diffs, preview token generation, and smart media uploads (single-request multipart for small files, automatic 3-step `upload-intent` → `PUT` → `complete` for large files).
- **Web Crypto webhook verification** (`@overtcms/sdk/webhooks`): constant-time HMAC-SHA-256 verification matching `overt-cms-core`, strict timestamp parsing, replay protection, and typed discriminated unions for all 15 canonical OvertCMS events.
- **First-class Next.js App Router & Astro 5 integrations** (`@overtcms/sdk/next`, `@overtcms/sdk/astro`) with optional peer dependencies.
- **Media & HTML helpers** (`@overtcms/sdk/media`, `@overtcms/sdk/html`): focal-point CSS `objectPosition`, safe JSON-LD serialization, nested TOC trees, and reading time helpers.
- **CLI** (`overtcms`): `typegen` (with `--check` and `--watch`), `inspect`, and `init`.

## Installation

```bash
npm install @overtcms/sdk
# or
bun add @overtcms/sdk
# or
pnpm add @overtcms/sdk
```

## Quick Start — Delivery Client (`@overtcms/sdk`)

```ts
import { createClient } from "@overtcms/sdk";
import type { OvertSchema } from "./overtcms.types";

const cms = createClient<OvertSchema>({
  baseUrl: "https://demo.overtcms.app",
  site: "default",
  defaultLocale: "en",
});

// List published posts with typed filters, expansion, and HTML projections
const { items, hasMore, nextCursor, meta } = await cms.collection("posts").list({
  filter: {
    category: { in: ["guides", "releases"] },
    rating: { gte: 80 },
    _blocks: { eq: "callout" },
  },
  sort: "-publishedAt",
  expand: ["author"],
  depth: 1,
  include: ["plainText", "wordCount", "readingTime", "headings"],
  limit: 20,
});

// Auto-paginate all entries safely via keyset cursor
for await (const post of cms.collection("posts").listAll({ limit: 50, maxPages: 100 })) {
  console.log(post.slug, post.data.title);
}

// Fetch a single entry or signed draft preview
const { entry, preview } = await cms.collection("posts").get("hello-world", {
  previewToken: process.env.PREVIEW_TOKEN,
});

// Conditional ETag / 304 Not Modified
const cached = await cms.collection("posts").list({ ifNoneMatch: meta.etag });
if (cached.notModified) {
  // Reuse previously cached items
}

// Singletons, site metadata, redirects, SEO & AEO artifacts
const { entry: homepage } = await cms.singleton("homepage").get();
const site = await cms.site();
const redirects = await cms.redirects();
const visibility = await cms.visibility();
const sitemap = await cms.sitemap();
const robotsTxt = await cms.robotsTxt();
const llmsTxt = await cms.llmsTxt();
```

### Typed Error Hierarchy

Every `4xx`/`5xx` error from OvertCMS maps cleanly to a typed subclass of `OvertCMSError` (works across all subpaths in both ESM and CJS):

- `OvertCMSNotFoundError` (`404`)
- `OvertCMSValidationError` (`400` / `422`, exposes `.issues`)
- `OvertCMSAuthError` (`401` / `403`)
- `OvertCMSConflictError` (`409`)
- `OvertCMSRateLimitError` (`429`, exposes `.retryAfterMs`)
- `OvertCMSError` (base class with `.status`, `.code`, `.retryable`, `.applied`, `.issues`, `.details`, `.requestId`)

## Agent / Write Client (`@overtcms/sdk/agent`)

```ts
import { createAgentClient } from "@overtcms/sdk/agent";
import type { OvertSchema } from "./overtcms.types";

const agent = createAgentClient<OvertSchema>({
  baseUrl: "https://demo.overtcms.app",
  apiKey: process.env.OVERTCMS_AGENT_KEY!,
  site: "default",
});

// Create an entry idempotently
const { entry } = await agent.collection("posts").create(
  {
    slug: "launch-announcement",
    data: {
      title: "Launch Announcement",
      body: "<h2>Overview</h2><p>Hello from OvertCMS.</p>",
    },
  },
  { idempotencyKey: "create-launch-post-v1" },
);

// Targeted rich_html edits with optimistic locking
const updated = await agent.collection("posts").update(entry!.id, {
  expectedVersion: entry!.version,
  bodyPatches: {
    body: [
      {
        op: "append_after",
        anchorHtml: "<p>Hello from OvertCMS.</p>",
        insertHtml: "<p>Shipped with zero runtime dependencies.</p>",
      },
    ],
  },
});

// Publish with optimistic version check
await agent.collection("posts").publish(updated.entry.id, {
  expectedVersion: updated.entry.version,
});

// Smart media upload (automatically chooses multipart vs 3-step presigned upload)
const uploaded = await agent.media.upload(fileBytes, {
  filename: "hero.png",
  contentType: "image/png",
  alt: "Hero banner",
});
```

## Webhook Verification (`@overtcms/sdk/webhooks`)

```ts
import { verifyWebhookRequest } from "@overtcms/sdk/webhooks";

export async function POST(request: Request): Promise<Response> {
  const result = await verifyWebhookRequest(request, {
    secret: process.env.OVERTCMS_WEBHOOK_SECRET!,
    maxAgeSeconds: 300,
  });

  if (!result.valid) {
    return new Response(result.reason, { status: 401 });
  }

  switch (result.payload.event) {
    case "entry.published":
      console.log("Published:", result.payload.data.postType, result.payload.data.slug);
      break;
    case "site.visibility.updated":
      console.log("Visibility updated");
      break;
  }

  return Response.json({ ok: true });
}
```

## Next.js App Router (`@overtcms/sdk/next`)

```ts
// lib/overtcms.ts
import { createNextClient } from "@overtcms/sdk/next";
import type { OvertSchema } from "./overtcms.types";

export const cms = createNextClient<OvertSchema>({
  baseUrl: process.env.OVERTCMS_URL!,
  site: process.env.OVERTCMS_SITE,
  revalidate: 60,
});
```

```ts
// app/api/revalidate/route.ts
import { createRevalidateHandler } from "@overtcms/sdk/next";

export const POST = createRevalidateHandler({
  secret: process.env.OVERTCMS_WEBHOOK_SECRET!,
  site: process.env.OVERTCMS_SITE,
});
```

```ts
// app/api/draft/route.ts
import { createDraftModeHandler } from "@overtcms/sdk/next";
import { cms } from "@/lib/overtcms";

export const GET = createDraftModeHandler({ client: cms });
```

Additional Next.js helpers: `createDisableDraftModeHandler`, `getPreviewTokenFromCookies`, `buildNextMetadata`, `buildNextSitemap`, and `buildNextRedirects`.

## Astro 5 Content Layer (`@overtcms/sdk/astro`)

```ts
// src/content.config.ts
import { defineCollection } from "astro:content";
import { overtcmsLoader } from "@overtcms/sdk/astro";

export const collections = {
  posts: defineCollection({
    loader: overtcmsLoader({
      baseUrl: import.meta.env.OVERTCMS_URL,
      collection: "posts",
      htmlField: "body",
    }),
  }),
};
```

## Media & HTML Utilities (`@overtcms/sdk/media`, `@overtcms/sdk/html`)

```ts
import { getImageProps, getFocalPointPosition, isExpandedRef } from "@overtcms/sdk/media";
import { buildTocTree, getProjection, serializeJsonLd, estimateReadingTime } from "@overtcms/sdk/html";

const imgProps = getImageProps("https://demo.overtcms.app", post.data.cover);
const toc = buildTocTree(getProjection(post, "body")?.headings ?? []);
const safeJsonLd = serializeJsonLd(visibility.jsonLd);
```

## CLI (`overtcms`)

```bash
# Generate TypeScript types from a running OvertCMS server
npx overtcms typegen --url https://demo.overtcms.app --token "$OVERTCMS_AGENT_KEY" --out src/overtcms.types.ts

# CI schema drift check (exits with code 1 if types are out of date)
npx overtcms typegen --url https://demo.overtcms.app --token "$OVERTCMS_AGENT_KEY" --out src/overtcms.types.ts --check

# Generate offline from an exported SiteSchemaContract JSON file
npx overtcms typegen --file ./schema.json --out src/overtcms.types.ts

# Inspect site health, schema version/fingerprint, collections, singletons, and components
npx overtcms inspect --url https://demo.overtcms.app --token "$OVERTCMS_AGENT_KEY"

# Detect your framework (Next.js, Astro, SvelteKit, Remix, Vite, Bun) and scaffold starter files
npx overtcms init
```

## License

Apache-2.0

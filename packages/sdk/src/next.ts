import {
  createClient,
  type DeliveryClient,
  type DeliveryClientConfig,
  type DeliveryCollectionClient,
  type DeliverySingletonClient,
} from "./delivery.js";
import type {
  DeliveryConditionalSingleResult,
  DeliveryGetOptions,
  DeliveryListAllOptions,
  DeliveryListOptions,
  DeliveryListResult,
  DeliveryRequestOptions,
  DeliverySingleResult,
  DeliveryTreeOptions,
  OvertEntry,
  OvertImageValue,
  OvertSchema,
  PublicVisibilityPayload,
} from "./types.js";
import {
  verifyWebhookRequest,
  type OvertCMSWebhookEvent,
  type VerifiedWebhookDelivery,
} from "./webhooks.js";

export const DEFAULT_PREVIEW_COOKIE_NAME = "__overtcms_preview_token";

export interface OvertTagHelpers {
  site(): string;
  type(postType: string): string;
  entry(postType: string, slug: string): string;
  singleton(slug: string): string;
  redirects(): string;
  visibility(): string;
  sitemap(): string;
  forEvent(event: OvertCMSWebhookEvent): string[];
}

export function createOvertTags(siteSlug?: string): OvertTagHelpers {
  const site = (siteSlug?.trim() || "default");
  const helpers: OvertTagHelpers = {
    site: () => `overtcms:site:${site}`,
    type: (postType: string) => `overtcms:type:${postType}`,
    entry: (postType: string, slug: string) => `overtcms:slug:${postType}:${slug}`,
    singleton: (slug: string) => `overtcms:singleton:${slug}`,
    redirects: () => "overtcms:redirects",
    visibility: () => "overtcms:visibility",
    sitemap: () => "overtcms:sitemap",
    forEvent: (ev: OvertCMSWebhookEvent): string[] => {
      const tags = new Set<string>([helpers.site()]);
      switch (ev.event) {
        case "entry.created":
        case "entry.updated":
        case "entry.published":
        case "entry.unpublished":
        case "entry.scheduled":
        case "entry.archived":
        case "entry.trashed":
        case "entry.purged": {
          const data = ev.data;
          if (typeof data.postType === "string" && data.postType) {
            tags.add(helpers.type(data.postType));
            tags.add(helpers.singleton(data.postType));
            if (typeof data.slug === "string" && data.slug) {
              tags.add(helpers.entry(data.postType, data.slug));
            }
            if (typeof data.previousSlug === "string" && data.previousSlug) {
              tags.add(helpers.entry(data.postType, data.previousSlug));
            }
          }
          if (
            ev.event === "entry.published" ||
            ev.event === "entry.unpublished" ||
            ev.event === "entry.archived" ||
            ev.event === "entry.trashed" ||
            ev.event === "entry.purged"
          ) {
            tags.add(helpers.sitemap());
            tags.add(helpers.redirects());
          }
          break;
        }
        case "schema.updated": {
          if (typeof ev.data.postType === "string" && ev.data.postType) {
            tags.add(helpers.type(ev.data.postType));
          }
          break;
        }
        case "site.updated":
        case "site.visibility.updated": {
          tags.add(helpers.visibility());
          tags.add(helpers.sitemap());
          break;
        }
        case "redirect.updated":
        case "redirect.deleted": {
          tags.add(helpers.redirects());
          break;
        }
        case "media.created":
        case "media.deleted":
        case "webhook.test":
          break;
      }
      return Array.from(tags);
    },
  };
  return helpers;
}

export interface NextClientConfig extends DeliveryClientConfig {
  /** Next.js fetch cache revalidation period in seconds, or `false` for indefinite tag-based caching (default: 60). */
  revalidate?: number | false;
  /** Additional Next.js cache tags appended to every cached request. */
  defaultTags?: string[];
}

export interface NextDeliveryClient<
  TSchema extends OvertSchema<object, object, object> = OvertSchema,
> extends DeliveryClient<TSchema> {
  readonly tags: OvertTagHelpers;
}

function mergeNextFetchInit(
  existing: (RequestInit & Record<string, unknown>) | undefined,
  options: { preview?: boolean; revalidate: number | false; tags: string[] },
): RequestInit & Record<string, unknown> {
  if (options.preview) {
    const rest = { ...(existing ?? {}) };
    delete rest.next;
    return {
      ...rest,
      cache: "no-store",
    };
  }
  const existingNext =
    existing && typeof existing.next === "object" && existing.next !== null
      ? (existing.next as { revalidate?: number | false; tags?: string[] })
      : {};
  const mergedTags = Array.from(
    new Set([...(options.tags ?? []), ...(Array.isArray(existingNext.tags) ? existingNext.tags : [])]),
  );
  return {
    ...(existing ?? {}),
    next: {
      ...existingNext,
      revalidate: existingNext.revalidate !== undefined ? existingNext.revalidate : options.revalidate,
      tags: mergedTags,
    },
  };
}

export function createNextClient<
  TSchema extends OvertSchema<object, object, object> = OvertSchema,
>(config: NextClientConfig): NextDeliveryClient<TSchema> {
  const baseClient = createClient<TSchema>(config);
  const tags = createOvertTags(config.site);
  const revalidate = config.revalidate !== undefined ? config.revalidate : 60;
  const defaultTags = config.defaultTags ?? [];

  function withCacheOptions<T extends DeliveryRequestOptions | undefined>(
    opts: T,
    routeTags: string[],
    preview?: boolean,
  ): T & DeliveryRequestOptions {
    const fetchInit = mergeNextFetchInit(opts?.fetchInit, {
      preview,
      revalidate,
      tags: [...defaultTags, ...routeTags],
    });
    return {
      ...(opts ?? {}),
      fetchInit,
    } as T & DeliveryRequestOptions;
  }

  function wrapCollection<TData>(slug: string): DeliveryCollectionClient<TData> {
    const inner = baseClient.collection<TData>(slug);

    async function get(
      idOrSlug: string,
      options: DeliveryGetOptions & { ifNoneMatch: string },
    ): Promise<DeliveryConditionalSingleResult<TData>>;
    async function get(
      idOrSlug: string,
      options?: DeliveryGetOptions,
    ): Promise<DeliverySingleResult<TData>>;
    async function get(
      idOrSlug: string,
      options?: DeliveryGetOptions,
    ): Promise<DeliveryConditionalSingleResult<TData>> {
      const isPreview = Boolean(options?.previewToken?.trim() || options?.draftPreview);
      const merged = withCacheOptions(
        options,
        [tags.site(), tags.type(slug), tags.entry(slug, idOrSlug)],
        isPreview,
      );
      if (merged.ifNoneMatch) {
        return inner.get(idOrSlug, merged as DeliveryGetOptions & { ifNoneMatch: string });
      }
      return inner.get(idOrSlug, merged);
    }

    return {
      slug: inner.slug,
      list: (options?: DeliveryListOptions<TData>): Promise<DeliveryListResult<TData>> =>
        inner.list(withCacheOptions(options, [tags.site(), tags.type(slug)], Boolean(options?.draftPreview))),
      listAll: (options?: DeliveryListAllOptions<TData>): AsyncGenerator<OvertEntry<TData>, void, undefined> =>
        inner.listAll(withCacheOptions(options, [tags.site(), tags.type(slug)], Boolean(options?.draftPreview))),
      tree: (options?: DeliveryTreeOptions<TData>): Promise<DeliveryListResult<TData>> =>
        inner.tree(withCacheOptions(options, [tags.site(), tags.type(slug)], Boolean(options?.draftPreview))),
      get,
      getOrNull: (idOrSlug: string, options?: DeliveryGetOptions) => {
        const isPreview = Boolean(options?.previewToken?.trim() || options?.draftPreview);
        return inner.getOrNull(
          idOrSlug,
          withCacheOptions(
            options,
            [tags.site(), tags.type(slug), tags.entry(slug, idOrSlug)],
            isPreview,
          ),
        );
      },
      rssXml: (options?: DeliveryRequestOptions) =>
        inner.rssXml(withCacheOptions(options, [tags.site(), tags.type(slug)])),
    };
  }

  function wrapSingleton<TData>(slug: string): DeliverySingletonClient<TData> {
    const inner = baseClient.singleton<TData>(slug);

    async function get(
      options: DeliveryGetOptions & { ifNoneMatch: string },
    ): Promise<DeliveryConditionalSingleResult<TData>>;
    async function get(
      options?: DeliveryGetOptions,
    ): Promise<DeliverySingleResult<TData>>;
    async function get(
      options?: DeliveryGetOptions,
    ): Promise<DeliveryConditionalSingleResult<TData>> {
      const isPreview = Boolean(options?.previewToken?.trim() || options?.draftPreview);
      const merged = withCacheOptions(
        options,
        [tags.site(), tags.singleton(slug), tags.type(slug)],
        isPreview,
      );
      if (merged.ifNoneMatch) {
        return inner.get(merged as DeliveryGetOptions & { ifNoneMatch: string });
      }
      return inner.get(merged);
    }

    return {
      slug: inner.slug,
      get,
      getOrNull: (options?: DeliveryGetOptions) => {
        const isPreview = Boolean(options?.previewToken?.trim() || options?.draftPreview);
        return inner.getOrNull(
          withCacheOptions(
            options,
            [tags.site(), tags.singleton(slug), tags.type(slug)],
            isPreview,
          ),
        );
      },
    };
  }

  return {
    baseUrl: baseClient.baseUrl,
    siteSlug: baseClient.siteSlug,
    tags,
    collection: wrapCollection as DeliveryClient<TSchema>["collection"],
    singleton: wrapSingleton as DeliveryClient<TSchema>["singleton"],
    site: (options) => baseClient.site(withCacheOptions(options, [tags.site()])),
    redirects: (options) =>
      baseClient.redirects(withCacheOptions(options, [tags.site(), tags.redirects()])),
    visibility: (options) =>
      baseClient.visibility(withCacheOptions(options, [tags.site(), tags.visibility()])),
    sitemap: (options) =>
      baseClient.sitemap(withCacheOptions(options, [tags.site(), tags.sitemap()])),
    sitemapXml: (options) =>
      baseClient.sitemapXml(withCacheOptions(options, [tags.site(), tags.sitemap()])),
    robotsTxt: (options) =>
      baseClient.robotsTxt(withCacheOptions(options, [tags.site(), tags.visibility()])),
    rssXml: (postType, options) =>
      baseClient.rssXml(
        postType,
        withCacheOptions(
          options,
          postType ? [tags.site(), tags.type(postType)] : [tags.site(), tags.visibility()],
        ),
      ),
    llmsTxt: (options) =>
      baseClient.llmsTxt(withCacheOptions(options, [tags.site(), tags.visibility()])),
    llmsFullTxt: (options) =>
      baseClient.llmsFullTxt(withCacheOptions(options, [tags.site(), tags.visibility()])),
    mediaUrl: baseClient.mediaUrl,
    getForm: (slug, options) => baseClient.getForm(slug, withCacheOptions(options, [tags.site()], true)),
    submitForm: (slug, data, options) => baseClient.submitForm(slug, data, options),
    openApiSpec: (options) => baseClient.openApiSpec(withCacheOptions(options, [tags.site()])),
    health: (options) => baseClient.health(options),
    ready: (options) => baseClient.ready(options),
  };
}

// --- Dynamic Next.js runtime bridges (no hard import of `next` required) ---

export type RevalidateTagFn = (tag: string, profile?: string) => void | Promise<void>;
export type RevalidatePathFn = (path: string, type?: "page" | "layout") => void | Promise<void>;

export interface DraftModeController {
  enable(): void | Promise<void>;
  disable(): void | Promise<void>;
  isEnabled?: boolean;
}

export interface CookieStoreLike {
  get(name: string): { value: string } | undefined;
  set?(
    name: string,
    value: string,
    options?: {
      httpOnly?: boolean;
      sameSite?: "lax" | "strict" | "none";
      secure?: boolean;
      path?: string;
      maxAge?: number;
    },
  ): void;
  delete?(name: string): void;
}

async function loadNextCache(): Promise<{
  revalidateTag: RevalidateTagFn;
  revalidatePath: RevalidatePathFn;
}> {
  const modName = "next/cache";
  const mod = (await import(modName)) as {
    revalidateTag?: RevalidateTagFn;
    revalidatePath?: RevalidatePathFn;
  };
  if (typeof mod.revalidateTag !== "function" || typeof mod.revalidatePath !== "function") {
    throw new Error("next/cache is unavailable. Install Next.js >=14 or supply revalidateTag/revalidatePath overrides.");
  }
  return {
    revalidateTag: mod.revalidateTag,
    revalidatePath: mod.revalidatePath,
  };
}

async function loadNextHeaders(): Promise<{
  draftMode: () => Promise<DraftModeController> | DraftModeController;
  cookies: () => Promise<CookieStoreLike> | CookieStoreLike;
}> {
  const modName = "next/headers";
  const mod = (await import(modName)) as {
    draftMode?: () => Promise<DraftModeController> | DraftModeController;
    cookies?: () => Promise<CookieStoreLike> | CookieStoreLike;
  };
  if (typeof mod.draftMode !== "function" || typeof mod.cookies !== "function") {
    throw new Error("next/headers is unavailable. Install Next.js >=14 or supply draftMode/cookies overrides.");
  }
  return {
    draftMode: mod.draftMode,
    cookies: mod.cookies,
  };
}

// --- Revalidate Webhook Handler ---

export interface RevalidateHandlerOptions {
  /** OvertCMS webhook signing secret (`whsec_...`). */
  secret: string;
  /** Site slug matching `createNextClient({ site })` (default: "default"). */
  site?: string;
  /** Maximum replay tolerance window in seconds (default: 300). */
  maxAgeSeconds?: number;
  /** Optional clock provider for deterministic tests. */
  now?: () => Date | number;
  /** Optional override for `revalidateTag` from `next/cache`. */
  revalidateTag?: RevalidateTagFn;
  /** Optional override for `revalidatePath` from `next/cache`. */
  revalidatePath?: RevalidatePathFn;
  /** Optional callback invoked after tags are revalidated. */
  onEvent?: (
    verified: VerifiedWebhookDelivery,
    helpers: {
      revalidateTag: RevalidateTagFn;
      revalidatePath: RevalidatePathFn;
      tags: string[];
    },
  ) => void | Promise<void>;
}

export function createRevalidateHandler(
  options: RevalidateHandlerOptions,
): (request: Request) => Promise<Response> {
  const tagHelpers = createOvertTags(options.site);

  return async (request: Request): Promise<Response> => {
    const result = await verifyWebhookRequest(request, {
      secret: options.secret,
      maxAgeSeconds: options.maxAgeSeconds,
      now: options.now ? options.now() : undefined,
    });

    if (!result.valid) {
      return new Response(
        JSON.stringify({ revalidated: false, error: result.reason }),
        {
          status: 401,
          headers: { "Content-Type": "application/json; charset=utf-8" },
        },
      );
    }

    let revalidateTag = options.revalidateTag;
    let revalidatePath = options.revalidatePath;
    if (!revalidateTag || !revalidatePath) {
      const nextCache = await loadNextCache();
      revalidateTag = revalidateTag ?? nextCache.revalidateTag;
      revalidatePath = revalidatePath ?? nextCache.revalidatePath;
    }

    const tags = tagHelpers.forEvent(result.payload);
    for (const tag of tags) {
      await revalidateTag(tag);
    }

    if (options.onEvent) {
      await options.onEvent(result, {
        revalidateTag,
        revalidatePath,
        tags,
      });
    }

    return new Response(
      JSON.stringify({
        revalidated: true,
        event: result.event,
        deliveryId: result.deliveryId,
        tags,
      }),
      {
        status: 200,
        headers: { "Content-Type": "application/json; charset=utf-8" },
      },
    );
  };
}

// --- Safe Redirect Validation (Strict Open-Redirect Protection) ---

/**
 * Validates that a redirect target is a strict same-origin relative path (e.g. `/posts/hello?draft=1`).
 * Rejects protocol-relative URLs (`//evil.com`), backslashes (`/\evil.com`), control chars, and absolute URLs.
 */
export function validateSafeRelativeRedirect(raw: string | null | undefined, fallback: string = "/"): string | null {
  const candidate = (raw ?? "").trim();
  if (!candidate) {
    return fallback;
  }
  // Must start with a single forward slash and never be protocol-relative or contain backslashes/control chars.
  if (!candidate.startsWith("/") || candidate.startsWith("//") || candidate.startsWith("/\\")) {
    return null;
  }
  if (candidate.includes("\\")) {
    return null;
  }
  for (let i = 0; i < candidate.length; i++) {
    const code = candidate.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return null;
    }
  }
  // Confirm URL resolution against an arbitrary origin stays on that exact origin.
  try {
    const base = "https://overtcms.invalid";
    const resolved = new URL(candidate, base);
    if (resolved.origin !== base) {
      return null;
    }
    return `${resolved.pathname}${resolved.search}${resolved.hash}`;
  } catch {
    return null;
  }
}

// --- Draft Mode Handlers & Cookie Helpers ---

export interface DraftModeHandlerOptions {
  /** Preconfigured DeliveryClient used to validate preview tokens against OvertCMS. */
  client?: DeliveryClient<OvertSchema<object, object, object>>;
  /** Or pass baseUrl (+ optional apiKey/site/fetch) to construct a client automatically. */
  baseUrl?: string;
  apiKey?: string;
  site?: string;
  fetch?: typeof fetch;
  /** Cookie name used to store the preview token (default: "__overtcms_preview_token"). */
  cookieName?: string;
  /** Fallback redirect path when `redirect`/`path` query param is omitted (default: "/"). */
  defaultRedirect?: string;
  /** Whether to set the Secure cookie attribute (defaults to true on https or NODE_ENV=production). */
  secure?: boolean;
  /** Cookie max-age in seconds (default: 1800 = 30 minutes). */
  cookieMaxAgeSeconds?: number;
  /** Injectable override for `draftMode()` from `next/headers`. */
  draftMode?: () => Promise<DraftModeController> | DraftModeController;
  /** Injectable override for `cookies()` from `next/headers`. */
  cookies?: () => Promise<CookieStoreLike> | CookieStoreLike;
}

function serializeSetCookie(
  name: string,
  value: string,
  opts: { httpOnly: boolean; sameSite: "Lax" | "Strict" | "None"; secure: boolean; path: string; maxAge: number },
): string {
  const parts = [
    `${name}=${encodeURIComponent(value)}`,
    `Path=${opts.path}`,
    `SameSite=${opts.sameSite}`,
    `Max-Age=${opts.maxAge}`,
  ];
  if (opts.httpOnly) {
    parts.push("HttpOnly");
  }
  if (opts.secure) {
    parts.push("Secure");
  }
  return parts.join("; ");
}

export function createDraftModeHandler(
  options: DraftModeHandlerOptions,
): (request: Request) => Promise<Response> {
  const client =
    options.client ??
    (options.baseUrl
      ? createClient({
          baseUrl: options.baseUrl,
          apiKey: options.apiKey,
          site: options.site,
          fetch: options.fetch,
        })
      : undefined);

  if (!client) {
    throw new Error("createDraftModeHandler requires either `client` or `baseUrl`.");
  }

  const cookieName = options.cookieName ?? DEFAULT_PREVIEW_COOKIE_NAME;
  const defaultRedirect = options.defaultRedirect ?? "/";
  const cookieMaxAge = options.cookieMaxAgeSeconds ?? 1800;

  return async (request: Request): Promise<Response> => {
    const url = new URL(request.url);
    const token = (url.searchParams.get("token") ?? url.searchParams.get("previewToken") ?? "").trim();
    const postType = (url.searchParams.get("postType") ?? url.searchParams.get("type") ?? "").trim();
    const slug = (url.searchParams.get("slug") ?? url.searchParams.get("id") ?? "").trim();
    const singleton = (url.searchParams.get("singleton") ?? "").trim();
    const locale = (url.searchParams.get("locale") ?? "").trim() || undefined;
    const rawRedirect = url.searchParams.get("redirect") ?? url.searchParams.get("path");

    const safeRedirect = validateSafeRelativeRedirect(rawRedirect, defaultRedirect);
    if (!safeRedirect) {
      return new Response(
        JSON.stringify({ error: "invalid_redirect", message: "Redirect URL must be a safe relative path." }),
        { status: 400, headers: { "Content-Type": "application/json; charset=utf-8" } },
      );
    }

    if (!token) {
      return new Response(
        JSON.stringify({ error: "missing_preview_token", message: "Query parameter `token` is required." }),
        { status: 400, headers: { "Content-Type": "application/json; charset=utf-8" } },
      );
    }

    if (!singleton && (!postType || !slug)) {
      return new Response(
        JSON.stringify({
          error: "missing_target",
          message: "Provide either `singleton` or both `postType` and `slug` query parameters.",
        }),
        { status: 400, headers: { "Content-Type": "application/json; charset=utf-8" } },
      );
    }

    // Validate token live against OvertCMS Delivery API before enabling Draft Mode!
    try {
      if (singleton) {
        await client.singleton(singleton).get({ previewToken: token, locale });
      } else {
        await client.collection(postType).get(slug, { previewToken: token, locale });
      }
    } catch {
      return new Response(
        JSON.stringify({ error: "invalid_preview_token", message: "Preview token validation failed." }),
        { status: 401, headers: { "Content-Type": "application/json; charset=utf-8" } },
      );
    }

    const dmFn = options.draftMode ?? (await loadNextHeaders()).draftMode;
    const dm = await dmFn();
    await dm.enable();

    const isSecure = options.secure ?? url.protocol === "https:";
    if (options.cookies) {
      const store = await options.cookies();
      store.set?.(cookieName, token, {
        httpOnly: true,
        sameSite: "lax",
        secure: isSecure,
        path: "/",
        maxAge: cookieMaxAge,
      });
    } else {
      try {
        const hdrs = await loadNextHeaders();
        const store = await hdrs.cookies();
        store.set?.(cookieName, token, {
          httpOnly: true,
          sameSite: "lax",
          secure: isSecure,
          path: "/",
          maxAge: cookieMaxAge,
        });
      } catch {
        // Fallback to Set-Cookie response header below.
      }
    }

    const headers = new Headers({
      Location: safeRedirect,
      "Cache-Control": "private, no-store",
    });
    headers.append(
      "Set-Cookie",
      serializeSetCookie(cookieName, token, {
        httpOnly: true,
        sameSite: "Lax",
        secure: isSecure,
        path: "/",
        maxAge: cookieMaxAge,
      }),
    );

    return new Response(null, { status: 307, headers });
  };
}

export interface DisableDraftModeHandlerOptions {
  cookieName?: string;
  defaultRedirect?: string;
  secure?: boolean;
  draftMode?: () => Promise<DraftModeController> | DraftModeController;
  cookies?: () => Promise<CookieStoreLike> | CookieStoreLike;
}

export function createDisableDraftModeHandler(
  options?: DisableDraftModeHandlerOptions,
): (request: Request) => Promise<Response> {
  const cookieName = options?.cookieName ?? DEFAULT_PREVIEW_COOKIE_NAME;
  const defaultRedirect = options?.defaultRedirect ?? "/";

  return async (request: Request): Promise<Response> => {
    const url = new URL(request.url);
    const rawRedirect = url.searchParams.get("redirect") ?? url.searchParams.get("path");
    const safeRedirect = validateSafeRelativeRedirect(rawRedirect, defaultRedirect);
    if (!safeRedirect) {
      return new Response(
        JSON.stringify({ error: "invalid_redirect", message: "Redirect URL must be a safe relative path." }),
        { status: 400, headers: { "Content-Type": "application/json; charset=utf-8" } },
      );
    }

    const dmFn = options?.draftMode ?? (await loadNextHeaders()).draftMode;
    const dm = await dmFn();
    await dm.disable();

    const isSecure = options?.secure ?? url.protocol === "https:";
    if (options?.cookies) {
      const store = await options.cookies();
      store.delete?.(cookieName);
    } else {
      try {
        const hdrs = await loadNextHeaders();
        const store = await hdrs.cookies();
        store.delete?.(cookieName);
      } catch {
        // Fallback to Set-Cookie expiration header below.
      }
    }

    const headers = new Headers({
      Location: safeRedirect,
      "Cache-Control": "private, no-store",
    });
    headers.append(
      "Set-Cookie",
      serializeSetCookie(cookieName, "", {
        httpOnly: true,
        sameSite: "Lax",
        secure: isSecure,
        path: "/",
        maxAge: 0,
      }),
    );

    return new Response(null, { status: 307, headers });
  };
}

export async function getPreviewTokenFromCookies(options?: {
  cookieName?: string;
  cookies?: () => Promise<CookieStoreLike> | CookieStoreLike;
}): Promise<string | undefined> {
  const cookieName = options?.cookieName ?? DEFAULT_PREVIEW_COOKIE_NAME;
  const cookiesFn = options?.cookies ?? (await loadNextHeaders()).cookies;
  const store = await cookiesFn();
  const value = store.get(cookieName)?.value?.trim();
  return value || undefined;
}

// --- Next.js Metadata, Sitemap & Redirects Helpers ---

export interface NextMetadata {
  title?: string;
  description?: string;
  alternates?: {
    canonical?: string;
  };
  robots?: {
    index: boolean;
    follow: boolean;
  };
  openGraph?: {
    title?: string;
    description?: string;
    url?: string;
    siteName?: string;
    locale?: string;
    type?: string;
    images?: Array<{ url: string; alt?: string }>;
  };
  twitter?: {
    card?: "summary" | "summary_large_image";
    site?: string;
    title?: string;
    description?: string;
    images?: string[];
  };
  [key: string]: unknown;
}

function firstStringField(data: Record<string, unknown>, keys: string[]): string | undefined {
  for (const key of keys) {
    const val = data[key];
    if (typeof val === "string" && val.trim().length > 0) {
      return val.trim();
    }
  }
  return undefined;
}

function firstImageField(data: Record<string, unknown>, keys: string[]): OvertImageValue | undefined {
  for (const key of keys) {
    const val = data[key];
    if (
      typeof val === "object" &&
      val !== null &&
      typeof (val as OvertImageValue).assetId === "string" &&
      (val as OvertImageValue).assetId.length > 0
    ) {
      return val as OvertImageValue;
    }
  }
  return undefined;
}

function applyTitleTemplate(title: string, template?: string, siteName?: string): string {
  if (!template || !template.trim()) {
    return title;
  }
  let formatted = template.replace(/%s|\{title\}/g, title);
  if (siteName) {
    formatted = formatted.replace(/\{siteName\}/g, siteName);
  }
  return formatted;
}

export function buildNextMetadata<TData extends object = Record<string, unknown>>(
  entry: OvertEntry<TData>,
  visibility?: PublicVisibilityPayload,
  overrides?: Partial<NextMetadata> & { baseUrl?: string },
): NextMetadata {
  const data = entry.data as Record<string, unknown>;
  const rawTitle =
    firstStringField(data, ["seoTitle", "metaTitle", "title", "name", "headline"]) ?? entry.slug;
  const description =
    firstStringField(data, [
      "seoDescription",
      "metaDescription",
      "excerpt",
      "summary",
      "description",
      "subtitle",
    ]) ?? visibility?.seo.defaultDescription;

  const formattedTitle = applyTitleTemplate(
    rawTitle,
    visibility?.seo.titleTemplate,
    visibility?.site.name,
  );

  const img = firstImageField(data, [
    "ogImage",
    "socialImage",
    "coverImage",
    "heroImage",
    "featuredImage",
    "image",
  ]);
  const mediaBase = (overrides?.baseUrl ?? visibility?.site.baseUrl ?? "").replace(/\/+$/, "");
  const ogImages: Array<{ url: string; alt?: string }> = [];
  if (img && mediaBase) {
    ogImages.push({
      url: `${mediaBase}/delivery/v1/media/${encodeURIComponent(img.assetId)}`,
      ...(img.alt ? { alt: img.alt } : {}),
    });
  } else if (visibility?.seo.defaultOgImageUrl) {
    ogImages.push({ url: visibility.seo.defaultOgImageUrl });
  }

  const canonical = entry.publicUrl || undefined;
  const allowIndexing = visibility ? visibility.seo.allowIndexing : true;

  const { baseUrl: _ignoredBaseUrl, ...metaOverrides } = overrides ?? {};

  return {
    title: formattedTitle,
    ...(description ? { description } : {}),
    ...(canonical ? { alternates: { canonical } } : {}),
    robots: {
      index: allowIndexing,
      follow: allowIndexing,
    },
    openGraph: {
      title: rawTitle,
      ...(description ? { description } : {}),
      ...(canonical ? { url: canonical } : {}),
      ...(visibility?.site.name ? { siteName: visibility.site.name } : {}),
      ...(entry.locale ? { locale: entry.locale } : {}),
      type: "article",
      ...(ogImages.length > 0 ? { images: ogImages } : {}),
    },
    twitter: {
      card: ogImages.length > 0 ? "summary_large_image" : "summary",
      ...(visibility?.seo.twitterHandle ? { site: visibility.seo.twitterHandle } : {}),
      title: rawTitle,
      ...(description ? { description } : {}),
      ...(ogImages.length > 0 ? { images: ogImages.map((i) => i.url) } : {}),
    },
    ...metaOverrides,
  };
}

export interface NextSitemapEntry {
  url: string;
  lastModified: string;
}

export async function buildNextSitemap(
  client: Pick<DeliveryClient<OvertSchema<object, object, object>>, "sitemap">,
): Promise<NextSitemapEntry[]> {
  const items = await client.sitemap();
  return items.map((item) => ({
    url: item.url,
    lastModified: item.updatedAt,
  }));
}

export interface NextRedirectRule {
  source: string;
  destination: string;
  permanent: boolean;
}

export async function buildNextRedirects(
  client: Pick<DeliveryClient<OvertSchema<object, object, object>>, "redirects">,
): Promise<NextRedirectRule[]> {
  const redirects = await client.redirects();
  return redirects.map((r) => ({
    source: r.fromPath,
    destination: r.toPath,
    permanent: r.statusCode === 301 || r.statusCode === 308,
  }));
}

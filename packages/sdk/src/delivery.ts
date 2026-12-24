import { OvertCMSNotFoundError } from "./errors.js";
import {
  HEADER_PREVIEW_MODE,
  HEADER_PREVIEW_TOKEN,
  HEADER_VISITOR_IP,
  HttpTransport,
} from "./http.js";
import { appendQuery, serializeFilterPairs } from "./query.js";
import type {
  BaseClientConfig,
  CollectionDataOf,
  CollectionSlugOf,
  DeliveryConditionalSingleResult,
  DeliveryGetOptions,
  DeliveryListAllOptions,
  DeliveryListOptions,
  DeliveryListResult,
  DeliveryRequestOptions,
  DeliverySingleResult,
  DeliveryTreeOptions,
  FormSubmitOptions,
  FormSubmitResult,
  HealthStatus,
  MediaAssetRef,
  OvertCollectionResponse,
  OvertEntry,
  OvertSchema,
  OvertSingleResponse,
  PublicForm,
  PublicSite,
  PublicVisibilityPayload,
  Redirect,
  SingletonDataOf,
  SingletonSlugOf,
  SitemapItem,
} from "./types.js";

const DEFAULT_LIST_ALL_MAX_PAGES = 100;

export type DeliveryClientConfig = BaseClientConfig;

export interface DeliveryCollectionClient<TData = Record<string, unknown>> {
  readonly slug: string;
  list(options?: DeliveryListOptions<TData>): Promise<DeliveryListResult<TData>>;
  listAll(options?: DeliveryListAllOptions<TData>): AsyncGenerator<OvertEntry<TData>, void, undefined>;
  tree(options?: DeliveryTreeOptions<TData>): Promise<DeliveryListResult<TData>>;
  get(idOrSlug: string, options: DeliveryGetOptions & { ifNoneMatch: string }): Promise<DeliveryConditionalSingleResult<TData>>;
  get(idOrSlug: string, options?: DeliveryGetOptions): Promise<DeliverySingleResult<TData>>;
  getOrNull(idOrSlug: string, options?: DeliveryGetOptions): Promise<DeliverySingleResult<TData> | null>;
  rssXml(options?: DeliveryRequestOptions): Promise<string>;
}

export interface DeliverySingletonClient<TData = Record<string, unknown>> {
  readonly slug: string;
  get(options: DeliveryGetOptions & { ifNoneMatch: string }): Promise<DeliveryConditionalSingleResult<TData>>;
  get(options?: DeliveryGetOptions): Promise<DeliverySingleResult<TData>>;
  getOrNull(options?: DeliveryGetOptions): Promise<DeliverySingleResult<TData> | null>;
}

export interface DeliveryClient<
  TSchema extends OvertSchema<object, object, object> = OvertSchema,
> {
  readonly baseUrl: string;
  readonly siteSlug?: string;
  collection<K extends CollectionSlugOf<TSchema>>(
    slug: K,
  ): DeliveryCollectionClient<CollectionDataOf<TSchema, K>>;
  collection<TData = Record<string, unknown>>(
    slug: string & {},
  ): DeliveryCollectionClient<TData>;
  singleton<K extends SingletonSlugOf<TSchema>>(
    slug: K,
  ): DeliverySingletonClient<SingletonDataOf<TSchema, K>>;
  singleton<TData = Record<string, unknown>>(
    slug: string & {},
  ): DeliverySingletonClient<TData>;
  site(options?: DeliveryRequestOptions): Promise<PublicSite>;
  redirects(options?: DeliveryRequestOptions): Promise<Redirect[]>;
  visibility(options?: DeliveryRequestOptions): Promise<PublicVisibilityPayload>;
  sitemap(options?: DeliveryRequestOptions): Promise<SitemapItem[]>;
  sitemapXml(options?: DeliveryRequestOptions): Promise<string>;
  robotsTxt(options?: DeliveryRequestOptions): Promise<string>;
  rssXml(postType?: string, options?: DeliveryRequestOptions): Promise<string>;
  llmsTxt(options?: DeliveryRequestOptions): Promise<string>;
  llmsFullTxt(options?: DeliveryRequestOptions): Promise<string>;
  mediaUrl(assetOrId: MediaAssetRef): string;
  getForm(slug: string, options?: DeliveryRequestOptions): Promise<PublicForm>;
  submitForm(
    slug: string,
    data: Record<string, unknown>,
    options?: FormSubmitOptions,
  ): Promise<FormSubmitResult>;
  openApiSpec(options?: DeliveryRequestOptions): Promise<Record<string, unknown>>;
  health(options?: DeliveryRequestOptions): Promise<HealthStatus>;
  ready(options?: DeliveryRequestOptions): Promise<HealthStatus>;
}

export function buildMediaUrl(baseUrl: string, assetOrId: MediaAssetRef): string {
  const base = baseUrl.trim().replace(/\/+$/, "");
  let id: string;
  if (typeof assetOrId === "string") {
    id = assetOrId.trim();
  } else if ("assetId" in assetOrId) {
    id = assetOrId.assetId.trim();
  } else {
    id = assetOrId.id.trim();
  }
  if (!id) {
    throw new Error("OvertCMS mediaUrl requires a non-empty asset ID.");
  }
  return `${base}/delivery/v1/media/${encodeURIComponent(id)}`;
}

function buildDeliveryListQuery<TData>(
  options: DeliveryListOptions<TData> | undefined,
  defaultLocale?: string,
): Array<[string, string]> {
  const pairs: Array<[string, string]> = [];
  if (!options) {
    if (defaultLocale) {
      pairs.push(["locale", defaultLocale]);
    }
    return pairs;
  }

  const locale = options.locale ?? defaultLocale;
  if (locale) {
    pairs.push(["locale", locale]);
  }
  if (options.sort !== undefined) {
    const sortStr = Array.isArray(options.sort)
      ? options.sort.map((s) => s.trim()).filter(Boolean).join(",")
      : options.sort.trim();
    if (sortStr) {
      pairs.push(["sort", sortStr]);
    }
  }
  if (options.fields && options.fields.length > 0) {
    const cleaned = options.fields.map((f) => f.trim()).filter(Boolean);
    if (cleaned.length > 0) {
      pairs.push(["fields", cleaned.join(",")]);
    }
  }
  if (options.expand && options.expand.length > 0) {
    const cleaned = options.expand.map((e) => e.trim()).filter(Boolean);
    if (cleaned.length > 0) {
      pairs.push(["expand", cleaned.join(",")]);
    }
  }
  if (options.depth !== undefined) {
    pairs.push(["depth", String(options.depth)]);
  }
  if (options.include && options.include.length > 0) {
    const cleaned = options.include.map((i) => i.trim()).filter(Boolean);
    if (cleaned.length > 0) {
      pairs.push(["include", cleaned.join(",")]);
    }
  }
  if (options.parent !== undefined && options.parent.trim() !== "") {
    pairs.push(["parent", options.parent.trim()]);
  }
  if (options.tree !== undefined) {
    pairs.push(["tree", options.tree ? "true" : "false"]);
  }
  if (options.limit !== undefined) {
    pairs.push(["limit", String(options.limit)]);
  }
  if (options.cursor !== undefined && options.cursor.trim() !== "") {
    pairs.push(["cursor", options.cursor.trim()]);
  }

  pairs.push(...serializeFilterPairs(options.filter));
  return pairs;
}

function buildDeliveryGetQuery(
  options: DeliveryGetOptions | undefined,
  defaultLocale?: string,
): Array<[string, string]> {
  const pairs: Array<[string, string]> = [];
  const locale = options?.locale ?? defaultLocale;
  if (locale) {
    pairs.push(["locale", locale]);
  }
  if (options?.fields && options.fields.length > 0) {
    const cleaned = options.fields.map((f) => f.trim()).filter(Boolean);
    if (cleaned.length > 0) {
      pairs.push(["fields", cleaned.join(",")]);
    }
  }
  if (options?.expand && options.expand.length > 0) {
    const cleaned = options.expand.map((e) => e.trim()).filter(Boolean);
    if (cleaned.length > 0) {
      pairs.push(["expand", cleaned.join(",")]);
    }
  }
  if (options?.depth !== undefined) {
    pairs.push(["depth", String(options.depth)]);
  }
  if (options?.include && options.include.length > 0) {
    const cleaned = options.include.map((i) => i.trim()).filter(Boolean);
    if (cleaned.length > 0) {
      pairs.push(["include", cleaned.join(",")]);
    }
  }
  return pairs;
}

function mergePreviewHeaders(
  baseHeaders: HeadersInit | undefined,
  previewToken: string | undefined,
  draftPreview?: boolean,
): HeadersInit | undefined {
  const hasToken = Boolean(previewToken && previewToken.trim());
  if (!hasToken && !draftPreview) {
    return baseHeaders;
  }
  const headers = new Headers(baseHeaders);
  if (hasToken && previewToken) {
    headers.set(HEADER_PREVIEW_TOKEN, previewToken.trim());
  }
  if (draftPreview) {
    headers.set(HEADER_PREVIEW_MODE, "draft");
  }
  return headers;
}

export function createClient<
  TSchema extends OvertSchema<object, object, object> = OvertSchema,
>(config: DeliveryClientConfig): DeliveryClient<TSchema> {
  const transport = new HttpTransport(config);

  function createCollectionClient<TData>(postTypeSlug: string): DeliveryCollectionClient<TData> {
    const encodedPostType = encodeURIComponent(postTypeSlug);

    const list = async (
      options?: DeliveryListOptions<TData>,
    ): Promise<DeliveryListResult<TData>> => {
      const pairs = buildDeliveryListQuery(options, transport.defaultLocale);
      const path = appendQuery(`/delivery/v1/${encodedPostType}`, pairs);
      const res = await transport.request<OvertCollectionResponse<TData>>({
        method: "GET",
        path,
        headers: mergePreviewHeaders(options?.headers, undefined, options?.draftPreview),
        ifNoneMatch: options?.ifNoneMatch,
        allowNotModified: Boolean(options?.ifNoneMatch),
        signal: options?.signal,
        fetchInit: options?.fetchInit,
      });

      if (res.notModified) {
        return {
          items: [],
          hasMore: false,
          notModified: true,
          meta: res.meta,
        };
      }

      return {
        items: Array.isArray(res.data?.items) ? res.data.items : [],
        nextCursor: res.data?.nextCursor || undefined,
        hasMore: Boolean(res.data?.hasMore),
        meta: res.meta,
      };
    };

    const listAll = async function* (
      options?: DeliveryListAllOptions<TData>,
    ): AsyncGenerator<OvertEntry<TData>, void, undefined> {
      const maxPages = Math.max(1, options?.maxPages ?? DEFAULT_LIST_ALL_MAX_PAGES);
      let cursor: string | undefined;
      const seenCursors = new Set<string>();

      for (let page = 0; page < maxPages; page++) {
        const result = await list({
          ...options,
          cursor,
        });
        for (const item of result.items) {
          yield item;
        }
        if (!result.hasMore || !result.nextCursor) {
          break;
        }
        if (seenCursors.has(result.nextCursor)) {
          break;
        }
        seenCursors.add(result.nextCursor);
        cursor = result.nextCursor;
      }
    };

    const tree = (
      options?: DeliveryTreeOptions<TData>,
    ): Promise<DeliveryListResult<TData>> => {
      return list({
        ...options,
        tree: true,
      });
    };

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
      const pairs = buildDeliveryGetQuery(options, transport.defaultLocale);
      const path = appendQuery(
        `/delivery/v1/${encodedPostType}/${encodeURIComponent(idOrSlug)}`,
        pairs,
      );
      const res = await transport.request<OvertSingleResponse<TData>>({
        method: "GET",
        path,
        headers: mergePreviewHeaders(options?.headers, options?.previewToken, options?.draftPreview),
        ifNoneMatch: options?.ifNoneMatch,
        allowNotModified: Boolean(options?.ifNoneMatch),
        signal: options?.signal,
        fetchInit: options?.fetchInit,
      });

      if (res.notModified) {
        return {
          entry: null,
          preview: false,
          notModified: true,
          meta: res.meta,
        };
      }

      return {
        entry: res.data.entry,
        preview: Boolean(res.data.preview),
        meta: res.meta,
      };
    }

    const getOrNull = async (
      idOrSlug: string,
      options?: DeliveryGetOptions,
    ): Promise<DeliverySingleResult<TData> | null> => {
      try {
        return await get(idOrSlug, options);
      } catch (err) {
        if (err instanceof OvertCMSNotFoundError) {
          return null;
        }
        throw err;
      }
    };

    const rssXml = async (options?: DeliveryRequestOptions): Promise<string> => {
      const res = await transport.request<string>({
        method: "GET",
        path: `/delivery/v1/${encodedPostType}/rss.xml`,
        headers: options?.headers,
        ifNoneMatch: options?.ifNoneMatch,
        signal: options?.signal,
        responseType: "text",
        fetchInit: options?.fetchInit,
      });
      return res.data;
    };

    return {
      slug: postTypeSlug,
      list,
      listAll,
      tree,
      get,
      getOrNull,
      rssXml,
    };
  }

  function createSingletonClient<TData>(singletonSlug: string): DeliverySingletonClient<TData> {
    const encodedSlug = encodeURIComponent(singletonSlug);

    async function get(
      options: DeliveryGetOptions & { ifNoneMatch: string },
    ): Promise<DeliveryConditionalSingleResult<TData>>;
    async function get(
      options?: DeliveryGetOptions,
    ): Promise<DeliverySingleResult<TData>>;
    async function get(
      options?: DeliveryGetOptions,
    ): Promise<DeliveryConditionalSingleResult<TData>> {
      const pairs = buildDeliveryGetQuery(options, transport.defaultLocale);
      const path = appendQuery(`/delivery/v1/singletons/${encodedSlug}`, pairs);
      const res = await transport.request<OvertSingleResponse<TData>>({
        method: "GET",
        path,
        headers: mergePreviewHeaders(options?.headers, options?.previewToken, options?.draftPreview),
        ifNoneMatch: options?.ifNoneMatch,
        allowNotModified: Boolean(options?.ifNoneMatch),
        signal: options?.signal,
        fetchInit: options?.fetchInit,
      });

      if (res.notModified) {
        return {
          entry: null,
          preview: false,
          notModified: true,
          meta: res.meta,
        };
      }

      return {
        entry: res.data.entry,
        preview: Boolean(res.data.preview),
        meta: res.meta,
      };
    }

    const getOrNull = async (
      options?: DeliveryGetOptions,
    ): Promise<DeliverySingleResult<TData> | null> => {
      try {
        return await get(options);
      } catch (err) {
        if (err instanceof OvertCMSNotFoundError) {
          return null;
        }
        throw err;
      }
    };

    return {
      slug: singletonSlug,
      get,
      getOrNull,
    };
  }

  return {
    baseUrl: transport.baseUrl,
    siteSlug: transport.site,
    site: async (options?: DeliveryRequestOptions): Promise<PublicSite> => {
      const res = await transport.request<PublicSite>({
        method: "GET",
        path: "/delivery/v1/site",
        headers: options?.headers,
        ifNoneMatch: options?.ifNoneMatch,
        signal: options?.signal,
        fetchInit: options?.fetchInit,
      });
      return res.data;
    },
    collection: createCollectionClient as DeliveryClient<TSchema>["collection"],
    singleton: createSingletonClient as DeliveryClient<TSchema>["singleton"],
    redirects: async (options?: DeliveryRequestOptions): Promise<Redirect[]> => {
      const res = await transport.request<{ redirects: Redirect[] }>({
        method: "GET",
        path: "/delivery/v1/redirects",
        headers: options?.headers,
        ifNoneMatch: options?.ifNoneMatch,
        signal: options?.signal,
        fetchInit: options?.fetchInit,
      });
      return Array.isArray(res.data?.redirects) ? res.data.redirects : [];
    },
    visibility: async (options?: DeliveryRequestOptions): Promise<PublicVisibilityPayload> => {
      const res = await transport.request<PublicVisibilityPayload>({
        method: "GET",
        path: "/delivery/v1/visibility",
        headers: options?.headers,
        ifNoneMatch: options?.ifNoneMatch,
        signal: options?.signal,
        fetchInit: options?.fetchInit,
      });
      return res.data;
    },
    sitemap: async (options?: DeliveryRequestOptions): Promise<SitemapItem[]> => {
      const res = await transport.request<{ items: SitemapItem[] }>({
        method: "GET",
        path: "/delivery/v1/sitemap.json",
        headers: options?.headers,
        ifNoneMatch: options?.ifNoneMatch,
        signal: options?.signal,
        fetchInit: options?.fetchInit,
      });
      return Array.isArray(res.data?.items) ? res.data.items : [];
    },
    sitemapXml: async (options?: DeliveryRequestOptions): Promise<string> => {
      const res = await transport.request<string>({
        method: "GET",
        path: "/delivery/v1/sitemap.xml",
        headers: options?.headers,
        ifNoneMatch: options?.ifNoneMatch,
        signal: options?.signal,
        responseType: "text",
        fetchInit: options?.fetchInit,
      });
      return res.data;
    },
    robotsTxt: async (options?: DeliveryRequestOptions): Promise<string> => {
      const res = await transport.request<string>({
        method: "GET",
        path: "/delivery/v1/robots.txt",
        headers: options?.headers,
        ifNoneMatch: options?.ifNoneMatch,
        signal: options?.signal,
        responseType: "text",
        fetchInit: options?.fetchInit,
      });
      return res.data;
    },
    rssXml: async (postType?: string, options?: DeliveryRequestOptions): Promise<string> => {
      const path = postType
        ? `/delivery/v1/${encodeURIComponent(postType)}/rss.xml`
        : "/delivery/v1/rss.xml";
      const res = await transport.request<string>({
        method: "GET",
        path,
        headers: options?.headers,
        ifNoneMatch: options?.ifNoneMatch,
        signal: options?.signal,
        responseType: "text",
        fetchInit: options?.fetchInit,
      });
      return res.data;
    },
    llmsTxt: async (options?: DeliveryRequestOptions): Promise<string> => {
      const res = await transport.request<string>({
        method: "GET",
        path: "/delivery/v1/llms.txt",
        headers: options?.headers,
        ifNoneMatch: options?.ifNoneMatch,
        signal: options?.signal,
        responseType: "text",
        fetchInit: options?.fetchInit,
      });
      return res.data;
    },
    llmsFullTxt: async (options?: DeliveryRequestOptions): Promise<string> => {
      const res = await transport.request<string>({
        method: "GET",
        path: "/delivery/v1/llms-full.txt",
        headers: options?.headers,
        ifNoneMatch: options?.ifNoneMatch,
        signal: options?.signal,
        responseType: "text",
        fetchInit: options?.fetchInit,
      });
      return res.data;
    },
    mediaUrl: (assetOrId: MediaAssetRef): string => buildMediaUrl(transport.baseUrl, assetOrId),
    getForm: async (slug: string, options?: DeliveryRequestOptions): Promise<PublicForm> => {
      const res = await transport.request<{ form: PublicForm }>({
        method: "GET",
        path: `/delivery/v1/forms/${encodeURIComponent(slug)}`,
        headers: options?.headers,
        ifNoneMatch: options?.ifNoneMatch,
        signal: options?.signal,
        fetchInit: options?.fetchInit,
      });
      return res.data.form;
    },
    submitForm: async (
      slug: string,
      data: Record<string, unknown>,
      options?: FormSubmitOptions,
    ): Promise<FormSubmitResult> => {
      const headers = new Headers(options?.headers);
      if (options?.visitorIp && options.visitorIp.trim()) {
        headers.set(HEADER_VISITOR_IP, options.visitorIp.trim());
      }
      const res = await transport.request<{
        submission: { id: string; formSlug: string; createdAt: string };
        message: string;
        duplicate: boolean;
        redirectUrl?: string;
      }>({
        method: "POST",
        path: `/delivery/v1/forms/${encodeURIComponent(slug)}/submissions`,
        headers,
        body: data,
        idempotencyKey: options?.idempotencyKey,
        signal: options?.signal,
        fetchInit: options?.fetchInit,
      });
      return {
        submission: res.data.submission,
        message: res.data.message,
        duplicate: Boolean(res.data.duplicate),
        redirectUrl: res.data.redirectUrl,
        meta: res.meta,
      };
    },
    openApiSpec: async (options?: DeliveryRequestOptions): Promise<Record<string, unknown>> => {
      const res = await transport.request<Record<string, unknown>>({
        method: "GET",
        path: "/delivery/v1/openapi.json",
        headers: options?.headers,
        ifNoneMatch: options?.ifNoneMatch,
        signal: options?.signal,
        fetchInit: options?.fetchInit,
      });
      return res.data;
    },
    health: async (options?: DeliveryRequestOptions): Promise<HealthStatus> => {
      const res = await transport.request<HealthStatus>({
        method: "GET",
        path: "/healthz",
        headers: options?.headers,
        signal: options?.signal,
        fetchInit: options?.fetchInit,
      });
      return res.data;
    },
    ready: async (options?: DeliveryRequestOptions): Promise<HealthStatus> => {
      const res = await transport.request<HealthStatus>({
        method: "GET",
        path: "/readyz",
        headers: options?.headers,
        signal: options?.signal,
        fetchInit: options?.fetchInit,
      });
      return res.data;
    },
  } as DeliveryClient<TSchema>;
}

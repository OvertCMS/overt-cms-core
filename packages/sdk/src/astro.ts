import { createClient, type DeliveryClient } from "./delivery.js";
import type {
  FilterInput,
  HTMLProjectionInclude,
  OvertEntry,
  OvertSchema,
} from "./types.js";

// Lightweight structural Astro 5 Content Layer types (zero hard dependency on `astro`).

export interface AstroDataStoreEntry {
  id: string;
  data: Record<string, unknown>;
  digest?: string;
  rendered?: {
    html: string;
    metadata?: {
      headings?: Array<{ depth: number; slug: string; text: string }>;
      [key: string]: unknown;
    };
  };
}

export interface AstroDataStore {
  get(id: string): AstroDataStoreEntry | undefined;
  set(entry: AstroDataStoreEntry): boolean;
  delete(id: string): void;
  keys(): Iterable<string>;
}

export interface AstroLogger {
  info(message: string): void;
  warn(message: string): void;
  error(message: string): void;
  debug?(message: string): void;
}

export interface AstroLoaderContext {
  store: AstroDataStore;
  logger: AstroLogger;
  generateDigest(data: Record<string, unknown> | string): string;
  parseData?<TData extends Record<string, unknown>>(props: {
    id: string;
    data: TData;
  }): Promise<TData>;
}

export interface AstroLoader {
  name: string;
  load(context: AstroLoaderContext): Promise<void>;
}

export interface OvertCMSLoaderBaseOptions {
  /** Preconfigured DeliveryClient instance. */
  client?: DeliveryClient<OvertSchema<object, object, object>>;
  /** Or provide baseUrl (+ optional apiKey/site/defaultLocale/fetch) directly. */
  baseUrl?: string;
  apiKey?: string;
  site?: string;
  defaultLocale?: string;
  fetch?: typeof fetch;
  /** Optional locale query parameter. */
  locale?: string;
  /** Optional fields projection list. */
  fields?: string[];
  /** Optional reference fields to expand inline. */
  expand?: string[];
  /** Optional expansion depth (1-2). */
  depth?: number;
  /** Optional derived HTML projections to request. */
  include?: HTMLProjectionInclude[];
  /** Request draft/unpublished entries via `X-OvertCMS-Preview: draft` (requires an authorized API key). */
  draftPreview?: boolean;
  /** Optional rich_html field key to attach as Astro `rendered: { html, metadata: { headings } }`. */
  htmlField?: string;
  /** Which OvertCMS property to use as the Astro store ID (default: `"slug"`). */
  idField?: "slug" | "id";
}

export interface OvertCMSCollectionLoaderOptions extends OvertCMSLoaderBaseOptions {
  collection: string;
  singleton?: never;
  filter?: FilterInput;
  sort?: string | string[];
  limit?: number;
  maxPages?: number;
}

export interface OvertCMSSingletonLoaderOptions extends OvertCMSLoaderBaseOptions {
  singleton: string;
  collection?: never;
}

export type OvertCMSLoaderOptions =
  | OvertCMSCollectionLoaderOptions
  | OvertCMSSingletonLoaderOptions;

function buildRenderedPayload(
  entry: OvertEntry<Record<string, unknown>>,
  htmlField: string | undefined,
): AstroDataStoreEntry["rendered"] | undefined {
  if (!htmlField) {
    return undefined;
  }
  const html = entry.data[htmlField];
  if (typeof html !== "string") {
    return undefined;
  }
  const rawHeadings = entry.projections?.[htmlField]?.headings ?? [];
  const headings = rawHeadings.map((h) => ({
    depth: h.level,
    slug: h.id,
    text: h.text,
  }));
  return {
    html,
    metadata: {
      headings,
    },
  };
}

/**
 * Astro 5 Content Layer Loader for OvertCMS Delivery Plane collections and singletons.
 * Supports incremental digest caching, automatic pagination via `listAll()`, stale-entry pruning,
 * and rich HTML rendering with headings metadata.
 */
export function overtcmsLoader(options: OvertCMSLoaderOptions): AstroLoader {
  const client =
    options.client ??
    (options.baseUrl
      ? createClient({
          baseUrl: options.baseUrl,
          apiKey: options.apiKey,
          site: options.site,
          defaultLocale: options.defaultLocale,
          fetch: options.fetch,
        })
      : undefined);

  if (!client) {
    throw new Error("overtcmsLoader requires either `client` or `baseUrl`.");
  }

  const idField = options.idField ?? "slug";
  const include: HTMLProjectionInclude[] | undefined =
    options.htmlField
      ? Array.from(new Set([...(options.include ?? []), "headings" as const]))
      : options.include;

  return {
    name: "overtcms-loader",
    async load(context: AstroLoaderContext): Promise<void> {
      const { store, logger, generateDigest, parseData } = context;
      const seenIds = new Set<string>();
      let updatedCount = 0;
      let skippedCount = 0;

      const upsertEntry = async (entry: OvertEntry<Record<string, unknown>>): Promise<void> => {
        const entryId = idField === "id" ? entry.id : entry.slug || entry.id;
        seenIds.add(entryId);

        const rawData: Record<string, unknown> = {
          ...entry.data,
          _overtcms: {
            id: entry.id,
            postType: entry.postType,
            locale: entry.locale,
            slug: entry.slug,
            publicUrl: entry.publicUrl,
            publishedAt: entry.publishedAt,
            updatedAt: entry.updatedAt,
            ...(entry.projections ? { projections: entry.projections } : {}),
          },
        };

        const digest = generateDigest({
          id: entry.id,
          slug: entry.slug,
          updatedAt: entry.updatedAt,
          publishedAt: entry.publishedAt ?? "",
          data: entry.data,
          projections: entry.projections ?? {},
        });

        const existing = store.get(entryId);
        if (existing && existing.digest === digest) {
          skippedCount++;
          return;
        }

        const parsed = parseData ? await parseData({ id: entryId, data: rawData }) : rawData;
        const rendered = buildRenderedPayload(entry, options.htmlField);

        store.set({
          id: entryId,
          data: parsed,
          digest,
          ...(rendered ? { rendered } : {}),
        });
        updatedCount++;
      };

      if (options.singleton !== undefined) {
        logger.info(`Loading OvertCMS singleton "${options.singleton}"`);
        const single = await client.singleton(options.singleton).getOrNull({
          locale: options.locale,
          fields: options.fields,
          expand: options.expand,
          depth: options.depth,
          include,
          draftPreview: options.draftPreview,
        });
        if (single) {
          await upsertEntry(single.entry);
        }
      } else {
        const colOpts = options;
        logger.info(`Loading OvertCMS collection "${colOpts.collection}"`);
        for await (const entry of client.collection(colOpts.collection).listAll({
          filter: colOpts.filter,
          sort: colOpts.sort,
          locale: colOpts.locale,
          fields: colOpts.fields,
          expand: colOpts.expand,
          depth: colOpts.depth,
          include,
          draftPreview: colOpts.draftPreview,
          limit: colOpts.limit,
          maxPages: colOpts.maxPages,
        })) {
          await upsertEntry(entry);
        }
      }

      // Prune entries that were deleted or unpublished since the previous build.
      let removedCount = 0;
      for (const existingKey of Array.from(store.keys())) {
        if (!seenIds.has(existingKey)) {
          store.delete(existingKey);
          removedCount++;
        }
      }

      logger.info(
        `OvertCMS sync complete: ${updatedCount} updated, ${skippedCount} unchanged, ${removedCount} removed.`,
      );
    },
  };
}

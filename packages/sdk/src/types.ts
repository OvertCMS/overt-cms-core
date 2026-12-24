// Canonical OvertCMS runtime & API types matching overt-cms-core byte-for-byte.

export interface OvertFocalPoint {
  x: number;
  y: number;
}

export interface OvertImageValue {
  assetId: string;
  alt?: string;
  caption?: string;
  title?: string;
  focalPoint?: OvertFocalPoint;
}

export interface OvertAudioValue {
  assetId: string;
  alt?: string;
  title?: string;
  caption?: string;
  transcript?: string;
  durationMs?: number;
}

export interface OvertVideoValue {
  assetId: string;
  alt?: string;
  title?: string;
  caption?: string;
  posterAssetId?: string;
  durationMs?: number;
}

export interface OvertFileValue {
  assetId: string;
  alt?: string;
  title?: string;
  description?: string;
}

/** Reference value: entry ID string by default, expanded target entry when ?expand= is requested, or null when an expanded target is unpublished/unavailable. */
export type OvertRef<T = OvertEntry<Record<string, unknown>>> = string | T | null;

export interface OvertHTMLHeading {
  level: number;
  id: string;
  text: string;
}

export interface OvertHTMLProjection {
  plainText?: string;
  wordCount?: number;
  readingTime?: number;
  headings?: OvertHTMLHeading[];
}

export type HTMLProjectionInclude =
  | "plainText"
  | "wordCount"
  | "readingTime"
  | "headings";

export interface OvertEntry<TData = Record<string, unknown>> {
  id: string;
  postType: string;
  locale: string;
  slug: string;
  publicUrl: string;
  publishedAt?: string;
  updatedAt: string;
  data: TData;
  projections?: Record<string, OvertHTMLProjection>;
  children?: Array<OvertEntry<TData>>;
}

export interface OvertCollectionResponse<TData = Record<string, unknown>> {
  items: Array<OvertEntry<TData>>;
  nextCursor?: string;
  hasMore: boolean;
}

export interface OvertSingleResponse<TData = Record<string, unknown>> {
  entry: OvertEntry<TData>;
  preview?: boolean;
}

/**
 * Schema constraint interface accepted by createClient<TSchema>() and createAgentClient<TSchema>().
 * Generated `export interface OvertSchema` from `overtcms typegen` conforms to this shape.
 */
export interface OvertSchema<
  TCollections extends object = Record<string, Record<string, unknown>>,
  TSingletons extends object = Record<string, Record<string, unknown>>,
  TComponents extends object = Record<string, Record<string, unknown>>,
> {
  collections: TCollections;
  singletons: TSingletons;
  components?: TComponents;
}

export type CollectionSlugOf<TSchema extends OvertSchema<object, object, object>> =
  keyof TSchema["collections"] & string;

export type SingletonSlugOf<TSchema extends OvertSchema<object, object, object>> =
  keyof TSchema["singletons"] & string;

export type CollectionDataOf<
  TSchema extends OvertSchema<object, object, object>,
  K extends string,
> = K extends keyof TSchema["collections"]
  ? TSchema["collections"][K]
  : Record<string, unknown>;

export type SingletonDataOf<
  TSchema extends OvertSchema<object, object, object>,
  K extends string,
> = K extends keyof TSchema["singletons"]
  ? TSchema["singletons"][K]
  : Record<string, unknown>;

export interface ValidationIssue {
  field?: string;
  label?: string;
  code: string;
  message: string;
  constraint?: Record<string, unknown>;
  instruction?: string;
  searchEndpoint?: string;
}

export interface APIErrorPayload {
  code: string;
  message: string;
  retryable: boolean;
  applied: boolean;
  issues?: ValidationIssue[];
  details?: Record<string, unknown>;
}

export interface ErrorEnvelope {
  error: APIErrorPayload;
}

export interface PublicSite {
  slug: string;
  name: string;
  baseUrl: string;
  defaultLocale: string;
  locales: string[];
}

export interface VisibilityEndpoints {
  robotsTxt: string;
  sitemapXml: string;
  sitemapJson: string;
  rssXml: string;
  llmsTxt: string;
  llmsFullTxt: string;
  visibility: string;
  redirects: string;
}

export interface PublicSEOConfig {
  allowIndexing: boolean;
  titleTemplate?: string;
  defaultDescription?: string;
  defaultOgImageUrl?: string;
  twitterHandle?: string;
  sitemapEnabled: boolean;
  rssEnabled: boolean;
}

export interface PublicAEOConfig {
  enabled: boolean;
  summary?: string;
  llmsTxtEnabled: boolean;
  llmsFullEnabled: boolean;
  crawlerPolicy: string;
}

export interface PublicVisibilityPayload {
  site: PublicSite;
  seo: PublicSEOConfig;
  aeo: PublicAEOConfig;
  jsonLd: Array<Record<string, unknown>>;
  endpoints: VisibilityEndpoints;
}

export interface Redirect {
  id: string;
  siteId: string;
  fromPath: string;
  toPath: string;
  entryId?: string;
  statusCode: number;
  createdAt: string;
}

export interface SitemapItem {
  url: string;
  postType: string;
  slug: string;
  updatedAt: string;
}

export interface HealthStatus {
  status: string;
  database: string;
  redis?: string;
  driver: string;
  planes: string[];
  version: string;
}

export type FilterPrimitive = string | number | boolean | Date;

export interface FilterOperatorMap {
  eq?: FilterPrimitive;
  in?: ReadonlyArray<FilterPrimitive>;
  contains?: string;
  gte?: FilterPrimitive;
  lte?: FilterPrimitive;
}

export type FilterFieldValue = FilterPrimitive | FilterOperatorMap;

export type SystemFilterFields = {
  locale?: FilterFieldValue;
  slug?: FilterFieldValue;
  publishedAt?: FilterFieldValue;
  createdAt?: FilterFieldValue;
  updatedAt?: FilterFieldValue;
  _blocks?: FilterFieldValue;
};

export type FilterInput<TData = Record<string, unknown>> = SystemFilterFields & {
  [K in keyof TData]?: FilterFieldValue;
} & {
  [field: string]: FilterFieldValue | undefined;
};

export interface RequestHookContext {
  method: string;
  url: string;
  headers: Headers;
  attempt: number;
}

export interface ResponseHookContext {
  method: string;
  url: string;
  status: number;
  headers: Headers;
  attempt: number;
  durationMs: number;
}

export interface BaseClientConfig {
  /** Base URL of the OvertCMS server (e.g. "https://demo.overtcms.app"). */
  baseUrl: string;
  /** Optional Bearer API key for authenticated Delivery or Agent Plane access. */
  apiKey?: string;
  /** Optional site slug sent via X-OvertCMS-Site header. */
  site?: string;
  /** Optional default locale applied to queries when locale is not explicitly passed. */
  defaultLocale?: string;
  /** Request timeout in milliseconds (default: 15000). */
  timeoutMs?: number;
  /** Max retry attempts for retryable errors on idempotent requests (default: 2). */
  retries?: number;
  /** Base retry backoff delay in milliseconds (default: 250). */
  retryDelayMs?: number;
  /** Additional default headers sent on every request. */
  headers?: HeadersInit;
  /** Custom Web Standards fetch implementation (defaults to globalThis.fetch). */
  fetch?: typeof fetch;
  /** Optional request lifecycle hook invoked before each HTTP attempt. */
  onRequest?: (context: RequestHookContext) => void | Promise<void>;
  /** Optional response lifecycle hook invoked after each HTTP attempt. */
  onResponse?: (context: ResponseHookContext) => void | Promise<void>;
}

export interface DeliveryResponseMeta {
  etag?: string;
  surrogateKeys: string[];
  cacheStatus?: string;
  status: number;
  headers: Headers;
}

export interface DeliveryListResult<TData = Record<string, unknown>> {
  items: Array<OvertEntry<TData>>;
  nextCursor?: string;
  hasMore: boolean;
  notModified?: boolean;
  meta: DeliveryResponseMeta;
}

export interface DeliverySingleResult<TData = Record<string, unknown>> {
  entry: OvertEntry<TData>;
  preview: boolean;
  notModified?: false;
  meta: DeliveryResponseMeta;
}

export interface DeliveryNotModifiedSingleResult {
  entry: null;
  preview: false;
  notModified: true;
  meta: DeliveryResponseMeta;
}

export type DeliveryConditionalSingleResult<TData = Record<string, unknown>> =
  | DeliverySingleResult<TData>
  | DeliveryNotModifiedSingleResult;

export interface DeliveryRequestOptions {
  ifNoneMatch?: string;
  signal?: AbortSignal;
  headers?: HeadersInit;
  /** Extra RequestInit options (e.g. Next.js `next` or `cache` fields). */
  fetchInit?: RequestInit & Record<string, unknown>;
}

export interface DeliveryListOptions<TData = Record<string, unknown>>
  extends DeliveryRequestOptions {
  filter?: FilterInput<TData>;
  sort?: string | string[];
  locale?: string;
  fields?: string[];
  expand?: string[];
  depth?: number;
  include?: HTMLProjectionInclude[];
  parent?: "root" | string;
  tree?: boolean;
  limit?: number;
  cursor?: string;
  /** Request draft/unpublished entries via `X-OvertCMS-Preview: draft` (requires an authorized API key). */
  draftPreview?: boolean;
}

export interface DeliveryListAllOptions<TData = Record<string, unknown>>
  extends Omit<DeliveryListOptions<TData>, "cursor" | "ifNoneMatch"> {
  /** Safety cap on total pages fetched to guarantee termination (default: 100). */
  maxPages?: number;
}

export type DeliveryTreeOptions<TData = Record<string, unknown>> = Omit<
  DeliveryListOptions<TData>,
  "tree"
>;

export interface DeliveryGetOptions extends DeliveryRequestOptions {
  locale?: string;
  fields?: string[];
  expand?: string[];
  depth?: number;
  include?: HTMLProjectionInclude[];
  previewToken?: string;
  /** Request draft/unpublished entry via `X-OvertCMS-Preview: draft` (requires an authorized API key). */
  draftPreview?: boolean;
}

export type FormStatus = "active" | "paused" | "closed";
export type FormSubmissionStatus = "new" | "read" | "spam" | "archived";
export type FormFieldType =
  | "text"
  | "textarea"
  | "email"
  | "url"
  | "tel"
  | "number"
  | "boolean"
  | "date"
  | "select"
  | "multi_select"
  | "json";
export type FormCaptchaProvider = "" | "turnstile" | "hcaptcha";

export interface FormField {
  key: string;
  label?: string;
  type?: FormFieldType | string;
  required?: boolean;
  hidden?: boolean;
  options?: string[];
}

export interface FormSettings {
  honeypotField?: string;
  minSubmitMs?: number;
  strictFields?: boolean;
  allowedOrigins?: string[];
  redirectUrl?: string;
  successMessage?: string;
  rateLimitPerMinute?: number;
  maxSubmissions?: number;
  storeRawIp?: boolean;
  requireApiKey?: boolean;
  notifyEmails?: string[];
  captchaProvider?: FormCaptchaProvider | string;
  captchaSiteKey?: string;
}

export type FormSettingsPatch = Partial<FormSettings>;

export interface FormSubmissionCounts {
  total: number;
  new: number;
  read: number;
  spam: number;
  archived: number;
  starred: number;
}

export interface Form {
  id: string;
  siteId: string;
  slug: string;
  name: string;
  description?: string;
  status: FormStatus | string;
  fields: FormField[];
  settings: FormSettings;
  hasCaptchaSecret?: boolean;
  version: number;
  createdBy?: string;
  createdAt: string;
  updatedAt: string;
  submissionCounts?: FormSubmissionCounts;
  lastSubmissionAt?: string;
}

export interface PublicForm {
  slug: string;
  name: string;
  description?: string;
  status: FormStatus | string;
  fields: FormField[];
  strictFields?: boolean;
  honeypotField?: string;
  minSubmitMs?: number;
  captchaProvider?: FormCaptchaProvider | string;
  captchaSiteKey?: string;
  successMessage: string;
  submitToken?: string;
}

export interface FormSubmissionMeta {
  origin?: string;
  referer?: string;
  userAgent?: string;
  pageUrl?: string;
  locale?: string;
  contentType?: string;
  source?: string;
  spamReason?: string;
  idempotencyKey?: string;
}

export interface FormSubmission {
  id: string;
  siteId: string;
  formId: string;
  formSlug?: string;
  status: FormSubmissionStatus | string;
  starred: boolean;
  data: Record<string, unknown>;
  meta: FormSubmissionMeta;
  ipHash?: string;
  rawIp?: string;
  notes?: string;
  createdAt: string;
  updatedAt: string;
}

export interface FormSubmitOptions extends DeliveryRequestOptions {
  /** Optional deduplication key sent via `Idempotency-Key`. */
  idempotencyKey?: string;
  /** Optional original visitor IP forwarded by a server-side proxy via `X-OvertCMS-Visitor-IP`. */
  visitorIp?: string;
}

export interface FormSubmitResult {
  submission: {
    id: string;
    formSlug: string;
    createdAt: string;
  };
  message: string;
  duplicate: boolean;
  redirectUrl?: string;
  meta: DeliveryResponseMeta;
}

export type MediaAssetRef =
  | string
  | { assetId: string }
  | { id: string };

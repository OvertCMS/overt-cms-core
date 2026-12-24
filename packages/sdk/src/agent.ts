import {
  HEADER_IF_SCHEMA_FINGERPRINT,
  HEADER_IF_SCHEMA_FINGERPRINT_MODE,
  HEADER_NULL_SEMANTICS,
  HEADER_SITE,
  HttpTransport,
  type HttpRequestOptions,
} from "./http.js";
import { createErrorFromResponse } from "./errors.js";
import { appendQuery, serializeFilterPairs } from "./query.js";
import type {
  BaseClientConfig,
  CollectionDataOf,
  CollectionSlugOf,
  FilterFieldValue,
  FilterInput,
  Form,
  FormField,
  FormSettings,
  FormSettingsPatch,
  FormStatus,
  FormSubmission,
  FormSubmissionStatus,
  OvertFocalPoint,
  OvertSchema,
  Redirect,
  SingletonDataOf,
  SingletonSlugOf,
  VisibilityEndpoints,
} from "./types.js";

const DEFAULT_MULTIPART_THRESHOLD_BYTES = 8 * 1024 * 1024; // 8 MiB
const DEFAULT_LIST_ALL_MAX_PAGES = 100;

export type EntryStatus = "draft" | "scheduled" | "published" | "archived" | "trashed";
export type MediaKind = "image" | "audio" | "video" | "document";
export type MediaStatus = "pending_upload" | "uploaded" | "processing" | "ready" | "failed";
export type FieldType =
  | "string"
  | "text"
  | "slug"
  | "rich_html"
  | "number"
  | "boolean"
  | "date"
  | "datetime"
  | "time"
  | "url"
  | "select"
  | "reference"
  | "image"
  | "audio"
  | "video"
  | "file"
  | "object"
  | "list"
  | "json";

export interface Actor {
  kind: "user" | "api_key" | "mcp" | "system" | string;
  id: string;
  name: string;
}

export interface DiscoveryCapability {
  discovery: boolean;
  mcp: boolean;
  batch: boolean;
  dryRun: boolean;
}

export interface DiscoveryEndpoints {
  discovery: string;
  llmsTxt: string;
  prompt: string;
  mcp: string;
  health: string;
  schema: string;
  site: string;
  visibility: string;
  redirects: string;
  collections: string;
  singletons: string;
  operations: string;
  media: string;
  forms?: string;
}

export interface DiscoveryDocument {
  protocolVersion: string;
  cms: string;
  version: string;
  schemaVersion: number;
  schemaFingerprint: string;
  agentWritesPaused: boolean;
  capabilities: DiscoveryCapability;
  endpoints: DiscoveryEndpoints;
}

export interface AgentHealthResponse {
  status: string;
  database: string;
  driver: string;
  version: string;
  agentWritesPaused: boolean;
  schemaVersion: number;
  schemaFingerprint: string;
}

export interface AgentPromptResult {
  prompt: string;
  schemaVersion: number;
  schemaFingerprint: string;
}

export interface FieldUI {
  group?: string;
  order?: number;
  placeholder?: string;
  width?: string;
}

export interface SelectOption {
  value: string;
  label: string;
  instruction?: string;
}

export interface ListVariant {
  type: string;
  componentRef?: string;
  label?: string;
  instruction?: string;
  fields?: FieldDefinition[];
}

export interface ListItemSpec {
  type?: FieldType;
  componentRef?: string;
  fields?: FieldDefinition[];
  constraints?: FieldConstraints;
  variants?: ListVariant[];
}

export interface FieldConstraints {
  minLength?: number;
  maxLength?: number;
  lengthUnit?: "graphemes" | "utf16" | string;
  format?: "plain" | "email" | "color" | string;
  pattern?: string;
  trim?: boolean;
  maxLines?: number;
  disallowHtml?: boolean;
  minWords?: number;
  maxWords?: number;
  maxBytes?: number;
  allowedBlocks?: string[];
  allowedMarks?: string[];
  allowedComponents?: string[];
  disallowH1?: boolean;
  allowInlineMedia?: boolean;
  allowEmbeds?: boolean;
  allowChecklists?: boolean;
  strictness?: "strict" | "sanitize" | string;
  integer?: boolean;
  min?: number;
  max?: number;
  step?: number;
  precision?: number;
  minDate?: string;
  maxDate?: string;
  minDateTime?: string;
  maxDateTime?: string;
  minTime?: string;
  maxTime?: string;
  allowedSchemes?: string[];
  allowedHosts?: string[];
  allowRelative?: boolean;
  multiple?: boolean;
  minItems?: number;
  maxItems?: number;
  options?: SelectOption[];
  allowCustom?: boolean;
  targets?: string[];
  integrity?: "strong" | "weak" | string;
  requireAlt?: boolean;
  allowedMimeTypes?: string[];
  minWidth?: number;
  minHeight?: number;
  aspectRatio?: string;
  maxDurationMs?: number;
  componentRef?: string;
  fields?: FieldDefinition[];
  uniqueItems?: boolean;
  of?: ListItemSpec;
  jsonSchema?: unknown;
}

export interface FieldDefinition {
  fieldId?: string;
  key: string;
  label: string;
  type: FieldType;
  instruction?: string;
  description?: string;
  required?: boolean;
  requiredOn?: "draft" | "publish" | string;
  writable?: boolean;
  readOnly?: boolean;
  aiWritable?: boolean;
  filterable?: boolean;
  sortable?: boolean;
  unique?: boolean;
  localized?: boolean;
  deprecated?: boolean;
  replacedBy?: string;
  defaultValue?: unknown;
  constraints?: FieldConstraints;
  ui?: FieldUI;
  searchEndpoint?: string;
}

export interface PostTypeCapabilities {
  draft?: boolean;
  publish?: boolean;
  schedule?: boolean;
  delete?: boolean;
  localize?: boolean;
}

export interface ComponentDefinition {
  id: string;
  siteId: string;
  slug: string;
  label: string;
  instruction: string;
  aiWritable?: boolean;
  fields: FieldDefinition[];
  schemaVersion: number;
  schemaFingerprint: string;
  createdAt: string;
  updatedAt: string;
}

export interface PostTypeDefinition {
  id: string;
  siteId: string;
  slug: string;
  singularName: string;
  pluralName: string;
  kind: "collection" | "singleton" | string;
  instruction: string;
  capabilities: PostTypeCapabilities;
  urlTemplate: string;
  displayField: string;
  slugSourceField: string;
  fields: FieldDefinition[];
  schemaVersion: number;
  schemaFingerprint: string;
  createdAt: string;
  updatedAt: string;
}

export interface SiteSchemaInfo {
  slug: string;
  name: string;
  baseUrl: string;
  timezone: string;
  defaultLocale: string;
  locales: string[];
  instruction: string;
}

export interface InstructionCoverage {
  siteHasInstruction?: boolean;
  totalTargets?: number;
  coveredTargets?: number;
  coveragePercent?: number;
  [key: string]: unknown;
}

export interface SiteSchemaContract {
  site: SiteSchemaInfo;
  components: ComponentDefinition[];
  postTypes: PostTypeDefinition[];
  instructionCoverage?: InstructionCoverage;
  schemaVersion: number;
  schemaFingerprint: string;
}

export interface PostTypeSchemaContract {
  site: SiteSchemaInfo;
  postType: PostTypeDefinition;
  components: ComponentDefinition[];
  schemaVersion: number;
  schemaFingerprint: string;
}

export interface DriftChange {
  kind?: string;
  severity?: string;
  path?: string;
  message?: string;
  [key: string]: unknown;
}

export interface DriftReport {
  classification?: string;
  breaking?: boolean;
  changes?: DriftChange[];
  [key: string]: unknown;
}

export interface SchemaWarning {
  code: string;
  message: string;
  expectedFingerprint: string;
  currentFingerprint: string;
  changes?: DriftChange[];
}

export interface HTMLWarning {
  code: string;
  message: string;
  field?: string;
  [key: string]: unknown;
}

export interface CreateComponentInput {
  slug: string;
  label: string;
  instruction?: string;
  aiWritable?: boolean;
  fields: FieldDefinition[];
}

export interface UpdateComponentInput {
  label?: string;
  instruction?: string;
  aiWritable?: boolean;
  fields?: FieldDefinition[];
  clearFields?: string[];
  confirmBreakingChange?: boolean;
}

export interface CreatePostTypeInput {
  slug: string;
  singularName: string;
  pluralName: string;
  kind?: "collection" | "singleton";
  instruction?: string;
  capabilities?: PostTypeCapabilities;
  urlTemplate?: string;
  displayField?: string;
  slugSourceField?: string;
  fields: FieldDefinition[];
}

export interface UpdatePostTypeInput {
  singularName?: string;
  pluralName?: string;
  kind?: "collection" | "singleton";
  instruction?: string;
  capabilities?: PostTypeCapabilities;
  urlTemplate?: string;
  displayField?: string;
  slugSourceField?: string;
  fields?: FieldDefinition[];
  clearFields?: string[];
  confirmBreakingChange?: boolean;
}

export interface RobotsConfig {
  includeSitemapDirective: boolean;
  disallowPaths: string[];
  customRules: string;
}

export interface SitemapConfig {
  enabled: boolean;
  defaultChangeFreq: string;
  defaultPriority: number;
}

export interface RSSConfig {
  enabled: boolean;
  title: string;
  description: string;
  maxItems: number;
}

export interface SEOVisibilitySettings {
  allowIndexing: boolean;
  titleTemplate: string;
  defaultDescription: string;
  defaultOgImageAssetId: string;
  twitterHandle: string;
  robots: RobotsConfig;
  sitemap: SitemapConfig;
  rss: RSSConfig;
}

export interface EntityIdentitySettings {
  type: string;
  name: string;
  logoAssetId: string;
  sameAs: string[];
}

export interface AEOVisibilitySettings {
  enabled: boolean;
  summary: string;
  customMarkdown: string;
  llmsTxtEnabled: boolean;
  llmsFullEnabled: boolean;
  maxFullEntries: number;
  crawlerPolicy: string;
  customBotRules: Record<string, string>;
  entity: EntityIdentitySettings;
}

export interface ModelVisibilitySettings {
  includeInSitemap?: boolean;
  changeFreq?: string;
  priority?: number;
  includeInRss?: boolean;
  summaryField?: string;
  bodyField?: string;
  includeInLlmsTxt?: boolean;
  includeInLlmsFull?: boolean;
}

export interface VisibilitySettings {
  seo: SEOVisibilitySettings;
  aeo: AEOVisibilitySettings;
  models: Record<string, ModelVisibilitySettings>;
}

export interface Site {
  id: string;
  organizationId: string;
  slug: string;
  name: string;
  baseUrl: string;
  timezone: string;
  defaultLocale: string;
  locales: string[];
  instruction: string;
  visibility: VisibilitySettings;
  agentWritesPaused: boolean;
  metadataVersion?: number;
  schemaVersion: number;
  schemaFingerprint: string;
  createdAt: string;
  updatedAt: string;
}

export interface UpdateSiteInput {
  name?: string;
  baseUrl?: string;
  timezone?: string;
  defaultLocale?: string;
  locales?: string[];
  instruction?: string;
  clearFields?: string[];
}

export interface AICrawlerInfo {
  userAgent: string;
  vendor: string;
  role: string;
  description: string;
}

export interface ModelVisibilityEffective {
  includeInSitemap: boolean;
  changeFreq: string;
  priority: number;
  includeInRss: boolean;
  summaryField: string;
  bodyField: string;
  includeInLlmsTxt: boolean;
  includeInLlmsFull: boolean;
}

export interface ModelVisibilityOverview {
  slug: string;
  singularName: string;
  pluralName: string;
  kind: string;
  urlTemplate: string;
  displayField: string;
  summaryCandidates: string[];
  bodyCandidates: string[];
  effective: ModelVisibilityEffective;
  override: ModelVisibilitySettings;
}

export interface SiteVisibilityView {
  siteSlug: string;
  siteName: string;
  baseUrl: string;
  visibility: VisibilitySettings;
  models: ModelVisibilityOverview[];
  crawlers: AICrawlerInfo[];
  endpoints: VisibilityEndpoints;
  redirectsCount: number;
}

export interface UpdateSiteVisibilityInput {
  seo?: SEOVisibilitySettings;
  aeo?: AEOVisibilitySettings;
  models?: Record<string, ModelVisibilitySettings>;
}

export type VisibilityArtifactName =
  | "robots.txt"
  | "sitemap.xml"
  | "rss.xml"
  | "llms.txt"
  | "llms-full.txt"
  | (string & {});

export interface VisibilityPreviewResult {
  artifact: string;
  contentType: string;
  enabled: boolean;
  content: string;
  etag: string;
}

export interface CreateRedirectInput {
  fromPath: string;
  toPath: string;
  statusCode?: 301 | 302 | 307 | 308 | number;
}

export interface AgentEntry<TData = Record<string, unknown>> {
  id: string;
  siteId: string;
  postTypeId: string;
  postTypeSlug: string;
  locale: string;
  translationGroupId?: string;
  status: EntryStatus;
  slug: string;
  lastPublishedSlug?: string;
  draftSlug?: string;
  publicUrl: string;
  version: number;
  etag: string;
  schemaVersionAtWrite: number;
  draftData: TData;
  publishedData?: TData;
  displayLabel: string;
  labelKey: string;
  searchKey: string;
  publishedAt?: string;
  publishedUpdatedAt?: string;
  scheduledAt?: string;
  unpublishAt?: string;
  createdAt: string;
  updatedAt: string;
  trashedAt?: string;
  createdBy: Actor;
  updatedBy: Actor;
}

export interface EntryVersion<TData = Record<string, unknown>> {
  id: string;
  entryId: string;
  siteId: string;
  version: number;
  status: EntryStatus;
  dataSnapshot: TData;
  diffSummary?: string;
  commitMessage?: string;
  actor: Actor;
  idempotencyKey?: string;
  createdAt: string;
}

export interface RichHTMLDiffSummary {
  beforeWordCount: number;
  afterWordCount: number;
  wordDelta: number;
  beforeByteLen: number;
  afterByteLen: number;
  addedBlocks?: string[];
  removedBlocks?: string[];
}

export interface EntryFieldDiff {
  field: string;
  label?: string;
  fieldType?: string;
  change: "added" | "removed" | "modified" | string;
  before?: unknown;
  after?: unknown;
  richHtmlDiff?: RichHTMLDiffSummary;
}

export interface EntryVersionDiffSummary {
  added: number;
  removed: number;
  modified: number;
  unchanged: number;
}

export interface EntryVersionDiff {
  entryId: string;
  postType: string;
  fromVersion: number;
  toVersion: number;
  fromStatus: string;
  toStatus: string;
  statusChanged: boolean;
  fromCreatedAt: string;
  toCreatedAt: string;
  fromActor: Actor;
  toActor: Actor;
  changed: boolean;
  summary: EntryVersionDiffSummary;
  fields: EntryFieldDiff[];
}

export interface BodyPatch {
  op: "replace_exact" | "append_after" | "prepend_before";
  oldHtml?: string;
  newHtml?: string;
  anchorHtml?: string;
  insertHtml?: string;
}

export interface AgentRequestOptions {
  signal?: AbortSignal;
  headers?: HeadersInit;
  timeoutMs?: number;
}

export interface AgentMutationOptions extends AgentRequestOptions {
  idempotencyKey?: string;
  ifMatch?: string;
  ifSchemaFingerprint?: string;
  ifSchemaFingerprintMode?: "compatible" | "exact";
  nullSemantics?: "ignore" | "clear";
}

export type AgentFilterInput<TData = Record<string, unknown>> = FilterInput<TData> & {
  status?: FilterFieldValue;
};

export interface AgentListEntriesOptions<TData = Record<string, unknown>>
  extends AgentRequestOptions {
  status?: EntryStatus | EntryStatus[];
  includeTrashed?: boolean;
  locale?: string;
  q?: string;
  /** Alias for `q` full-text search query. */
  search?: string;
  filter?: AgentFilterInput<TData>;
  sort?: string | string[];
  limit?: number;
  cursor?: string;
}

export interface AgentListAllEntriesOptions<TData = Record<string, unknown>>
  extends Omit<AgentListEntriesOptions<TData>, "cursor"> {
  maxPages?: number;
}

export interface AgentListEntriesResult<TData = Record<string, unknown>> {
  entries: Array<AgentEntry<TData>>;
  nextCursor?: string;
  hasMore: boolean;
}

export interface CreateEntryInput<TData = Record<string, unknown>> {
  locale?: string;
  translationGroupId?: string;
  status?: EntryStatus;
  slug?: string;
  data: Partial<TData> & Record<string, unknown>;
  scheduledAt?: string | Date;
  unpublishAt?: string | Date;
  commitMessage?: string;
  dryRun?: boolean;
}

export interface CreateEntryResult<TData = Record<string, unknown>> {
  entry?: AgentEntry<TData>;
  dryRun?: boolean;
  valid?: boolean;
  normalizedData?: TData;
  warnings?: HTMLWarning[];
  schemaWarnings?: SchemaWarning[];
  publicUrl?: string;
}

export interface UpdateEntryInput<TData = Record<string, unknown>> {
  expectedVersion?: number;
  expectedEtag?: string;
  /** Convenience alias serialized to canonical `expectedEtag`. */
  expectedETag?: string;
  slug?: string;
  data?: Partial<TData> & Record<string, unknown>;
  clearFields?: string[];
  bodyPatches?: Record<string, BodyPatch[]>;
  unpublishAt?: string | Date;
  clearUnpublishAt?: boolean;
  commitMessage?: string;
}

export interface UpdateEntryResult<TData = Record<string, unknown>> {
  changed: boolean;
  entry: AgentEntry<TData>;
  warnings?: HTMLWarning[];
  schemaWarnings?: SchemaWarning[];
}

export interface TrashEntryInput {
  expectedVersion?: number;
  expectedEtag?: string;
  expectedETag?: string;
  confirmUnpublish?: boolean;
  commitMessage?: string;
}

export interface RestoreEntryInput {
  expectedVersion?: number;
  expectedEtag?: string;
  expectedETag?: string;
  commitMessage?: string;
}

export interface PublishEntryInput {
  expectedVersion?: number;
  expectedEtag?: string;
  expectedETag?: string;
  unpublishAt?: string | Date;
  clearUnpublishAt?: boolean;
  commitMessage?: string;
}

export interface ScheduleEntryInput {
  expectedVersion?: number;
  expectedEtag?: string;
  expectedETag?: string;
  scheduledAt: string | Date;
  unpublishAt?: string | Date;
  commitMessage?: string;
}

export interface TakedownEntryInput {
  expectedVersion?: number;
  expectedEtag?: string;
  expectedETag?: string;
  confirmUnpublish?: boolean;
  commitMessage?: string;
}

export interface BatchEntryItem<TData = Record<string, unknown>> {
  op: "create" | "update" | "publish" | "schedule" | "unpublish" | "archive" | "trash" | "restore" | string;
  id?: string;
  slug?: string;
  locale?: string;
  expectedVersion?: number;
  expectedEtag?: string;
  expectedETag?: string;
  data?: Partial<TData> & Record<string, unknown>;
  clearFields?: string[];
  bodyPatches?: Record<string, BodyPatch[]>;
  nullClears?: boolean;
  status?: EntryStatus;
  scheduledAt?: string | Date;
  unpublishAt?: string | Date;
  clearUnpublishAt?: boolean;
  confirmUnpublish?: boolean;
  commitMessage?: string;
}

export interface BatchEntriesInput<TData = Record<string, unknown>> {
  items: Array<BatchEntryItem<TData>>;
}

export interface BatchItemResult {
  index: number;
  op: string;
  id?: string;
  status?: string;
  version?: number;
  changed?: boolean;
  error?: {
    code: string;
    message: string;
    retryable: boolean;
    applied: boolean;
    issues?: Array<Record<string, unknown>>;
    details?: Record<string, unknown>;
  };
}

export interface BatchEntriesResult {
  results: BatchItemResult[];
  schemaWarnings?: SchemaWarning[];
}

export interface ReferenceOption {
  id: string;
  postType: string;
  slug: string;
  displayLabel: string;
  status: string;
}

export interface SearchReferenceOptionsParams extends AgentRequestOptions {
  q?: string;
  target?: string;
  limit?: number;
  cursor?: string;
}

export interface SearchReferenceOptionsResult {
  field: string;
  targets: string[];
  items: ReferenceOption[];
  nextCursor?: string;
  hasMore: boolean;
  totalEligible: number;
  suggestedOptions?: ReferenceOption[];
}

export interface CreatePreviewTokenInput {
  ttlSeconds?: number;
  locale?: string;
}

export interface PreviewTokenResult {
  token: string;
  entryId: string;
  expiresAt: string;
}

export interface Operation {
  id: string;
  siteId: string;
  idempotencyKey: string;
  actorId?: string;
  method: string;
  path: string;
  requestHash: string;
  status: "in_progress" | "completed" | "failed" | string;
  responseStatus: number;
  responseBody?: unknown;
  createdAt: string;
  expiresAt: string;
}

export interface MediaAsset {
  id: string;
  siteId: string;
  sha256?: string;
  kind: MediaKind | string;
  mimeType: string;
  extension: string;
  filename: string;
  byteSize: number;
  width?: number;
  height?: number;
  durationMs?: number;
  focalPoint?: OvertFocalPoint;
  storageKey: string;
  url: string;
  status: MediaStatus | string;
  version?: number;
  defaultAlt?: string;
  defaultCaption?: string;
  defaultTitle?: string;
  credit?: string;
  isEphemeral: boolean;
  expiresAt?: string;
  createdBy: Actor;
  createdAt: string;
  updatedAt: string;
}

export interface ListMediaParams extends AgentRequestOptions {
  kind?: MediaKind;
  status?: MediaStatus;
  q?: string;
  limit?: number;
  cursor?: string;
}

export interface ListMediaResult {
  assets: MediaAsset[];
  nextCursor?: string;
  hasMore: boolean;
}

export interface UpdateMediaMetadataInput {
  defaultAlt?: string | null;
  defaultCaption?: string | null;
  defaultTitle?: string | null;
  credit?: string | null;
  focalPoint?: OvertFocalPoint | null;
  clearFields?: string[];
}

export interface SideloadMediaInput {
  url: string;
  filename?: string;
  alt?: string;
  caption?: string;
  title?: string;
  credit?: string;
  focalPoint?: OvertFocalPoint;
  isEphemeral?: boolean;
  expiresAt?: string | Date;
}

export type BinaryUploadSource = Blob | Uint8Array | ArrayBuffer;

export interface UploadMultipartInput {
  file: BinaryUploadSource;
  filename?: string;
  contentType?: string;
  alt?: string;
  caption?: string;
  title?: string;
  credit?: string;
  focalPoint?: OvertFocalPoint;
  isEphemeral?: boolean;
  expiresAt?: string | Date;
}

export interface UploadIntentInput {
  filename: string;
  contentType: string;
  byteSize: number;
  alt?: string;
  caption?: string;
  title?: string;
  credit?: string;
  focalPoint?: OvertFocalPoint;
  isEphemeral?: boolean;
  expiresAt?: string | Date;
}

export interface PresignedUpload {
  method: string;
  url: string;
  headers?: Record<string, string>;
  expiresAt: string;
}

export interface UploadIntentResult {
  asset: MediaAsset;
  upload: PresignedUpload;
}

export interface UploadMediaResult {
  asset: MediaAsset;
  deduplicated: boolean;
}

export interface SmartUploadOptions extends AgentMutationOptions {
  filename?: string;
  contentType?: string;
  alt?: string;
  caption?: string;
  title?: string;
  credit?: string;
  focalPoint?: OvertFocalPoint;
  isEphemeral?: boolean;
  expiresAt?: string | Date;
  /** Files strictly larger than this byte threshold use the 3-step upload-intent -> PUT -> complete flow (default: 8 MiB). */
  multipartThresholdBytes?: number;
}

export interface CreateFormInput {
  slug: string;
  name: string;
  description?: string;
  status?: FormStatus | string;
  fields?: FormField[];
  settings?: FormSettings;
  captchaSecret?: string;
}

export interface UpdateFormInput {
  slug?: string;
  name?: string;
  description?: string;
  status?: FormStatus | string;
  fields?: FormField[];
  settings?: FormSettingsPatch;
  captchaSecret?: string;
  clearCaptchaSecret?: boolean;
  expectedVersion?: number;
}

export interface ListFormSubmissionsParams extends AgentRequestOptions {
  status?: FormSubmissionStatus | string;
  starred?: boolean;
  q?: string;
  limit?: number;
  cursor?: string;
}

export interface FormSubmissionCounts {
  new: number;
  read: number;
  spam: number;
  archived: number;
  starred: number;
  total: number;
}

export interface ListFormSubmissionsResult {
  form?: Form;
  submissions: FormSubmission[];
  /** Alias for `submissions` kept for compatibility with earlier SDK versions. */
  items: FormSubmission[];
  counts?: FormSubmissionCounts;
  discoveredKeys?: string[];
  nextCursor?: string;
  hasMore: boolean;
}

export interface AgentClientConfig extends BaseClientConfig {
  /** Optional site schema fingerprint sent via If-Schema-Fingerprint on mutating requests. */
  schemaFingerprint?: string;
  /** Optional schema fingerprint mode ("compatible" | "exact") sent via If-Schema-Fingerprint-Mode. */
  schemaFingerprintMode?: "compatible" | "exact";
  /** Optional default X-Null-Semantics header ("ignore" | "clear"). */
  nullSemantics?: "ignore" | "clear";
  /** Byte size threshold above which `media.upload()` switches from multipart to 3-step presigned upload (default: 8 MiB). */
  multipartThresholdBytes?: number;
}

export interface AgentCollectionClient<TData = Record<string, unknown>> {
  readonly slug: string;
  list(options?: AgentListEntriesOptions<TData>): Promise<AgentListEntriesResult<TData>>;
  listAll(options?: AgentListAllEntriesOptions<TData>): AsyncGenerator<AgentEntry<TData>, void, undefined>;
  get(idOrSlug: string, options?: AgentRequestOptions & { locale?: string }): Promise<AgentEntry<TData>>;
  create(input: CreateEntryInput<TData>, options?: AgentMutationOptions): Promise<CreateEntryResult<TData>>;
  update(
    idOrSlug: string,
    input: UpdateEntryInput<TData>,
    options?: AgentMutationOptions & { locale?: string },
  ): Promise<UpdateEntryResult<TData>>;
  trash(idOrSlug: string, input?: TrashEntryInput, options?: AgentMutationOptions): Promise<AgentEntry<TData>>;
  restore(
    id: string,
    input?: RestoreEntryInput,
    options?: AgentMutationOptions & { locale?: string },
  ): Promise<AgentEntry<TData>>;
  publish(id: string, input?: PublishEntryInput, options?: AgentMutationOptions): Promise<AgentEntry<TData>>;
  schedule(id: string, input: ScheduleEntryInput, options?: AgentMutationOptions): Promise<AgentEntry<TData>>;
  unpublish(id: string, input?: TakedownEntryInput, options?: AgentMutationOptions): Promise<AgentEntry<TData>>;
  archive(id: string, input?: TakedownEntryInput, options?: AgentMutationOptions): Promise<AgentEntry<TData>>;
  batch(input: BatchEntriesInput<TData>, options?: AgentMutationOptions): Promise<BatchEntriesResult>;
  fieldOptions(fieldKey: string, params?: SearchReferenceOptionsParams): Promise<SearchReferenceOptionsResult>;
  versions(id: string, params?: AgentRequestOptions & { limit?: number }): Promise<Array<EntryVersion<TData>>>;
  diffVersions(
    id: string,
    from: number,
    to: number,
    params?: AgentRequestOptions & { locale?: string; includeValues?: boolean },
  ): Promise<EntryVersionDiff>;
  restoreVersion(
    id: string,
    version: number,
    input?: RestoreEntryInput,
    options?: AgentMutationOptions & { locale?: string },
  ): Promise<AgentEntry<TData>>;
  createPreviewToken(
    id: string,
    input?: CreatePreviewTokenInput,
    options?: AgentMutationOptions,
  ): Promise<PreviewTokenResult>;
}

export interface AgentSingletonClient<TData = Record<string, unknown>> {
  readonly slug: string;
  get(options?: AgentRequestOptions & { locale?: string }): Promise<AgentEntry<TData>>;
  update(
    input: UpdateEntryInput<TData>,
    options?: AgentMutationOptions & { locale?: string },
  ): Promise<UpdateEntryResult<TData>>;
}

export interface AgentClient<
  TSchema extends OvertSchema<object, object, object> = OvertSchema,
> {
  readonly baseUrl: string;
  readonly siteSlug?: string;
  discovery(options?: AgentRequestOptions): Promise<DiscoveryDocument>;
  llmsTxt(options?: AgentRequestOptions): Promise<string>;
  prompt(options: AgentRequestOptions & { format: "json" }): Promise<AgentPromptResult>;
  prompt(options?: AgentRequestOptions & { format?: "markdown" }): Promise<string>;
  health(options?: AgentRequestOptions): Promise<AgentHealthResponse>;
  openApiSpec(options?: AgentRequestOptions): Promise<Record<string, unknown>>;
  schema: {
    get(options?: AgentRequestOptions): Promise<SiteSchemaContract>;
    getPostType(slug: string, options?: AgentRequestOptions): Promise<PostTypeSchemaContract>;
    createPostType(
      input: CreatePostTypeInput,
      options?: AgentMutationOptions,
    ): Promise<{ postType: PostTypeDefinition }>;
    updatePostType(
      slug: string,
      input: UpdatePostTypeInput,
      options?: AgentMutationOptions,
    ): Promise<{ postType: PostTypeDefinition; drift: DriftReport }>;
    deletePostType(
      slug: string,
      options?: AgentMutationOptions & { confirmBreakingChange?: boolean },
    ): Promise<{ deleted: true; slug: string }>;
    createComponent(
      input: CreateComponentInput,
      options?: AgentMutationOptions,
    ): Promise<{ component: ComponentDefinition }>;
    updateComponent(
      slug: string,
      input: UpdateComponentInput,
      options?: AgentMutationOptions,
    ): Promise<{ component: ComponentDefinition }>;
    deleteComponent(
      slug: string,
      options?: AgentMutationOptions,
    ): Promise<{ deleted: true; slug: string }>;
  };
  site: {
    get(options?: AgentRequestOptions): Promise<Site>;
    update(input: UpdateSiteInput, options?: AgentMutationOptions): Promise<Site>;
  };
  visibility: {
    get(options?: AgentRequestOptions): Promise<SiteVisibilityView>;
    update(input: UpdateSiteVisibilityInput, options?: AgentMutationOptions): Promise<SiteVisibilityView>;
    preview(artifact: VisibilityArtifactName, options?: AgentRequestOptions): Promise<VisibilityPreviewResult>;
  };
  redirects: {
    list(options?: AgentRequestOptions): Promise<Redirect[]>;
    create(input: CreateRedirectInput, options?: AgentMutationOptions): Promise<Redirect>;
    delete(id: string, options?: AgentMutationOptions): Promise<{ deleted: true; id: string }>;
  };
  forms: {
    list(options?: AgentRequestOptions): Promise<Form[]>;
    get(slug: string, options?: AgentRequestOptions): Promise<Form>;
    create(input: CreateFormInput, options?: AgentMutationOptions): Promise<Form>;
    update(slug: string, input: UpdateFormInput, options?: AgentMutationOptions): Promise<Form>;
    delete(slug: string, options?: AgentMutationOptions): Promise<{ deleted: true; slug: string }>;
    listSubmissions(
      slug: string,
      params?: ListFormSubmissionsParams,
    ): Promise<ListFormSubmissionsResult>;
  };
  collection<K extends CollectionSlugOf<TSchema>>(
    slug: K,
  ): AgentCollectionClient<CollectionDataOf<TSchema, K>>;
  collection<TData = Record<string, unknown>>(
    slug: string & {},
  ): AgentCollectionClient<TData>;
  singleton<K extends SingletonSlugOf<TSchema>>(
    slug: K,
  ): AgentSingletonClient<SingletonDataOf<TSchema, K>>;
  singleton<TData = Record<string, unknown>>(
    slug: string & {},
  ): AgentSingletonClient<TData>;
  operations: {
    get(idempotencyKey: string, options?: AgentRequestOptions): Promise<Operation>;
  };
  media: {
    list(params?: ListMediaParams): Promise<ListMediaResult>;
    get(id: string, options?: AgentRequestOptions): Promise<MediaAsset>;
    update(
      id: string,
      input: UpdateMediaMetadataInput,
      options?: AgentMutationOptions,
    ): Promise<MediaAsset>;
    delete(id: string, options?: AgentMutationOptions): Promise<{ deleted: true; id: string }>;
    sideload(input: SideloadMediaInput, options?: AgentMutationOptions): Promise<UploadMediaResult>;
    uploadMultipart(
      input: UploadMultipartInput,
      options?: AgentMutationOptions,
    ): Promise<UploadMediaResult>;
    createUploadIntent(
      input: UploadIntentInput,
      options?: AgentMutationOptions,
    ): Promise<UploadIntentResult>;
    uploadBytes(
      uploadUrl: string,
      bytes: BinaryUploadSource,
      headers?: Record<string, string>,
      options?: AgentRequestOptions,
    ): Promise<void>;
    completeUpload(id: string, options?: AgentMutationOptions): Promise<UploadMediaResult>;
    upload(
      fileOrBytes: BinaryUploadSource,
      options?: SmartUploadOptions,
    ): Promise<UploadMediaResult>;
  };
}

function toISO(value?: string | Date): string | undefined {
  if (value === undefined) {
    return undefined;
  }
  return value instanceof Date ? value.toISOString() : value;
}

function normalizeETagFields<T extends { expectedEtag?: string; expectedETag?: string }>(
  input: T,
): Omit<T, "expectedETag" | "expectedEtag"> & { expectedEtag?: string } {
  const { expectedETag, expectedEtag, ...rest } = input;
  const resolved = expectedEtag ?? expectedETag;
  if (resolved !== undefined) {
    return { ...rest, expectedEtag: resolved };
  }
  return rest;
}

function stripUndefined<T extends Record<string, unknown>>(obj: T): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v !== undefined) {
      out[k] = v;
    }
  }
  return out;
}

function normalizeBinary(
  source: BinaryUploadSource,
  contentType?: string,
  filename?: string,
): { blob: Blob; byteSize: number; contentType: string; filename: string } {
  if (source instanceof Blob) {
    const fileLike = source as Blob & { name?: string };
    const resolvedType = contentType || source.type || "application/octet-stream";
    const resolvedName = filename || fileLike.name || "upload.bin";
    return {
      blob: source,
      byteSize: source.size,
      contentType: resolvedType,
      filename: resolvedName,
    };
  }
  const resolvedType = contentType || "application/octet-stream";
  const resolvedName = filename || "upload.bin";
  if (source instanceof ArrayBuffer) {
    const blob = new Blob([source], { type: resolvedType });
    return {
      blob,
      byteSize: source.byteLength,
      contentType: resolvedType,
      filename: resolvedName,
    };
  }
  // Copy into a fresh ArrayBuffer view so SharedArrayBuffer/subarray offsets never confuse Blob/fetch.
  const copy = new Uint8Array(source.byteLength);
  copy.set(source);
  const blob = new Blob([copy], { type: resolvedType });
  return {
    blob,
    byteSize: copy.byteLength,
    contentType: resolvedType,
    filename: resolvedName,
  };
}

export function createAgentClient<
  TSchema extends OvertSchema<object, object, object> = OvertSchema,
>(config: AgentClientConfig): AgentClient<TSchema> {
  const transport = new HttpTransport(config);
  const fetchImpl = config.fetch ?? globalThis.fetch;
  const defaultSchemaFP = config.schemaFingerprint?.trim() || undefined;
  const defaultSchemaFPMode = config.schemaFingerprintMode;
  const defaultNullSemantics = config.nullSemantics;
  const defaultMultipartThreshold =
    config.multipartThresholdBytes ?? DEFAULT_MULTIPART_THRESHOLD_BYTES;

  function buildMutationHeaders(options?: AgentMutationOptions): Headers {
    const headers = new Headers(options?.headers);
    const fp = options?.ifSchemaFingerprint ?? defaultSchemaFP;
    if (fp && !headers.has(HEADER_IF_SCHEMA_FINGERPRINT)) {
      headers.set(HEADER_IF_SCHEMA_FINGERPRINT, fp);
    }
    const mode = options?.ifSchemaFingerprintMode ?? defaultSchemaFPMode;
    if (mode && !headers.has(HEADER_IF_SCHEMA_FINGERPRINT_MODE)) {
      headers.set(HEADER_IF_SCHEMA_FINGERPRINT_MODE, mode);
    }
    const nullSem = options?.nullSemantics ?? defaultNullSemantics;
    if (nullSem && !headers.has(HEADER_NULL_SEMANTICS)) {
      headers.set(HEADER_NULL_SEMANTICS, nullSem);
    }
    return headers;
  }

  function mutate<T>(
    method: "POST" | "PATCH" | "DELETE",
    path: string,
    body: unknown,
    options?: AgentMutationOptions,
  ) {
    const req: HttpRequestOptions = {
      method,
      path,
      body: body === undefined ? undefined : body,
      headers: buildMutationHeaders(options),
      idempotencyKey: options?.idempotencyKey,
      ifMatch: options?.ifMatch,
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    };
    return transport.request<T>(req);
  }

  async function prompt(options: AgentRequestOptions & { format: "json" }): Promise<AgentPromptResult>;
  async function prompt(options?: AgentRequestOptions & { format?: "markdown" }): Promise<string>;
  async function prompt(
    options?: AgentRequestOptions & { format?: "markdown" | "json" },
  ): Promise<string | AgentPromptResult> {
    if (options?.format === "json") {
      const res = await transport.request<AgentPromptResult>({
        method: "GET",
        path: "/agent/v1/prompt?format=json",
        headers: options.headers,
        signal: options.signal,
        timeoutMs: options.timeoutMs,
      });
      return res.data;
    }
    const headers = new Headers(options?.headers);
    if (!headers.has("accept")) {
      headers.set("Accept", "text/markdown");
    }
    const res = await transport.request<string>({
      method: "GET",
      path: "/agent/v1/prompt",
      headers,
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
      responseType: "text",
    });
    return res.data;
  }

  function createCollectionClient<TData>(postTypeSlug: string): AgentCollectionClient<TData> {
    const base = `/agent/v1/collections/${encodeURIComponent(postTypeSlug)}`;

    const list = async (
      options?: AgentListEntriesOptions<TData>,
    ): Promise<AgentListEntriesResult<TData>> => {
      const pairs: Array<[string, string]> = [];
      const locale = options?.locale ?? transport.defaultLocale;
      if (locale) {
        pairs.push(["locale", locale]);
      }
      if (options?.status !== undefined) {
        const statuses = Array.isArray(options.status) ? options.status : [options.status];
        const cleaned = statuses.map((s) => s.trim()).filter(Boolean);
        if (cleaned.length > 0) {
          pairs.push(["status", cleaned.join(",")]);
        }
      }
      if (options?.includeTrashed !== undefined) {
        pairs.push(["includeTrashed", options.includeTrashed ? "true" : "false"]);
      }
      const queryText = options?.q ?? options?.search;
      if (queryText && queryText.trim()) {
        pairs.push(["q", queryText.trim()]);
      }
      if (options?.sort !== undefined) {
        const sortStr = Array.isArray(options.sort)
          ? options.sort.map((s) => s.trim()).filter(Boolean).join(",")
          : options.sort.trim();
        if (sortStr) {
          pairs.push(["sort", sortStr]);
        }
      }
      if (options?.limit !== undefined) {
        pairs.push(["limit", String(options.limit)]);
      }
      if (options?.cursor && options.cursor.trim()) {
        pairs.push(["cursor", options.cursor.trim()]);
      }
      pairs.push(...serializeFilterPairs(options?.filter));

      const res = await transport.request<AgentListEntriesResult<TData>>({
        method: "GET",
        path: appendQuery(`${base}/entries`, pairs),
        headers: options?.headers,
        signal: options?.signal,
        timeoutMs: options?.timeoutMs,
      });
      return {
        entries: Array.isArray(res.data?.entries) ? res.data.entries : [],
        nextCursor: res.data?.nextCursor || undefined,
        hasMore: Boolean(res.data?.hasMore),
      };
    };

    const listAll = async function* (
      options?: AgentListAllEntriesOptions<TData>,
    ): AsyncGenerator<AgentEntry<TData>, void, undefined> {
      const maxPages = Math.max(1, options?.maxPages ?? DEFAULT_LIST_ALL_MAX_PAGES);
      let cursor: string | undefined;
      const seen = new Set<string>();

      for (let page = 0; page < maxPages; page++) {
        const res = await list({ ...options, cursor });
        for (const entry of res.entries) {
          yield entry;
        }
        if (!res.hasMore || !res.nextCursor || seen.has(res.nextCursor)) {
          break;
        }
        seen.add(res.nextCursor);
        cursor = res.nextCursor;
      }
    };

    return {
      slug: postTypeSlug,
      list,
      listAll,
      get: async (idOrSlug, options) => {
        const pairs: Array<[string, string]> = [];
        const locale = options?.locale ?? transport.defaultLocale;
        if (locale) {
          pairs.push(["locale", locale]);
        }
        const res = await transport.request<{ entry: AgentEntry<TData> }>({
          method: "GET",
          path: appendQuery(`${base}/entries/${encodeURIComponent(idOrSlug)}`, pairs),
          headers: options?.headers,
          signal: options?.signal,
          timeoutMs: options?.timeoutMs,
        });
        return res.data.entry;
      },
      create: async (input, options) => {
        const body = stripUndefined({
          ...input,
          locale: input.locale ?? transport.defaultLocale,
          scheduledAt: toISO(input.scheduledAt),
          unpublishAt: toISO(input.unpublishAt),
        });
        const res = await mutate<CreateEntryResult<TData>>("POST", `${base}/entries`, body, options);
        return res.data;
      },
      update: async (idOrSlug, input, options) => {
        const pairs: Array<[string, string]> = [];
        const locale = options?.locale ?? transport.defaultLocale;
        if (locale) {
          pairs.push(["locale", locale]);
        }
        const normalized = normalizeETagFields(input);
        const body = stripUndefined({
          ...normalized,
          unpublishAt: toISO(normalized.unpublishAt),
        });
        const res = await mutate<UpdateEntryResult<TData>>(
          "PATCH",
          appendQuery(`${base}/entries/${encodeURIComponent(idOrSlug)}`, pairs),
          body,
          options,
        );
        return res.data;
      },
      trash: async (idOrSlug, input, options) => {
        const body = input ? stripUndefined(normalizeETagFields(input)) : undefined;
        const res = await mutate<{ entry: AgentEntry<TData> }>(
          "DELETE",
          `${base}/entries/${encodeURIComponent(idOrSlug)}`,
          body && Object.keys(body).length > 0 ? body : undefined,
          options,
        );
        return res.data.entry;
      },
      restore: async (id, input, options) => {
        const pairs: Array<[string, string]> = [];
        if (options?.locale) {
          pairs.push(["locale", options.locale]);
        }
        const body = input ? stripUndefined(normalizeETagFields(input)) : undefined;
        const res = await mutate<{ entry: AgentEntry<TData> }>(
          "POST",
          appendQuery(`${base}/entries/${encodeURIComponent(id)}/restore`, pairs),
          body && Object.keys(body).length > 0 ? body : undefined,
          options,
        );
        return res.data.entry;
      },
      publish: async (id, input, options) => {
        const body = input
          ? stripUndefined({
              ...normalizeETagFields(input),
              unpublishAt: toISO(input.unpublishAt),
            })
          : undefined;
        const res = await mutate<{ entry: AgentEntry<TData> }>(
          "POST",
          `${base}/entries/${encodeURIComponent(id)}/publish`,
          body && Object.keys(body).length > 0 ? body : undefined,
          options,
        );
        return res.data.entry;
      },
      schedule: async (id, input, options) => {
        const normalized = normalizeETagFields(input);
        const body = stripUndefined({
          ...normalized,
          scheduledAt: toISO(normalized.scheduledAt),
          unpublishAt: toISO(normalized.unpublishAt),
        });
        const res = await mutate<{ entry: AgentEntry<TData> }>(
          "POST",
          `${base}/entries/${encodeURIComponent(id)}/schedule`,
          body,
          options,
        );
        return res.data.entry;
      },
      unpublish: async (id, input, options) => {
        const body = input ? stripUndefined(normalizeETagFields(input)) : undefined;
        const res = await mutate<{ entry: AgentEntry<TData> }>(
          "POST",
          `${base}/entries/${encodeURIComponent(id)}/unpublish`,
          body && Object.keys(body).length > 0 ? body : undefined,
          options,
        );
        return res.data.entry;
      },
      archive: async (id, input, options) => {
        const body = input ? stripUndefined(normalizeETagFields(input)) : undefined;
        const res = await mutate<{ entry: AgentEntry<TData> }>(
          "POST",
          `${base}/entries/${encodeURIComponent(id)}/archive`,
          body && Object.keys(body).length > 0 ? body : undefined,
          options,
        );
        return res.data.entry;
      },
      batch: async (input, options) => {
        const items = input.items.map((item) => {
          const norm = normalizeETagFields(item);
          return stripUndefined({
            ...norm,
            scheduledAt: toISO(norm.scheduledAt),
            unpublishAt: toISO(norm.unpublishAt),
          });
        });
        const res = await mutate<BatchEntriesResult>("POST", `${base}/batch`, { items }, options);
        return res.data;
      },
      fieldOptions: async (fieldKey, params) => {
        const pairs: Array<[string, string]> = [];
        if (params?.q) {
          pairs.push(["q", params.q]);
        }
        if (params?.target) {
          pairs.push(["target", params.target]);
        }
        if (params?.limit !== undefined) {
          pairs.push(["limit", String(params.limit)]);
        }
        if (params?.cursor) {
          pairs.push(["cursor", params.cursor]);
        }
        const res = await transport.request<SearchReferenceOptionsResult>({
          method: "GET",
          path: appendQuery(`${base}/fields/${encodeURIComponent(fieldKey)}/options`, pairs),
          headers: params?.headers,
          signal: params?.signal,
          timeoutMs: params?.timeoutMs,
        });
        return res.data;
      },
      versions: async (id, params) => {
        const pairs: Array<[string, string]> = [];
        if (params?.limit !== undefined) {
          pairs.push(["limit", String(params.limit)]);
        }
        const res = await transport.request<{ versions: Array<EntryVersion<TData>> }>({
          method: "GET",
          path: appendQuery(`${base}/entries/${encodeURIComponent(id)}/versions`, pairs),
          headers: params?.headers,
          signal: params?.signal,
          timeoutMs: params?.timeoutMs,
        });
        return Array.isArray(res.data?.versions) ? res.data.versions : [];
      },
      diffVersions: async (id, from, to, params) => {
        const pairs: Array<[string, string]> = [];
        if (params?.locale) {
          pairs.push(["locale", params.locale]);
        }
        if (params?.includeValues !== undefined) {
          pairs.push(["includeValues", params.includeValues ? "true" : "false"]);
        }
        const res = await transport.request<{ diff: EntryVersionDiff }>({
          method: "GET",
          path: appendQuery(
            `${base}/entries/${encodeURIComponent(id)}/versions/${encodeURIComponent(String(from))}/diff/${encodeURIComponent(String(to))}`,
            pairs,
          ),
          headers: params?.headers,
          signal: params?.signal,
          timeoutMs: params?.timeoutMs,
        });
        return res.data.diff;
      },
      restoreVersion: async (id, version, input, options) => {
        const pairs: Array<[string, string]> = [];
        if (options?.locale) {
          pairs.push(["locale", options.locale]);
        }
        const body = input ? stripUndefined(normalizeETagFields(input)) : undefined;
        const res = await mutate<{ entry: AgentEntry<TData> }>(
          "POST",
          appendQuery(
            `${base}/entries/${encodeURIComponent(id)}/versions/${encodeURIComponent(String(version))}/restore`,
            pairs,
          ),
          body && Object.keys(body).length > 0 ? body : undefined,
          options,
        );
        return res.data.entry;
      },
      createPreviewToken: async (id, input, options) => {
        const body = input ? stripUndefined({ ...input }) : undefined;
        const res = await mutate<PreviewTokenResult>(
          "POST",
          `${base}/entries/${encodeURIComponent(id)}/preview-token`,
          body && Object.keys(body).length > 0 ? body : undefined,
          options,
        );
        return res.data;
      },
    };
  }

  function createSingletonClient<TData>(singletonSlug: string): AgentSingletonClient<TData> {
    const encodedSlug = encodeURIComponent(singletonSlug);
    return {
      slug: singletonSlug,
      get: async (options) => {
        const pairs: Array<[string, string]> = [];
        const locale = options?.locale ?? transport.defaultLocale;
        if (locale) {
          pairs.push(["locale", locale]);
        }
        const res = await transport.request<{ entry: AgentEntry<TData> }>({
          method: "GET",
          path: appendQuery(`/agent/v1/singletons/${encodedSlug}`, pairs),
          headers: options?.headers,
          signal: options?.signal,
          timeoutMs: options?.timeoutMs,
        });
        return res.data.entry;
      },
      update: async (input, options) => {
        const pairs: Array<[string, string]> = [];
        const locale = options?.locale ?? transport.defaultLocale;
        if (locale) {
          pairs.push(["locale", locale]);
        }
        const normalized = normalizeETagFields(input);
        const body = stripUndefined({
          ...normalized,
          unpublishAt: toISO(normalized.unpublishAt),
        });
        const res = await mutate<UpdateEntryResult<TData>>(
          "PATCH",
          appendQuery(`/agent/v1/singletons/${encodedSlug}`, pairs),
          body,
          options,
        );
        return res.data;
      },
    };
  }

  const uploadMultipart = async (
    input: UploadMultipartInput,
    options?: AgentMutationOptions,
  ): Promise<UploadMediaResult> => {
    const { blob, filename } = normalizeBinary(input.file, input.contentType, input.filename);
    const form = new FormData();
    form.append("file", blob, filename);
    if (input.alt !== undefined) {
      form.append("alt", input.alt);
    }
    if (input.caption !== undefined) {
      form.append("caption", input.caption);
    }
    if (input.title !== undefined) {
      form.append("title", input.title);
    }
    if (input.credit !== undefined) {
      form.append("credit", input.credit);
    }
    if (input.focalPoint !== undefined) {
      form.append("focalPoint", JSON.stringify(input.focalPoint));
    }
    if (input.isEphemeral !== undefined) {
      form.append("isEphemeral", input.isEphemeral ? "true" : "false");
    }
    if (input.expiresAt !== undefined) {
      const iso = toISO(input.expiresAt);
      if (iso) {
        form.append("expiresAt", iso);
      }
    }

    const headers = buildMutationHeaders(options);
    // Let FormData set the multipart boundary Content-Type automatically.
    headers.delete("content-type");

    const res = await transport.request<UploadMediaResult>({
      method: "POST",
      path: "/agent/v1/media",
      rawBody: form,
      headers,
      idempotencyKey: options?.idempotencyKey,
      ifMatch: options?.ifMatch,
      signal: options?.signal,
      timeoutMs: options?.timeoutMs ?? 60_000,
    });
    return res.data;
  };

  const createUploadIntent = async (
    input: UploadIntentInput,
    options?: AgentMutationOptions,
  ): Promise<UploadIntentResult> => {
    const body = stripUndefined({
      ...input,
      expiresAt: toISO(input.expiresAt),
    });
    const res = await mutate<UploadIntentResult>("POST", "/agent/v1/media/upload-intent", body, options);
    return res.data;
  };

  const uploadBytes = async (
    uploadUrl: string,
    bytes: BinaryUploadSource,
    headers?: Record<string, string>,
    options?: AgentRequestOptions,
  ): Promise<void> => {
    const isRelative = !uploadUrl.startsWith("http://") && !uploadUrl.startsWith("https://");
    const targetUrl = isRelative ? transport.resolveUrl(uploadUrl) : uploadUrl;
    const reqHeaders = new Headers(headers);
    if (options?.headers) {
      new Headers(options.headers).forEach((v, k) => reqHeaders.set(k, v));
    }
    // Local storage upload intents use relative URLs on the OvertCMS server and require X-OvertCMS-Site when non-default.
    // External presigned S3/R2 URLs must NOT receive extra OvertCMS headers or Authorization.
    if (isRelative && transport.site && !reqHeaders.has(HEADER_SITE)) {
      reqHeaders.set(HEADER_SITE, transport.site);
    }

    const { blob, contentType } = normalizeBinary(bytes, reqHeaders.get("content-type") ?? undefined);
    if (!reqHeaders.has("content-type")) {
      reqHeaders.set("Content-Type", contentType);
    }

    const resp = await fetchImpl(targetUrl, {
      method: "PUT",
      headers: reqHeaders,
      body: blob,
      signal: options?.signal,
    });
    if (!resp.ok) {
      const text = await resp.text().catch(() => "");
      let parsed: unknown;
      try {
        parsed = text ? (JSON.parse(text) as unknown) : undefined;
      } catch {
        parsed = undefined;
      }
      throw createErrorFromResponse(resp.status, parsed, resp.headers, text);
    }
  };

  const completeUpload = async (
    id: string,
    options?: AgentMutationOptions,
  ): Promise<UploadMediaResult> => {
    const res = await mutate<UploadMediaResult>(
      "POST",
      `/agent/v1/media/${encodeURIComponent(id)}/complete`,
      undefined,
      {
        ...options,
        timeoutMs: options?.timeoutMs ?? 60_000,
      },
    );
    return res.data;
  };

  const smartUpload = async (
    fileOrBytes: BinaryUploadSource,
    options?: SmartUploadOptions,
  ): Promise<UploadMediaResult> => {
    const { blob, byteSize, contentType, filename } = normalizeBinary(
      fileOrBytes,
      options?.contentType,
      options?.filename,
    );
    const threshold = options?.multipartThresholdBytes ?? defaultMultipartThreshold;

    if (byteSize <= threshold) {
      return uploadMultipart(
        {
          file: blob,
          filename,
          contentType,
          alt: options?.alt,
          caption: options?.caption,
          title: options?.title,
          credit: options?.credit,
          focalPoint: options?.focalPoint,
          isEphemeral: options?.isEphemeral,
          expiresAt: options?.expiresAt,
        },
        options,
      );
    }

    const intent = await createUploadIntent(
      {
        filename,
        contentType,
        byteSize,
        alt: options?.alt,
        caption: options?.caption,
        title: options?.title,
        credit: options?.credit,
        focalPoint: options?.focalPoint,
        isEphemeral: options?.isEphemeral,
        expiresAt: options?.expiresAt,
      },
      options,
    );

    await uploadBytes(intent.upload.url, blob, intent.upload.headers, {
      signal: options?.signal,
      timeoutMs: options?.timeoutMs,
    });

    const completeOpts: AgentMutationOptions | undefined = options
      ? {
          ...options,
          idempotencyKey: options.idempotencyKey
            ? `${options.idempotencyKey}:complete`
            : undefined,
        }
      : undefined;

    return completeUpload(intent.asset.id, completeOpts);
  };

  return {
    baseUrl: transport.baseUrl,
    siteSlug: transport.site,
    discovery: async (options) => {
      const res = await transport.request<DiscoveryDocument>({
        method: "GET",
        path: "/.well-known/agent-cms.json",
        headers: options?.headers,
        signal: options?.signal,
        timeoutMs: options?.timeoutMs,
      });
      return res.data;
    },
    llmsTxt: async (options) => {
      const res = await transport.request<string>({
        method: "GET",
        path: "/llms.txt",
        headers: options?.headers,
        signal: options?.signal,
        timeoutMs: options?.timeoutMs,
        responseType: "text",
      });
      return res.data;
    },
    prompt,
    health: async (options) => {
      const res = await transport.request<AgentHealthResponse>({
        method: "GET",
        path: "/agent/v1/health",
        headers: options?.headers,
        signal: options?.signal,
        timeoutMs: options?.timeoutMs,
      });
      return res.data;
    },
    openApiSpec: async (options) => {
      const res = await transport.request<Record<string, unknown>>({
        method: "GET",
        path: "/agent/v1/openapi.json",
        headers: options?.headers,
        signal: options?.signal,
        timeoutMs: options?.timeoutMs,
      });
      return res.data;
    },
    schema: {
      get: async (options) => {
        const res = await transport.request<SiteSchemaContract>({
          method: "GET",
          path: "/agent/v1/schema",
          headers: options?.headers,
          signal: options?.signal,
          timeoutMs: options?.timeoutMs,
        });
        return res.data;
      },
      getPostType: async (slug, options) => {
        const res = await transport.request<PostTypeSchemaContract>({
          method: "GET",
          path: `/agent/v1/schema/${encodeURIComponent(slug)}`,
          headers: options?.headers,
          signal: options?.signal,
          timeoutMs: options?.timeoutMs,
        });
        return res.data;
      },
      createPostType: async (input, options) => {
        const res = await mutate<{ postType: PostTypeDefinition }>(
          "POST",
          "/agent/v1/schema/post-types",
          input,
          options,
        );
        return res.data;
      },
      updatePostType: async (slug, input, options) => {
        const res = await mutate<{ postType: PostTypeDefinition; drift: DriftReport }>(
          "PATCH",
          `/agent/v1/schema/post-types/${encodeURIComponent(slug)}`,
          input,
          options,
        );
        return res.data;
      },
      deletePostType: async (slug, options) => {
        const pairs: Array<[string, string]> = [];
        if (options?.confirmBreakingChange) {
          pairs.push(["confirmBreakingChange", "true"]);
        }
        const res = await mutate<{ deleted: true; slug: string }>(
          "DELETE",
          appendQuery(`/agent/v1/schema/post-types/${encodeURIComponent(slug)}`, pairs),
          undefined,
          options,
        );
        return res.data;
      },
      createComponent: async (input, options) => {
        const res = await mutate<{ component: ComponentDefinition }>(
          "POST",
          "/agent/v1/schema/components",
          input,
          options,
        );
        return res.data;
      },
      updateComponent: async (slug, input, options) => {
        const res = await mutate<{ component: ComponentDefinition }>(
          "PATCH",
          `/agent/v1/schema/components/${encodeURIComponent(slug)}`,
          input,
          options,
        );
        return res.data;
      },
      deleteComponent: async (slug, options) => {
        const res = await mutate<{ deleted: true; slug: string }>(
          "DELETE",
          `/agent/v1/schema/components/${encodeURIComponent(slug)}`,
          undefined,
          options,
        );
        return res.data;
      },
    },
    site: {
      get: async (options) => {
        const res = await transport.request<{ site: Site }>({
          method: "GET",
          path: "/agent/v1/site",
          headers: options?.headers,
          signal: options?.signal,
          timeoutMs: options?.timeoutMs,
        });
        return res.data.site;
      },
      update: async (input, options) => {
        const res = await mutate<{ site: Site }>("PATCH", "/agent/v1/site", input, options);
        return res.data.site;
      },
    },
    visibility: {
      get: async (options) => {
        const res = await transport.request<SiteVisibilityView>({
          method: "GET",
          path: "/agent/v1/visibility",
          headers: options?.headers,
          signal: options?.signal,
          timeoutMs: options?.timeoutMs,
        });
        return res.data;
      },
      update: async (input, options) => {
        const res = await mutate<SiteVisibilityView>("PATCH", "/agent/v1/visibility", input, options);
        return res.data;
      },
      preview: async (artifact, options) => {
        const res = await transport.request<VisibilityPreviewResult>({
          method: "GET",
          path: `/agent/v1/visibility/preview/${encodeURIComponent(artifact)}`,
          headers: options?.headers,
          signal: options?.signal,
          timeoutMs: options?.timeoutMs,
        });
        return res.data;
      },
    },
    redirects: {
      list: async (options) => {
        const res = await transport.request<{ redirects: Redirect[] }>({
          method: "GET",
          path: "/agent/v1/redirects",
          headers: options?.headers,
          signal: options?.signal,
          timeoutMs: options?.timeoutMs,
        });
        return Array.isArray(res.data?.redirects) ? res.data.redirects : [];
      },
      create: async (input, options) => {
        const res = await mutate<{ redirect: Redirect }>(
          "POST",
          "/agent/v1/redirects",
          input,
          options,
        );
        return res.data.redirect;
      },
      delete: async (id, options) => {
        const res = await mutate<{ deleted: true; id: string }>(
          "DELETE",
          `/agent/v1/redirects/${encodeURIComponent(id)}`,
          undefined,
          options,
        );
        return res.data;
      },
    },
    forms: {
      list: async (options) => {
        const res = await transport.request<{ forms: Form[] }>({
          method: "GET",
          path: "/agent/v1/forms",
          headers: options?.headers,
          signal: options?.signal,
          timeoutMs: options?.timeoutMs,
        });
        return Array.isArray(res.data?.forms) ? res.data.forms : [];
      },
      get: async (slug, options) => {
        const res = await transport.request<{ form: Form }>({
          method: "GET",
          path: `/agent/v1/forms/${encodeURIComponent(slug)}`,
          headers: options?.headers,
          signal: options?.signal,
          timeoutMs: options?.timeoutMs,
        });
        return res.data.form;
      },
      create: async (input, options) => {
        const res = await mutate<{ form: Form }>(
          "POST",
          "/agent/v1/forms",
          stripUndefined(input as unknown as Record<string, unknown>),
          options,
        );
        return res.data.form;
      },
      update: async (slug, input, options) => {
        const res = await mutate<{ form: Form }>(
          "PATCH",
          `/agent/v1/forms/${encodeURIComponent(slug)}`,
          stripUndefined(input as unknown as Record<string, unknown>),
          options,
        );
        return res.data.form;
      },
      delete: async (slug, options) => {
        const res = await mutate<{ deleted: true; slug: string }>(
          "DELETE",
          `/agent/v1/forms/${encodeURIComponent(slug)}`,
          undefined,
          options,
        );
        return res.data;
      },
      listSubmissions: async (slug, params) => {
        const pairs: Array<[string, string]> = [];
        if (params?.status) {
          pairs.push(["status", params.status]);
        }
        if (params?.starred !== undefined) {
          pairs.push(["starred", params.starred ? "true" : "false"]);
        }
        if (params?.q) {
          pairs.push(["q", params.q]);
        }
        if (params?.limit !== undefined) {
          pairs.push(["limit", String(params.limit)]);
        }
        if (params?.cursor) {
          pairs.push(["cursor", params.cursor]);
        }
        const res = await transport.request<
          Partial<ListFormSubmissionsResult> & { submissions?: FormSubmission[]; items?: FormSubmission[] }
        >({
          method: "GET",
          path: appendQuery(`/agent/v1/forms/${encodeURIComponent(slug)}/submissions`, pairs),
          headers: params?.headers,
          signal: params?.signal,
          timeoutMs: params?.timeoutMs,
        });
        const submissions = Array.isArray(res.data?.submissions)
          ? res.data.submissions
          : Array.isArray(res.data?.items)
            ? res.data.items
            : [];
        return {
          form: res.data?.form,
          submissions,
          items: submissions,
          counts: res.data?.counts,
          discoveredKeys: Array.isArray(res.data?.discoveredKeys) ? res.data.discoveredKeys : undefined,
          nextCursor: res.data?.nextCursor || undefined,
          hasMore: Boolean(res.data?.hasMore),
        };
      },
    },
    collection: createCollectionClient as AgentClient<TSchema>["collection"],
    singleton: createSingletonClient as AgentClient<TSchema>["singleton"],
    operations: {
      get: async (idempotencyKey, options) => {
        const res = await transport.request<{ operation: Operation }>({
          method: "GET",
          path: `/agent/v1/operations/${encodeURIComponent(idempotencyKey)}`,
          headers: options?.headers,
          signal: options?.signal,
          timeoutMs: options?.timeoutMs,
        });
        return res.data.operation;
      },
    },
    media: {
      list: async (params) => {
        const pairs: Array<[string, string]> = [];
        if (params?.kind) {
          pairs.push(["kind", params.kind]);
        }
        if (params?.status) {
          pairs.push(["status", params.status]);
        }
        if (params?.q) {
          pairs.push(["q", params.q]);
        }
        if (params?.limit !== undefined) {
          pairs.push(["limit", String(params.limit)]);
        }
        if (params?.cursor) {
          pairs.push(["cursor", params.cursor]);
        }
        const res = await transport.request<ListMediaResult>({
          method: "GET",
          path: appendQuery("/agent/v1/media", pairs),
          headers: params?.headers,
          signal: params?.signal,
          timeoutMs: params?.timeoutMs,
        });
        return {
          assets: Array.isArray(res.data?.assets) ? res.data.assets : [],
          nextCursor: res.data?.nextCursor || undefined,
          hasMore: Boolean(res.data?.hasMore),
        };
      },
      get: async (id, options) => {
        const res = await transport.request<{ asset: MediaAsset }>({
          method: "GET",
          path: `/agent/v1/media/${encodeURIComponent(id)}`,
          headers: options?.headers,
          signal: options?.signal,
          timeoutMs: options?.timeoutMs,
        });
        return res.data.asset;
      },
      update: async (id, input, options) => {
        const res = await mutate<{ asset: MediaAsset }>(
          "PATCH",
          `/agent/v1/media/${encodeURIComponent(id)}`,
          input,
          options,
        );
        return res.data.asset;
      },
      delete: async (id, options) => {
        const res = await mutate<{ deleted: true; id: string }>(
          "DELETE",
          `/agent/v1/media/${encodeURIComponent(id)}`,
          undefined,
          options,
        );
        return res.data;
      },
      sideload: async (input, options) => {
        const body = stripUndefined({
          ...input,
          expiresAt: toISO(input.expiresAt),
        });
        const res = await mutate<UploadMediaResult>("POST", "/agent/v1/media", body, {
          ...options,
          timeoutMs: options?.timeoutMs ?? 60_000,
        });
        return res.data;
      },
      uploadMultipart,
      createUploadIntent,
      uploadBytes,
      completeUpload,
      upload: smartUpload,
    },
  };
}

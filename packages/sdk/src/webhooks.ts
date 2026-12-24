// Zero-dependency Web Crypto HMAC-SHA-256 webhook verification matching
// internal/core/webhook_payload.go and internal/worker/worker.go byte-for-byte.

export const WEBHOOK_HEADER_SIGNATURE = "X-OvertCMS-Signature";
export const WEBHOOK_HEADER_TIMESTAMP = "X-OvertCMS-Timestamp";
export const WEBHOOK_HEADER_EVENT = "X-OvertCMS-Event";
export const WEBHOOK_HEADER_DELIVERY_ID = "X-OvertCMS-Delivery-ID";

export const OVERTCMS_WEBHOOK_EVENTS = [
  "entry.created",
  "entry.updated",
  "entry.published",
  "entry.unpublished",
  "entry.scheduled",
  "entry.archived",
  "entry.trashed",
  "entry.purged",
  "schema.updated",
  "site.updated",
  "site.visibility.updated",
  "redirect.updated",
  "redirect.deleted",
  "media.created",
  "media.deleted",
  "form.created",
  "form.updated",
  "form.deleted",
  "form.submitted",
] as const;

export type OvertCMSWebhookEventName = (typeof OVERTCMS_WEBHOOK_EVENTS)[number];

export interface WebhookEnvelopeBase<TEvent extends string, TData extends Record<string, unknown>> {
  event: TEvent;
  siteId: string;
  resourceType: string;
  resourceId: string;
  timestamp: string;
  data: TData;
}

export interface EntryEventData {
  postType: string;
  slug: string;
  locale: string;
  status: string;
  version?: number;
  publicUrl?: string;
  previousSlug?: string;
  scheduledAt?: string;
  unpublishAt?: string;
  [key: string]: unknown;
}

export interface SchemaUpdatedEventData {
  schemaVersion?: number;
  schemaFingerprint?: string;
  postType?: string;
  component?: string;
  [key: string]: unknown;
}

export interface SiteUpdatedEventData {
  slug?: string;
  name?: string;
  baseUrl?: string;
  [key: string]: unknown;
}

export interface SiteVisibilityUpdatedEventData {
  siteSlug?: string;
  [key: string]: unknown;
}

export interface RedirectEventData {
  fromPath?: string;
  toPath?: string;
  statusCode?: number;
  [key: string]: unknown;
}

export interface MediaEventData {
  kind?: string;
  mimeType?: string;
  filename?: string;
  byteSize?: number;
  url?: string;
  [key: string]: unknown;
}

export interface FormEventData {
  slug?: string;
  name?: string;
  status?: string;
  version?: number;
  [key: string]: unknown;
}

export interface FormSubmittedEventData {
  formId?: string;
  formSlug?: string;
  submissionId?: string;
  status?: string;
  data?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface WebhookTestEventData {
  test: boolean;
  siteSlug?: string;
  webhookId?: string;
  webhookName?: string;
  [key: string]: unknown;
}

export type OvertCMSWebhookEvent =
  | WebhookEnvelopeBase<"entry.created", EntryEventData>
  | WebhookEnvelopeBase<"entry.updated", EntryEventData>
  | WebhookEnvelopeBase<"entry.published", EntryEventData>
  | WebhookEnvelopeBase<"entry.unpublished", EntryEventData>
  | WebhookEnvelopeBase<"entry.scheduled", EntryEventData>
  | WebhookEnvelopeBase<"entry.archived", EntryEventData>
  | WebhookEnvelopeBase<"entry.trashed", EntryEventData>
  | WebhookEnvelopeBase<"entry.purged", EntryEventData>
  | WebhookEnvelopeBase<"schema.updated", SchemaUpdatedEventData>
  | WebhookEnvelopeBase<"site.updated", SiteUpdatedEventData>
  | WebhookEnvelopeBase<"site.visibility.updated", SiteVisibilityUpdatedEventData>
  | WebhookEnvelopeBase<"redirect.updated", RedirectEventData>
  | WebhookEnvelopeBase<"redirect.deleted", RedirectEventData>
  | WebhookEnvelopeBase<"media.created", MediaEventData>
  | WebhookEnvelopeBase<"media.deleted", MediaEventData>
  | WebhookEnvelopeBase<"form.created", FormEventData>
  | WebhookEnvelopeBase<"form.updated", FormEventData>
  | WebhookEnvelopeBase<"form.deleted", FormEventData>
  | WebhookEnvelopeBase<"form.submitted", FormSubmittedEventData>
  | WebhookEnvelopeBase<"webhook.test", WebhookTestEventData>;

export interface VerifyWebhookSignatureOptions {
  secret: string;
  timestamp: string;
  rawBody: string | Uint8Array;
  signature: string;
  /** Maximum permitted clock skew / replay window in seconds (default: 300). Set to `Infinity` to skip timestamp age check. */
  maxAgeSeconds?: number;
  /** Reference wall-clock time (Date or Unix ms) for deterministic tests (default: Date.now()). */
  now?: Date | number;
}

export interface VerifyWebhookRequestOptions {
  secret: string;
  /** Maximum permitted clock skew / replay window in seconds (default: 300). */
  maxAgeSeconds?: number;
  /** Reference wall-clock time (Date or Unix ms) for deterministic tests (default: Date.now()). */
  now?: Date | number;
}

export type WebhookVerificationFailureReason =
  | "missing_secret"
  | "missing_signature"
  | "missing_timestamp"
  | "invalid_timestamp"
  | "timestamp_out_of_range"
  | "signature_mismatch"
  | "invalid_payload";

export interface VerifiedWebhookDelivery {
  valid: true;
  event: OvertCMSWebhookEvent["event"] | string;
  deliveryId: string;
  timestamp: number;
  rawBody: string;
  payload: OvertCMSWebhookEvent;
}

export interface FailedWebhookVerification {
  valid: false;
  reason: WebhookVerificationFailureReason;
}

export type VerifyWebhookRequestResult = VerifiedWebhookDelivery | FailedWebhookVerification;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function getSubtleCrypto(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("Web Crypto API (crypto.subtle) is unavailable in this runtime.");
  }
  return subtle;
}

function toBytes(input: string | Uint8Array): Uint8Array<ArrayBuffer> {
  if (typeof input === "string") {
    const encoded = textEncoder.encode(input);
    const out = new Uint8Array(new ArrayBuffer(encoded.byteLength));
    out.set(encoded);
    return out;
  }
  const out = new Uint8Array(new ArrayBuffer(input.byteLength));
  out.set(input);
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out;
}

/**
 * Constant-time UTF-8 string comparison without short-circuiting on content differences.
 */
function constantTimeEqual(a: string, b: string): boolean {
  const aBytes = textEncoder.encode(a);
  const bBytes = textEncoder.encode(b);
  const maxLen = Math.max(aBytes.length, bBytes.length);
  let diff = aBytes.length ^ bBytes.length;
  for (let i = 0; i < maxLen; i++) {
    diff |= (aBytes[i] ?? 0) ^ (bBytes[i] ?? 0);
  }
  return diff === 0;
}

/**
 * Strictly parses an OvertCMS Unix-seconds webhook timestamp.
 * Matches `parseStrictWebhookTimestamp` in internal/worker/worker.go:
 * accepts only non-empty ASCII digits after outer whitespace trimming.
 */
export function parseStrictWebhookTimestamp(raw: string): number | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return null;
  }
  for (let i = 0; i < trimmed.length; i++) {
    const code = trimmed.charCodeAt(i);
    if (code < 48 || code > 57) {
      return null;
    }
  }
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < 0) {
    return null;
  }
  return parsed;
}

/**
 * Computes the canonical OvertCMS webhook signature `"sha256=<hex>"`
 * over `"<timestamp>.<rawBody>"` using Web Crypto HMAC-SHA-256.
 */
export async function computeWebhookSignature(
  secret: string,
  timestamp: string,
  rawBody: string | Uint8Array,
): Promise<string> {
  const subtle = getSubtleCrypto();
  const key = await subtle.importKey(
    "raw",
    toBytes(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );

  const prefixBytes = textEncoder.encode(`${timestamp}.`);
  const bodyBytes = typeof rawBody === "string" ? textEncoder.encode(rawBody) : rawBody;
  const message = new Uint8Array(new ArrayBuffer(prefixBytes.byteLength + bodyBytes.byteLength));
  message.set(prefixBytes, 0);
  message.set(bodyBytes, prefixBytes.byteLength);

  const signature = await subtle.sign("HMAC", key, message);
  return `sha256=${bytesToHex(new Uint8Array(signature))}`;
}

/**
 * Verifies an OvertCMS `X-OvertCMS-Signature` header in constant time against
 * `X-OvertCMS-Timestamp` and the raw request body, enforcing a replay window.
 */
export async function verifyWebhookSignature(
  options: VerifyWebhookSignatureOptions,
): Promise<{ valid: boolean; reason?: WebhookVerificationFailureReason; timestamp?: number }> {
  const secret = options.secret;
  if (!secret) {
    return { valid: false, reason: "missing_secret" };
  }
  const sig = options.signature?.trim() ?? "";
  if (!sig) {
    return { valid: false, reason: "missing_signature" };
  }
  const rawTs = options.timestamp?.trim() ?? "";
  if (!rawTs) {
    return { valid: false, reason: "missing_timestamp" };
  }
  const tsSeconds = parseStrictWebhookTimestamp(rawTs);
  if (tsSeconds === null) {
    return { valid: false, reason: "invalid_timestamp" };
  }

  const maxAgeSeconds = options.maxAgeSeconds ?? 300;
  if (maxAgeSeconds !== Number.POSITIVE_INFINITY) {
    if (!Number.isFinite(maxAgeSeconds) || maxAgeSeconds <= 0) {
      return { valid: false, reason: "timestamp_out_of_range" };
    }
    const nowMs =
      options.now instanceof Date
        ? options.now.getTime()
        : typeof options.now === "number"
          ? options.now
          : Date.now();
    const nowSeconds = Math.floor(nowMs / 1000);
    const diff = Math.abs(nowSeconds - tsSeconds);
    if (diff > maxAgeSeconds) {
      return { valid: false, reason: "timestamp_out_of_range" };
    }
  }

  const expected = await computeWebhookSignature(secret, rawTs, options.rawBody);
  if (!constantTimeEqual(expected, sig)) {
    return { valid: false, reason: "signature_mismatch" };
  }
  return { valid: true, timestamp: tsSeconds };
}

/**
 * Parses a raw OvertCMS webhook JSON payload into a typed `OvertCMSWebhookEvent`.
 */
export function parseWebhookPayload(
  rawBody: string | Uint8Array,
  eventHeader?: string | null,
): OvertCMSWebhookEvent {
  const text = typeof rawBody === "string" ? rawBody : textDecoder.decode(rawBody);
  const parsed = JSON.parse(text) as unknown;
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new Error("OvertCMS webhook payload must be a JSON object.");
  }
  const record = parsed as Record<string, unknown>;
  const event =
    typeof record.event === "string" && record.event.trim().length > 0
      ? record.event.trim()
      : eventHeader?.trim() ?? "";
  if (!event) {
    throw new Error("OvertCMS webhook payload is missing an event type.");
  }
  return {
    event,
    siteId: typeof record.siteId === "string" ? record.siteId : "",
    resourceType: typeof record.resourceType === "string" ? record.resourceType : "",
    resourceId: typeof record.resourceId === "string" ? record.resourceId : "",
    timestamp: typeof record.timestamp === "string" ? record.timestamp : "",
    data:
      typeof record.data === "object" && record.data !== null && !Array.isArray(record.data)
        ? (record.data as Record<string, unknown>)
        : {},
  } as OvertCMSWebhookEvent;
}

/**
 * Verifies an incoming Web Standards `Request` carrying OvertCMS webhook headers and body.
 * Works identically on Node 18+, Bun, Deno, Cloudflare Workers, and Vercel Edge.
 */
export async function verifyWebhookRequest(
  request: Request,
  options: VerifyWebhookRequestOptions,
): Promise<VerifyWebhookRequestResult> {
  const signature = request.headers.get(WEBHOOK_HEADER_SIGNATURE) ?? "";
  const timestamp = request.headers.get(WEBHOOK_HEADER_TIMESTAMP) ?? "";
  const eventHeader = request.headers.get(WEBHOOK_HEADER_EVENT) ?? "";
  const deliveryId = request.headers.get(WEBHOOK_HEADER_DELIVERY_ID) ?? "";

  const rawBytes = new Uint8Array(await request.arrayBuffer());
  const check = await verifyWebhookSignature({
    secret: options.secret,
    timestamp,
    rawBody: rawBytes,
    signature,
    maxAgeSeconds: options.maxAgeSeconds,
    now: options.now,
  });

  if (!check.valid || check.timestamp === undefined) {
    return {
      valid: false,
      reason: check.reason ?? "signature_mismatch",
    };
  }

  const rawBody = textDecoder.decode(rawBytes);
  try {
    const payload = parseWebhookPayload(rawBody, eventHeader);
    return {
      valid: true,
      event: eventHeader.trim() || payload.event,
      deliveryId,
      timestamp: check.timestamp,
      rawBody,
      payload,
    };
  } catch {
    return {
      valid: false,
      reason: "invalid_payload",
    };
  }
}

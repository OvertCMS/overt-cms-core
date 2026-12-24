import {
  createErrorFromResponse,
  OvertCMSError,
  parseRetryAfterMs,
} from "./errors.js";
import type { BaseClientConfig, DeliveryResponseMeta } from "./types.js";

const DEFAULT_TIMEOUT_MS = 15_000;
const DEFAULT_RETRIES = 2;
const DEFAULT_RETRY_DELAY_MS = 250;
const MAX_RETRY_DELAY_MS = 10_000;

export const HEADER_SITE = "X-OvertCMS-Site";
export const HEADER_PREVIEW_TOKEN = "X-Preview-Token";
export const HEADER_PREVIEW_MODE = "X-OvertCMS-Preview";
export const HEADER_VISITOR_IP = "X-OvertCMS-Visitor-IP";
export const HEADER_IDEMPOTENCY_KEY = "Idempotency-Key";
export const HEADER_IF_MATCH = "If-Match";
export const HEADER_IF_NONE_MATCH = "If-None-Match";
export const HEADER_NULL_SEMANTICS = "X-Null-Semantics";
export const HEADER_IF_SCHEMA_FINGERPRINT = "If-Schema-Fingerprint";
export const HEADER_IF_SCHEMA_FINGERPRINT_MODE = "If-Schema-Fingerprint-Mode";

export interface HttpRequestOptions {
  method: "GET" | "POST" | "PATCH" | "PUT" | "DELETE" | "HEAD";
  path: string;
  headers?: HeadersInit;
  body?: unknown;
  rawBody?: BodyInit;
  idempotencyKey?: string;
  ifMatch?: string;
  ifNoneMatch?: string;
  signal?: AbortSignal;
  responseType?: "json" | "text" | "void";
  allowNotModified?: boolean;
  timeoutMs?: number;
  fetchInit?: RequestInit & Record<string, unknown>;
}

export interface HttpResponse<T> {
  status: number;
  notModified: boolean;
  data: T;
  headers: Headers;
  meta: DeliveryResponseMeta;
}

export function normalizeBaseUrl(baseUrl: string): string {
  const trimmed = baseUrl.trim();
  if (!trimmed) {
    throw new Error("OvertCMS client requires a non-empty baseUrl.");
  }
  return trimmed.replace(/\/+$/, "");
}

export function parseSurrogateKeys(headerValue: string | null): string[] {
  if (!headerValue) {
    return [];
  }
  return headerValue
    .trim()
    .split(/\s+/)
    .filter((token) => token.length > 0);
}

export function extractResponseMeta(status: number, headers: Headers): DeliveryResponseMeta {
  const etag = headers.get("etag") ?? undefined;
  const cacheStatus = headers.get("x-overtcms-cache") ?? undefined;
  return {
    etag,
    surrogateKeys: parseSurrogateKeys(headers.get("surrogate-key")),
    cacheStatus,
    status,
    headers,
  };
}

function isIdempotentRequest(method: string, idempotencyKey?: string): boolean {
  const upper = method.toUpperCase();
  if (upper === "GET" || upper === "HEAD" || upper === "OPTIONS") {
    return true;
  }
  return Boolean(idempotencyKey && idempotencyKey.trim().length > 0);
}

function isRetryableStatus(status: number): boolean {
  return status === 429 || status === 502 || status === 503 || status === 504;
}

function isAbortError(err: unknown): boolean {
  if (err instanceof DOMException && err.name === "AbortError") {
    return true;
  }
  if (err instanceof Error && err.name === "AbortError") {
    return true;
  }
  return false;
}

function computeBackoffMs(attempt: number, baseDelayMs: number, retryAfterMs?: number): number {
  if (retryAfterMs !== undefined && retryAfterMs >= 0) {
    return Math.min(retryAfterMs, MAX_RETRY_DELAY_MS);
  }
  const exp = baseDelayMs * Math.pow(2, attempt);
  const jitter = Math.random() * baseDelayMs * 0.5;
  return Math.min(exp + jitter, MAX_RETRY_DELAY_MS);
}

function sleepWithAbort(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) {
    return Promise.resolve();
  }
  return new Promise<void>((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason ?? new DOMException("The operation was aborted.", "AbortError"));
      return;
    }
    const timer = setTimeout(() => {
      cleanup();
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      cleanup();
      reject(signal?.reason ?? new DOMException("The operation was aborted.", "AbortError"));
    };
    const cleanup = () => {
      signal?.removeEventListener("abort", onAbort);
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

function createAttemptSignal(
  timeoutMs: number,
  userSignal?: AbortSignal,
): { signal: AbortSignal; cleanup: () => void; didTimeout: () => boolean } {
  const controller = new AbortController();
  let timedOut = false;

  const onUserAbort = () => {
    controller.abort(userSignal?.reason ?? new DOMException("The operation was aborted.", "AbortError"));
  };

  if (userSignal) {
    if (userSignal.aborted) {
      onUserAbort();
    } else {
      userSignal.addEventListener("abort", onUserAbort, { once: true });
    }
  }

  let timer: ReturnType<typeof setTimeout> | undefined;
  if (timeoutMs > 0 && Number.isFinite(timeoutMs)) {
    timer = setTimeout(() => {
      timedOut = true;
      controller.abort(new DOMException(`Request timed out after ${timeoutMs}ms`, "TimeoutError"));
    }, timeoutMs);
  }

  return {
    signal: controller.signal,
    didTimeout: () => timedOut,
    cleanup: () => {
      if (timer !== undefined) {
        clearTimeout(timer);
      }
      userSignal?.removeEventListener("abort", onUserAbort);
    },
  };
}

export class HttpTransport {
  readonly baseUrl: string;
  readonly apiKey?: string;
  readonly site?: string;
  readonly defaultLocale?: string;
  readonly timeoutMs: number;
  readonly retries: number;
  readonly retryDelayMs: number;
  private readonly defaultHeaders: Headers;
  private readonly fetchImpl: typeof fetch;
  private readonly onRequest?: BaseClientConfig["onRequest"];
  private readonly onResponse?: BaseClientConfig["onResponse"];

  constructor(config: BaseClientConfig) {
    this.baseUrl = normalizeBaseUrl(config.baseUrl);
    this.apiKey = config.apiKey?.trim() || undefined;
    this.site = config.site?.trim() || undefined;
    this.defaultLocale = config.defaultLocale?.trim() || undefined;
    this.timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.retries = Math.max(0, config.retries ?? DEFAULT_RETRIES);
    this.retryDelayMs = Math.max(0, config.retryDelayMs ?? DEFAULT_RETRY_DELAY_MS);
    this.defaultHeaders = new Headers(config.headers);
    this.fetchImpl = config.fetch ?? globalThis.fetch;
    if (typeof this.fetchImpl !== "function") {
      throw new Error("No global fetch implementation found. Pass a custom `fetch` in client config.");
    }
    this.onRequest = config.onRequest;
    this.onResponse = config.onResponse;
  }

  resolveUrl(path: string): string {
    if (path.startsWith("http://") || path.startsWith("https://")) {
      return path;
    }
    const normalizedPath = path.startsWith("/") ? path : `/${path}`;
    return `${this.baseUrl}${normalizedPath}`;
  }

  async request<T = unknown>(options: HttpRequestOptions): Promise<HttpResponse<T>> {
    const url = this.resolveUrl(options.path);
    const canRetry = isIdempotentRequest(options.method, options.idempotencyKey);
    const maxAttempts = canRetry ? this.retries + 1 : 1;
    const effectiveTimeout = options.timeoutMs ?? this.timeoutMs;

    let lastError: unknown;

    for (let attempt = 0; attempt < maxAttempts; attempt++) {
      const headers = new Headers(this.defaultHeaders);
      if (this.apiKey && !headers.has("authorization")) {
        headers.set("Authorization", `Bearer ${this.apiKey}`);
      }
      if (this.site && !headers.has(HEADER_SITE)) {
        headers.set(HEADER_SITE, this.site);
      }
      if (options.headers) {
        const extra = new Headers(options.headers);
        extra.forEach((value, key) => {
          headers.set(key, value);
        });
      }
      if (options.idempotencyKey) {
        headers.set(HEADER_IDEMPOTENCY_KEY, options.idempotencyKey);
      }
      if (options.ifMatch) {
        headers.set(HEADER_IF_MATCH, options.ifMatch);
      }
      if (options.ifNoneMatch) {
        headers.set(HEADER_IF_NONE_MATCH, options.ifNoneMatch);
      }

      let bodyInit: BodyInit | undefined = options.rawBody;
      if (bodyInit === undefined && options.body !== undefined) {
        if (!headers.has("content-type")) {
          headers.set("Content-Type", "application/json");
        }
        bodyInit = JSON.stringify(options.body);
      }
      if (!headers.has("accept") && options.responseType !== "text") {
        headers.set("Accept", "application/json");
      }

      if (this.onRequest) {
        await this.onRequest({
          method: options.method,
          url,
          headers,
          attempt,
        });
      }

      const startedAt = Date.now();
      const attemptAbort = createAttemptSignal(effectiveTimeout, options.signal);

      try {
        const fetchInit: RequestInit & Record<string, unknown> = {
          ...(options.fetchInit ?? {}),
          method: options.method,
          headers,
          body: bodyInit,
          signal: attemptAbort.signal,
        };

        const response = await this.fetchImpl(url, fetchInit);
        const durationMs = Date.now() - startedAt;

        if (this.onResponse) {
          await this.onResponse({
            method: options.method,
            url,
            status: response.status,
            headers: response.headers,
            attempt,
            durationMs,
          });
        }

        const meta = extractResponseMeta(response.status, response.headers);

        if (response.status === 304 && options.allowNotModified) {
          return {
            status: 304,
            notModified: true,
            data: undefined as T,
            headers: response.headers,
            meta,
          };
        }

        if (!response.ok) {
          const { parsed, rawText } = await readErrorBody(response);
          const err = createErrorFromResponse(response.status, parsed, response.headers, rawText);
          const shouldRetry =
            canRetry &&
            attempt + 1 < maxAttempts &&
            (isRetryableStatus(response.status) || (err.retryable && response.status >= 500));

          if (shouldRetry) {
            const retryAfterMs = parseRetryAfterMs(response.headers.get("retry-after"));
            const delayMs = computeBackoffMs(attempt, this.retryDelayMs, retryAfterMs);
            attemptAbort.cleanup();
            await sleepWithAbort(delayMs, options.signal);
            continue;
          }
          throw err;
        }

        const responseType = options.responseType ?? "json";
        if (responseType === "void" || response.status === 204) {
          return {
            status: response.status,
            notModified: false,
            data: undefined as T,
            headers: response.headers,
            meta,
          };
        }
        if (responseType === "text") {
          const text = await response.text();
          return {
            status: response.status,
            notModified: false,
            data: text as T,
            headers: response.headers,
            meta,
          };
        }

        const text = await response.text();
        const data = text.length > 0 ? (JSON.parse(text) as T) : (undefined as T);
        return {
          status: response.status,
          notModified: false,
          data,
          headers: response.headers,
          meta,
        };
      } catch (err) {
        lastError = err;
        if (err instanceof OvertCMSError) {
          throw err;
        }
        // Never retry if the caller explicitly aborted the request.
        if (options.signal?.aborted) {
          throw err;
        }
        const transient = attemptAbort.didTimeout() || !isAbortError(err);
        if (canRetry && transient && attempt + 1 < maxAttempts) {
          const delayMs = computeBackoffMs(attempt, this.retryDelayMs);
          attemptAbort.cleanup();
          await sleepWithAbort(delayMs, options.signal);
          continue;
        }
        throw err;
      } finally {
        attemptAbort.cleanup();
      }
    }

    throw lastError;
  }
}

async function readErrorBody(response: Response): Promise<{ parsed: unknown; rawText: string }> {
  let rawText: string;
  try {
    rawText = await response.text();
  } catch {
    return { parsed: undefined, rawText: "" };
  }
  if (!rawText) {
    return { parsed: undefined, rawText: "" };
  }
  try {
    return { parsed: JSON.parse(rawText) as unknown, rawText };
  } catch {
    return { parsed: undefined, rawText };
  }
}

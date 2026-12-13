import type { APIErrorPayload, ErrorEnvelope, ValidationIssue } from "./types.js";

const ERROR_BRAND = Symbol.for("@overtcms/sdk/OvertCMSError");

export interface OvertCMSErrorInit {
  status: number;
  code: string;
  message: string;
  retryable?: boolean;
  applied?: boolean;
  issues?: ValidationIssue[];
  details?: Record<string, unknown>;
  requestId?: string;
  headers?: Headers;
  cause?: unknown;
}

export class OvertCMSError extends Error {
  readonly [ERROR_BRAND]: string = "OvertCMSError";
  readonly status: number;
  readonly code: string;
  readonly retryable: boolean;
  readonly applied: boolean;
  readonly issues: ValidationIssue[];
  readonly details?: Record<string, unknown>;
  readonly requestId?: string;
  readonly headers?: Headers;

  static override [Symbol.hasInstance](instance: unknown): boolean {
    if (typeof instance !== "object" || instance === null) {
      return false;
    }
    const kind = (instance as Record<symbol, unknown>)[ERROR_BRAND];
    if (typeof kind !== "string") {
      return false;
    }
    if (this === OvertCMSError) {
      return true;
    }
    return kind === this.name;
  }

  constructor(init: OvertCMSErrorInit) {
    super(init.message || init.code, init.cause !== undefined ? { cause: init.cause } : undefined);
    this.name = "OvertCMSError";
    this.status = init.status;
    this.code = init.code;
    this.retryable = Boolean(init.retryable);
    this.applied = Boolean(init.applied);
    this.issues = init.issues ? [...init.issues] : [];
    this.details = init.details;
    this.requestId = init.requestId;
    this.headers = init.headers;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export class OvertCMSNotFoundError extends OvertCMSError {
  override readonly [ERROR_BRAND] = "OvertCMSNotFoundError";
  constructor(init: OvertCMSErrorInit) {
    super(init);
    this.name = "OvertCMSNotFoundError";
  }
}

export class OvertCMSValidationError extends OvertCMSError {
  override readonly [ERROR_BRAND] = "OvertCMSValidationError";
  constructor(init: OvertCMSErrorInit) {
    super(init);
    this.name = "OvertCMSValidationError";
  }
}

export class OvertCMSAuthError extends OvertCMSError {
  override readonly [ERROR_BRAND] = "OvertCMSAuthError";
  constructor(init: OvertCMSErrorInit) {
    super(init);
    this.name = "OvertCMSAuthError";
  }
}

export class OvertCMSConflictError extends OvertCMSError {
  override readonly [ERROR_BRAND] = "OvertCMSConflictError";
  constructor(init: OvertCMSErrorInit) {
    super(init);
    this.name = "OvertCMSConflictError";
  }
}

export class OvertCMSRateLimitError extends OvertCMSError {
  override readonly [ERROR_BRAND] = "OvertCMSRateLimitError";
  readonly retryAfterMs?: number;

  constructor(init: OvertCMSErrorInit & { retryAfterMs?: number }) {
    super(init);
    this.name = "OvertCMSRateLimitError";
    this.retryAfterMs = init.retryAfterMs;
  }
}

export function parseRetryAfterMs(headerValue: string | null, nowMs: number = Date.now()): number | undefined {
  if (!headerValue) {
    return undefined;
  }
  const trimmed = headerValue.trim();
  if (!trimmed) {
    return undefined;
  }
  if (/^\d+$/.test(trimmed)) {
    const seconds = Number.parseInt(trimmed, 10);
    if (Number.isFinite(seconds) && seconds >= 0) {
      return seconds * 1000;
    }
    return undefined;
  }
  const dateMs = Date.parse(trimmed);
  if (!Number.isNaN(dateMs)) {
    return Math.max(0, dateMs - nowMs);
  }
  return undefined;
}

function isAPIErrorPayload(value: unknown): value is APIErrorPayload {
  return (
    typeof value === "object" &&
    value !== null &&
    typeof (value as APIErrorPayload).code === "string" &&
    typeof (value as APIErrorPayload).message === "string"
  );
}

export function extractErrorPayload(body: unknown): APIErrorPayload | undefined {
  if (typeof body !== "object" || body === null) {
    return undefined;
  }
  const maybeEnvelope = body as Partial<ErrorEnvelope>;
  if (maybeEnvelope.error && isAPIErrorPayload(maybeEnvelope.error)) {
    return maybeEnvelope.error;
  }
  if (isAPIErrorPayload(body)) {
    return body;
  }
  return undefined;
}

export function createErrorFromResponse(
  status: number,
  body: unknown,
  headers: Headers,
  fallbackText?: string,
): OvertCMSError {
  const payload = extractErrorPayload(body);
  const requestId = headers.get("x-request-id") ?? undefined;
  const code = payload?.code ?? defaultErrorCodeForStatus(status);
  const message =
    payload?.message ??
    (fallbackText && fallbackText.trim() ? fallbackText.trim().slice(0, 512) : `HTTP ${status}`);
  const retryable =
    payload?.retryable ?? (status === 429 || status === 502 || status === 503 || status === 504);
  const applied = payload?.applied ?? false;
  const issues = Array.isArray(payload?.issues) ? payload.issues : [];
  const details = payload?.details;

  const init: OvertCMSErrorInit = {
    status,
    code,
    message,
    retryable,
    applied,
    issues,
    details,
    requestId,
    headers,
  };

  if (status === 404) {
    return new OvertCMSNotFoundError(init);
  }
  if (status === 400 || status === 422) {
    return new OvertCMSValidationError(init);
  }
  if (status === 401 || status === 403) {
    return new OvertCMSAuthError(init);
  }
  if (status === 409) {
    return new OvertCMSConflictError(init);
  }
  if (status === 429) {
    return new OvertCMSRateLimitError({
      ...init,
      retryAfterMs: parseRetryAfterMs(headers.get("retry-after")),
    });
  }
  return new OvertCMSError(init);
}

function defaultErrorCodeForStatus(status: number): string {
  switch (status) {
    case 400:
      return "bad_request";
    case 401:
      return "unauthorized";
    case 403:
      return "forbidden";
    case 404:
      return "not_found";
    case 409:
      return "conflict";
    case 422:
      return "validation_error";
    case 429:
      return "rate_limited";
    case 503:
      return "service_unavailable";
    default:
      return status >= 500 ? "internal_error" : "http_error";
  }
}

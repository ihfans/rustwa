/**
 * Minimal API client for the RustWa backend.
 *
 * Understands the standard envelope:
 *   success: { success: true, data, meta }
 *   failure: { success: false, error: { code, message, details, request_id } }
 *
 * Sends `Accept-Language` matching the active UI language so the backend can
 * localise `error.message`. `error.code` is stable English and is what the UI
 * should branch on.
 *
 * Unsafe requests carry the CSRF token. When the access cookie has expired the
 * client refreshes once (shared by all callers and tabs) and retries once.
 *
 * TODO: replace with a client generated from the OpenAPI spec
 * (`openapi-typescript` + `openapi-fetch`) once utoipa output exists.
 */
import { currentLanguage } from "@/i18n";
import { csrfToken, dropCsrfToken } from "./cookies";
import { isAway } from "./presence";
import { refreshMarker, refreshOnce } from "./refresh";

export type ApiMeta = Record<string, unknown>;

export interface ApiErrorPayload {
  code: string;
  message: string;
  details?: unknown;
  request_id?: string;
}

export interface ApiSuccess<T> {
  success: true;
  data: T;
  meta?: ApiMeta;
}

export interface ApiFailure {
  success: false;
  error: ApiErrorPayload;
}

export type ApiEnvelope<T> = ApiSuccess<T> | ApiFailure;

export interface ApiResult<T> {
  data: T;
  meta: ApiMeta;
  status: number;
}

/** Client-side error codes (never produced by the backend). */
export const CLIENT_ERROR_CODES = {
  network: "NETWORK_ERROR",
  invalidResponse: "INVALID_RESPONSE",
} as const;

export class ApiError extends Error {
  readonly code: string;
  readonly status: number;
  readonly details: unknown;
  readonly requestId: string | undefined;
  /** Seconds to wait before retrying, when the server said so. */
  readonly retryAfterSeconds: number | undefined;

  constructor(opts: {
    code: string;
    message: string;
    status: number;
    details?: unknown;
    requestId?: string | undefined;
    retryAfterSeconds?: number | undefined;
  }) {
    super(opts.message);
    this.name = "ApiError";
    this.code = opts.code;
    this.status = opts.status;
    this.details = opts.details;
    this.requestId = opts.requestId;
    this.retryAfterSeconds = opts.retryAfterSeconds;
  }

  get isNetworkError(): boolean {
    return this.code === CLIENT_ERROR_CODES.network;
  }
}

export const isNotFound = (error: unknown): boolean =>
  error instanceof ApiError && error.status === 404;

export interface ApiRequestOptions {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  body?: unknown;
  /** Sent as it is instead of `body`; give its `Content-Type` in `headers`. */
  file?: Blob;
  /** True for requests nobody asked for, so that they do not keep an idle sign-in alive. */
  background?: boolean;
  headers?: Record<string, string>;
  signal?: AbortSignal;
  /** False for endpoints that create a session: a 401 there is an answer, not an expiry. */
  refreshOnExpiry?: boolean;
  /** False when the caller handles a missing session itself (route guards). */
  notifySessionLost?: boolean;
}

/** Append defined, non-empty query parameters to a path. */
export function withQuery(path: string, params: Record<string, string | null | undefined>): string {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) if (value) query.set(key, value);
  const text = query.toString();
  return text ? `${path}?${text}` : path;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isErrorPayload(value: unknown): value is ApiErrorPayload {
  return isRecord(value) && typeof value.code === "string" && typeof value.message === "string";
}

function retryAfter(details: unknown, response: Response): number | undefined {
  const fromBody = isRecord(details) ? details.retry_after_seconds : undefined;
  const header = response.headers.get("Retry-After");
  const seconds = typeof fromBody === "number" ? fromBody : header ? Number(header) : Number.NaN;
  return Number.isFinite(seconds) && seconds > 0 ? Math.ceil(seconds) : undefined;
}

/** One HTTP exchange, without session refresh. */
async function sendRequest<T>(
  path: string,
  options: ApiRequestOptions = {},
): Promise<ApiResult<T>> {
  const method = options.method ?? "GET";
  const csrf = method === "GET" ? null : csrfToken();
  const headers: Record<string, string> = {
    Accept: "application/json",
    "Accept-Language": currentLanguage(),
    ...(csrf ? { "X-CSRF-Token": csrf } : {}),
    ...(options.background || isAway() ? { "X-RustWa-Background": "1" } : {}),
    ...options.headers,
  };
  const init: RequestInit = {
    method,
    headers,
    credentials: "same-origin",
  };
  if (options.signal) init.signal = options.signal;
  if (options.file) {
    init.body = options.file;
  } else if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(options.body);
  }

  let response: Response;
  try {
    response = await fetch(path, init);
  } catch (cause) {
    if (cause instanceof DOMException && cause.name === "AbortError") throw cause;
    throw new ApiError({
      code: CLIENT_ERROR_CODES.network,
      message: cause instanceof Error ? cause.message : String(cause),
      status: 0,
    });
  }

  let body: unknown = null;
  const text = await response.text();
  if (text.length > 0) {
    try {
      body = JSON.parse(text);
    } catch {
      throw new ApiError({
        code: response.ok ? CLIENT_ERROR_CODES.invalidResponse : `HTTP_${response.status}`,
        message: `Non-JSON response (HTTP ${response.status})`,
        status: response.status,
      });
    }
  }

  if (isRecord(body) && typeof body.success === "boolean") {
    if (body.success === true && response.ok) {
      return {
        data: body.data as T,
        meta: isRecord(body.meta) ? body.meta : {},
        status: response.status,
      };
    }
    if (body.success === false && isErrorPayload(body.error)) {
      throw new ApiError({
        code: body.error.code,
        message: body.error.message,
        status: response.status,
        details: body.error.details,
        requestId: body.error.request_id,
        retryAfterSeconds: retryAfter(body.error.details, response),
      });
    }
    throw new ApiError({
      code: CLIENT_ERROR_CODES.invalidResponse,
      message: "Malformed response envelope",
      status: response.status,
    });
  }

  // Endpoints outside the envelope (e.g. a bare health probe). Accept only on 2xx.
  if (response.ok) {
    return { data: body as T, meta: {}, status: response.status };
  }
  throw new ApiError({
    code: `HTTP_${response.status}`,
    message: `HTTP ${response.status}`,
    status: response.status,
  });
}

type SessionLostListener = () => void;
const sessionLostListeners = new Set<SessionLostListener>();

/** Called when a request proves the login session is over and cannot be refreshed. */
export function onSessionLost(listener: SessionLostListener): () => void {
  sessionLostListeners.add(listener);
  return () => {
    sessionLostListeners.delete(listener);
  };
}

function isSessionExpired(error: unknown): boolean {
  if (!(error instanceof ApiError)) return false;
  if (error.code === "SESSION_EXPIRED") return true;
  // The browser deletes the access cookie when it expires, so the server may see
  // no credentials at all. The CSRF cookie tells that apart from "never signed in".
  return error.code === "UNAUTHORIZED" && csrfToken() !== null;
}

function isSessionRejected(error: unknown): boolean {
  return error instanceof ApiError && (error.status === 401 || error.code === "CSRF_INVALID");
}

/** Send a request; on an expired session refresh once, then retry exactly once. */
export async function apiRequest<T>(
  path: string,
  options: ApiRequestOptions = {},
): Promise<ApiResult<T>> {
  const lost = () => {
    if (options.notifySessionLost === false) return;
    for (const listener of sessionLostListeners) listener();
  };
  const observed = refreshMarker();
  try {
    return await sendRequest<T>(path, options);
  } catch (error) {
    if (options.refreshOnExpiry === false) throw error;
    if (!isSessionExpired(error)) {
      if (error instanceof ApiError && error.code === "UNAUTHORIZED") lost();
      throw error;
    }
    try {
      await refreshOnce(observed, async () => {
        const csrf = csrfToken();
        try {
          await sendRequest("/v1/auth/refresh", { method: "POST" });
        } catch (refreshError) {
          if (isSessionRejected(refreshError)) dropCsrfToken(csrf);
          throw refreshError;
        }
      });
    } catch (refreshError) {
      // An unreachable or overloaded server does not mean the session is gone.
      if (!isSessionRejected(refreshError)) throw refreshError;
      lost();
      throw error;
    }
  }
  try {
    return await sendRequest<T>(path, options);
  } catch (error) {
    if (
      error instanceof ApiError &&
      (error.code === "SESSION_EXPIRED" || error.code === "UNAUTHORIZED")
    ) {
      lost();
    }
    throw error;
  }
}

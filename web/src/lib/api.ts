/**
 * Minimal API client for the RUSTWA backend.
 *
 * Understands the standard envelope:
 *   success: { success: true, data, meta }
 *   failure: { success: false, error: { code, message, details, request_id } }
 *
 * Sends `Accept-Language` matching the active UI language so the backend can
 * localise `error.message`. `error.code` is stable English and is what the UI
 * should branch on.
 *
 * TODO(Fase 2+): replace with a client generated from the OpenAPI spec
 * (`openapi-typescript` + `openapi-fetch`) once utoipa output exists.
 */
import { currentLanguage } from "@/i18n";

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

  constructor(opts: {
    code: string;
    message: string;
    status: number;
    details?: unknown;
    requestId?: string | undefined;
  }) {
    super(opts.message);
    this.name = "ApiError";
    this.code = opts.code;
    this.status = opts.status;
    this.details = opts.details;
    this.requestId = opts.requestId;
  }

  get isNetworkError(): boolean {
    return this.code === CLIENT_ERROR_CODES.network;
  }
}

export interface ApiRequestOptions {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  body?: unknown;
  headers?: Record<string, string>;
  signal?: AbortSignal;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isErrorPayload(value: unknown): value is ApiErrorPayload {
  return isRecord(value) && typeof value.code === "string" && typeof value.message === "string";
}

export async function apiRequest<T>(
  path: string,
  options: ApiRequestOptions = {},
): Promise<ApiResult<T>> {
  const headers: Record<string, string> = {
    Accept: "application/json",
    "Accept-Language": currentLanguage(),
    ...options.headers,
  };
  const init: RequestInit = {
    method: options.method ?? "GET",
    headers,
    credentials: "same-origin",
  };
  if (options.signal) init.signal = options.signal;
  if (options.body !== undefined) {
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

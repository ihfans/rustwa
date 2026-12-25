import { ApiError, apiRequest, withQuery } from "./api";
import { fetchPage, type Page } from "./paging";

export interface ReportedError {
  code: string;
  reason: string | null;
}

export interface SessionState {
  status: string;
  /** What was asked for; the status follows. */
  desired_state: "running" | "stopped";
  /** Whether it can connect without pairing again. */
  paired: boolean;
  last_error: ReportedError | null;
  retry_count: number;
  next_retry_at: string | null;
  last_connected_at: string | null;
  last_disconnected_at: string | null;
}

/** A WhatsApp session (not a sign-in session). */
export interface WaSession extends SessionState {
  id: string;
  name: string;
  provider_type: string;
  /** Nothing is really sent or received. */
  simulated: boolean;
  phone_number: string | null;
  created_at: string;
  updated_at: string;
}

export interface ProviderInfo {
  provider_type: string;
  simulated: boolean;
  capabilities: string[];
}

export interface SessionStatusReport extends SessionState {
  /** Empty when the provider is not installed on this server. */
  capabilities: string[];
}

export interface PairingState {
  status: string;
  pairing: { kind: "qr" | "code"; payload: string; expires_at: string } | null;
}

export interface Message {
  id: string;
  session_id: string;
  to: string | null;
  status: string;
  error: ReportedError | null;
  attempt_count: number;
  next_attempt_at: string | null;
  updated_at: string;
}

const sessionPath = (id: string) => `/v1/sessions/${encodeURIComponent(id)}`;
const get = async <T>(path: string, signal?: AbortSignal) =>
  (await apiRequest<T>(path, signal ? { signal } : {})).data;
const post = async <T>(path: string, body?: unknown) =>
  (await apiRequest<T>(path, { method: "POST", ...(body === undefined ? {} : { body }) })).data;

/** The answer will not change by asking again. */
export const isAccessGone = (error: unknown): boolean =>
  error instanceof ApiError && [401, 403, 404].includes(error.status);

export const fetchProviders = (signal?: AbortSignal) =>
  get<ProviderInfo[]>("/v1/providers", signal);

/** Delay until the next poll: none when access is gone, longer when the server asks for it. */
export function pollDelay(error: unknown, interval: number | false): number | false {
  if (interval === false || isAccessGone(error)) return false;
  const wait = error instanceof ApiError ? (error.retryAfterSeconds ?? 0) : 0;
  return Math.max(interval, wait * 1_000);
}

export function fetchSessions(
  cursor: string | null,
  signal?: AbortSignal,
): Promise<Page<WaSession>> {
  return fetchPage(withQuery("/v1/sessions", { cursor }), signal);
}

export const fetchSession = (id: string, signal?: AbortSignal) =>
  get<WaSession>(sessionPath(id), signal);

export const fetchSessionStatus = (id: string, signal?: AbortSignal) =>
  get<SessionStatusReport>(`${sessionPath(id)}/status`, signal);

/** Links a phone to the session: keep it out of logs and long-lived caches. */
export const fetchPairing = (id: string, signal?: AbortSignal) =>
  get<PairingState>(`${sessionPath(id)}/qr`, signal);

export const createSession = (input: { name: string; provider_type: string }) =>
  post<WaSession>("/v1/sessions", input);

export async function renameSession(id: string, name: string): Promise<WaSession> {
  const res = await apiRequest<WaSession>(sessionPath(id), { method: "PATCH", body: { name } });
  return res.data;
}

export async function deleteSession(id: string): Promise<void> {
  await apiRequest(sessionPath(id), { method: "DELETE" });
}

export const connectSession = (id: string) => post<WaSession>(`${sessionPath(id)}/connect`);
export const restartSession = (id: string) => post<WaSession>(`${sessionPath(id)}/restart`);
export const disconnectSession = (id: string, logout: boolean) =>
  post<WaSession>(`${sessionPath(id)}/disconnect`, { logout });

/** The code itself is read with `fetchPairing`, in one place. */
export async function requestPairingCode(id: string, phoneNumber: string): Promise<void> {
  await post(`${sessionPath(id)}/pairing-code`, { phone_number: phoneNumber });
}

export type MessageContent =
  | { type: "text"; body: string }
  | { type: "media"; media_id: string; caption: string | null; send_as: null };

export async function sendMessage(
  sessionId: string,
  input: { to: string; content: MessageContent },
  idempotencyKey: string,
): Promise<Message> {
  const res = await apiRequest<Message>(`${sessionPath(sessionId)}/messages`, {
    method: "POST",
    headers: { "Idempotency-Key": idempotencyKey },
    body: input,
  });
  return res.data;
}

export const fetchMessage = (id: string, signal?: AbortSignal) =>
  get<Message>(`/v1/messages/${encodeURIComponent(id)}`, signal);

/** Accepts common ways to write a number and returns E.164, or null. */
export function normalizePhone(raw: string): string | null {
  const phone = raw.replace(/[\s().-]/g, "");
  return /^\+[1-9]\d{6,14}$/.test(phone) ? phone : null;
}

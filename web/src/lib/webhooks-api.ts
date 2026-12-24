import { apiRequest, withQuery } from "./api";
import { fetchPage, type Page } from "./paging";

export interface Webhook {
  id: string;
  url: string;
  description: string | null;
  /** Event names, or `["*"]` for all. */
  events: string[];
  enabled: boolean;
  disabled_reason: "user" | "failing" | null;
  failing_since: string | null;
  secret_hint: string;
  previous_secret_expires_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface WebhookWithSecret {
  webhook: Webhook;
  secret: string;
}

export interface Delivery {
  id: string;
  webhook_id: string;
  event_id: string;
  event_type: string;
  status: string;
  attempt_count: number;
  response_code: number | null;
  latency_ms: number | null;
  error: string | null;
  next_attempt_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface WebhookInput {
  url: string;
  description: string;
  events: string[];
}

export const ALL_EVENTS = "*";
export const DELIVERY_STATUSES = ["PENDING", "DELIVERED", "FAILED"] as const;

/** These subscriptions carry message contents, so they also need `message.read`. */
export const includesMessages = (event: string) =>
  event === ALL_EVENTS || event.startsWith("message.");

const webhookPath = (id: string) => `/v1/webhooks/${encodeURIComponent(id)}`;

export function fetchWebhooks(cursor: string | null, signal?: AbortSignal): Promise<Page<Webhook>> {
  return fetchPage(withQuery("/v1/webhooks", { cursor }), signal);
}

export async function fetchWebhook(id: string, signal?: AbortSignal): Promise<Webhook> {
  return (await apiRequest<Webhook>(webhookPath(id), signal ? { signal } : {})).data;
}

export async function fetchWebhookEventTypes(signal?: AbortSignal): Promise<string[]> {
  const options = signal ? { signal } : {};
  const res = await apiRequest<{ event_types: string[] }>("/v1/webhooks/event-types", options);
  return res.data.event_types;
}

export async function createWebhook(input: WebhookInput): Promise<WebhookWithSecret> {
  const { description, ...rest } = input;
  const res = await apiRequest<WebhookWithSecret>("/v1/webhooks", {
    method: "POST",
    body: { ...rest, ...(description ? { description } : {}) },
  });
  return res.data;
}

export async function updateWebhook(
  id: string,
  changes: Partial<WebhookInput & { enabled: boolean }>,
): Promise<Webhook> {
  return (await apiRequest<Webhook>(webhookPath(id), { method: "PATCH", body: changes })).data;
}

export async function deleteWebhook(id: string): Promise<void> {
  await apiRequest(webhookPath(id), { method: "DELETE" });
}

export async function rotateWebhookSecret(
  id: string,
  overlapSeconds: number,
): Promise<WebhookWithSecret> {
  const res = await apiRequest<WebhookWithSecret>(`${webhookPath(id)}/rotate-secret`, {
    method: "POST",
    body: { overlap_seconds: overlapSeconds },
  });
  return res.data;
}

export async function testWebhook(id: string): Promise<Delivery> {
  return (await apiRequest<Delivery>(`${webhookPath(id)}/test`, { method: "POST" })).data;
}

export function fetchDeliveries(
  id: string,
  status: string,
  cursor: string | null,
  signal?: AbortSignal,
): Promise<Page<Delivery>> {
  return fetchPage(withQuery(`${webhookPath(id)}/deliveries`, { status, cursor }), signal);
}

export async function retryDelivery(id: string, deliveryId: string): Promise<void> {
  await apiRequest(`${webhookPath(id)}/deliveries/${encodeURIComponent(deliveryId)}/retry`, {
    method: "POST",
  });
}

import { useQuery } from "@tanstack/react-query";
import { apiRequest, withQuery } from "./api";
import { fetchPage, type Page } from "./paging";
import { pollDelay } from "./sessions-api";
import { tenantKeys } from "./tenant-api";
import { usePageVisible } from "./use-page-visible";

export interface AppNotification {
  id: string;
  type: string;
  severity: "info" | "warning" | "critical";
  session_id: string | null;
  webhook_id: string | null;
  /** Name of the session, or host of the webhook address. */
  subject: string;
  reason: string | null;
  created_at: string;
  read: boolean;
}

export type ChannelType = "email" | "telegram";
export type ChannelConfig = { address: string } | { bot_token: string; chat_id: string };

export interface NotificationChannel {
  id: string;
  name: string;
  type: ChannelType;
  enabled: boolean;
  events: string[];
  /** Masked by the server. */
  destination: string;
  last_error: string | null;
  last_success_at: string | null;
  last_failure_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface ChannelTest {
  /** For email: handed over to the mail server, not yet in the mailbox. */
  delivered: boolean;
  error: string | null;
}

export const NOTIFICATION_EVENTS = [
  "session.disconnected",
  "session.action_required",
  "session.recovered",
  "webhook.disabled",
] as const;
export const MAX_CHANNELS = 20;
/** How often the unread count and an open list are loaded again. */
export const NOTIFICATION_POLL_MS = 60_000;

const channelPath = (id: string) => `/v1/notification-channels/${encodeURIComponent(id)}`;

export function fetchNotifications(
  cursor: string | null,
  signal?: AbortSignal,
): Promise<Page<AppNotification>> {
  return fetchPage(withQuery("/v1/notifications", { cursor }), signal);
}

async function fetchUnreadCount(signal: AbortSignal): Promise<number> {
  const { meta } = await apiRequest<AppNotification[]>("/v1/notifications?limit=1", {
    signal,
    background: true,
  });
  return typeof meta.unread_count === "number" ? meta.unread_count : 0;
}

/** Unread notifications of the signed-in person; not loaded while the tab is hidden. */
export function useUnreadCount(tenantId: string): number {
  const visible = usePageVisible();
  const query = useQuery({
    queryKey: tenantKeys.unreadCount(tenantId),
    queryFn: ({ signal }) => fetchUnreadCount(signal),
    enabled: visible,
    refetchInterval: ({ state }) => pollDelay(state.error, NOTIFICATION_POLL_MS),
  });
  return query.data ?? 0;
}

/** Marks this notification and all older ones as read; returns how many are still unread. */
export async function markNotificationsRead(upTo: string): Promise<number> {
  const res = await apiRequest<{ unread_count: number }>("/v1/notifications/read", {
    method: "POST",
    body: { up_to: upTo },
  });
  return res.data.unread_count;
}

/** The server does not page this list. */
export function fetchChannels(
  _cursor: string | null,
  signal?: AbortSignal,
): Promise<Page<NotificationChannel>> {
  return fetchPage("/v1/notification-channels", signal);
}

export async function createChannel(input: {
  name: string;
  type: ChannelType;
  config: ChannelConfig;
  events: string[];
}): Promise<void> {
  await apiRequest("/v1/notification-channels", { method: "POST", body: input });
}

export async function updateChannel(
  id: string,
  changes: { name?: string; enabled?: boolean; events?: string[]; config?: ChannelConfig },
): Promise<void> {
  await apiRequest(channelPath(id), { method: "PATCH", body: changes });
}

export async function deleteChannel(id: string): Promise<void> {
  await apiRequest(channelPath(id), { method: "DELETE" });
}

export async function testChannel(id: string): Promise<ChannelTest> {
  return (await apiRequest<ChannelTest>(`${channelPath(id)}/test`, { method: "POST" })).data;
}

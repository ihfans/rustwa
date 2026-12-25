import { apiRequest, withQuery } from "./api";
import { fetchPage, type Page } from "./paging";

export interface Member {
  id: string;
  email: string;
  name: string;
  role: string;
  status: string;
  last_login_at: string | null;
  created_at: string;
}

export interface Invitation {
  id: string;
  email: string;
  role: string;
  /** Null when the sender left; the link works again after a resend. */
  invited_by: string | null;
  created_at: string;
  expires_at: string;
}

export interface SentInvitation {
  invitation: Invitation;
  /** Only without a mail server: the link to hand over, shown once. */
  accept_url: string | null;
}

export interface ApiKey {
  id: string;
  name: string;
  key_prefix: string;
  permissions: string[];
  allowed_ips: string[] | null;
  expires_at: string | null;
  last_used_at: string | null;
  revoked_at: string | null;
  created_at: string;
  /** Null when the creator's account no longer exists. */
  created_by: { id: string; name: string } | null;
}

export interface MemberRemoval {
  /** Unrevoked, unexpired keys the removed person created; they keep working. */
  active_api_keys: number;
}

export interface ApiKeyWithSecret {
  api_key: ApiKey;
  secret: string;
}

export interface CreateApiKeyInput {
  name: string;
  permissions: string[];
  allowed_ips?: string[];
  expires_at?: string;
}

export interface SecuritySettings {
  require_2fa: boolean;
  idle_timeout_minutes: number | null;
  max_session_hours: number | null;
  ip_allowlist: string[];
}

export interface AuditEntry {
  id: string;
  actor_type: string;
  actor_id: string | null;
  action: string;
  resource_type: string | null;
  resource_id: string | null;
  ip: string | null;
  metadata: unknown;
  created_at: string;
}

/** Keys include the tenant so data never carries over when the tenant changes. */
export const tenantKeys = {
  all: (tenantId: string) => ["tenant", tenantId] as const,
  users: (tenantId: string) => ["tenant", tenantId, "users"] as const,
  invitations: (tenantId: string) => ["tenant", tenantId, "invitations"] as const,
  apiKeys: (tenantId: string) => ["tenant", tenantId, "api-keys"] as const,
  audit: (tenantId: string) => ["tenant", tenantId, "audit"] as const,
  security: (tenantId: string) => ["tenant", tenantId, "security"] as const,
  providers: (tenantId: string) => ["tenant", tenantId, "providers"] as const,
  sessions: (tenantId: string) => ["tenant", tenantId, "sessions"] as const,
  sessionList: (tenantId: string) => ["tenant", tenantId, "sessions", "list"] as const,
  session: (tenantId: string, id: string) => ["tenant", tenantId, "sessions", id] as const,
  message: (tenantId: string, id: string) => ["tenant", tenantId, "messages", id] as const,
  webhooks: (tenantId: string) => ["tenant", tenantId, "webhooks"] as const,
  webhookList: (tenantId: string) => ["tenant", tenantId, "webhooks", "list"] as const,
  webhookEventTypes: (tenantId: string) => ["tenant", tenantId, "webhook-event-types"] as const,
  webhook: (tenantId: string, id: string) => ["tenant", tenantId, "webhooks", id] as const,
  notifications: (tenantId: string) => ["tenant", tenantId, "notifications"] as const,
  unreadCount: (tenantId: string) => ["tenant", tenantId, "notifications-unread"] as const,
  notificationChannels: (tenantId: string) =>
    ["tenant", tenantId, "notification-channels"] as const,
};

export function fetchMembers(cursor: string | null, signal?: AbortSignal): Promise<Page<Member>> {
  return fetchPage(withQuery("/v1/users", { cursor }), signal);
}

export async function updateMemberRole(userId: string, role: string): Promise<void> {
  await apiRequest(`/v1/users/${encodeURIComponent(userId)}`, { method: "PATCH", body: { role } });
}

export async function removeMember(userId: string): Promise<MemberRemoval> {
  const res = await apiRequest<MemberRemoval>(`/v1/users/${encodeURIComponent(userId)}`, {
    method: "DELETE",
  });
  return res.data;
}

export function fetchInvitations(
  cursor: string | null,
  signal?: AbortSignal,
): Promise<Page<Invitation>> {
  return fetchPage(withQuery("/v1/users/invitations", { cursor }), signal);
}

export async function inviteMember(input: {
  email: string;
  role: string;
}): Promise<SentInvitation> {
  const res = await apiRequest<SentInvitation>("/v1/users/invite", { method: "POST", body: input });
  return res.data;
}

export async function resendInvitation(id: string): Promise<SentInvitation> {
  const res = await apiRequest<SentInvitation>(
    `/v1/users/invitations/${encodeURIComponent(id)}/resend`,
    { method: "POST" },
  );
  return res.data;
}

export async function revokeInvitation(id: string): Promise<void> {
  await apiRequest(`/v1/users/invitations/${encodeURIComponent(id)}`, { method: "DELETE" });
}

export function fetchApiKeys(cursor: string | null, signal?: AbortSignal): Promise<Page<ApiKey>> {
  return fetchPage(withQuery("/v1/api-keys", { cursor }), signal);
}

export async function createApiKey(input: CreateApiKeyInput): Promise<ApiKeyWithSecret> {
  const res = await apiRequest<ApiKeyWithSecret>("/v1/api-keys", { method: "POST", body: input });
  return res.data;
}

export async function rotateApiKey(id: string): Promise<ApiKeyWithSecret> {
  const res = await apiRequest<ApiKeyWithSecret>(`/v1/api-keys/${encodeURIComponent(id)}/rotate`, {
    method: "POST",
  });
  return res.data;
}

export async function revokeApiKey(id: string): Promise<void> {
  await apiRequest(`/v1/api-keys/${encodeURIComponent(id)}`, { method: "DELETE" });
}

export function fetchAuditLogs(
  cursor: string | null,
  signal?: AbortSignal,
): Promise<Page<AuditEntry>> {
  return fetchPage(withQuery("/v1/audit-logs", { cursor }), signal);
}

export async function fetchSecuritySettings(signal?: AbortSignal): Promise<SecuritySettings> {
  const options = signal ? { signal } : {};
  return (await apiRequest<SecuritySettings>("/v1/security/settings", options)).data;
}

export async function updateSecuritySettings(input: SecuritySettings): Promise<SecuritySettings> {
  const res = await apiRequest<SecuritySettings>("/v1/security/settings", {
    method: "PATCH",
    body: input,
  });
  return res.data;
}

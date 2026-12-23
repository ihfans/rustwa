import { apiRequest, withQuery } from "./api";
import { fetchPage, type Page } from "./paging";

export const TENANT_ROLES = [
  "owner",
  "admin",
  "developer",
  "marketer",
  "agent",
  "approver",
  "viewer",
] as const;

export interface Me {
  user: { id: string; email: string; name: string; locale: string; timezone: string };
  tenant: { id: string; name: string; slug: string; status: string; role: string } | null;
  tenants: { id: string; name: string; slug: string; role: string }[];
  platform_roles: string[];
  permissions: string[];
  session: { id: string; expires_at: string; step_up_expires_at: string | null };
}

export interface LoginSession {
  id: string;
  current: boolean;
  device: string | null;
  ip: string | null;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
}

export interface SetupAdminInput {
  setup_session_token: string;
  email: string;
  name: string;
  password: string;
  tenant_name: string;
  locale?: string;
  timezone?: string;
}

export async function setupAdmin(input: SetupAdminInput): Promise<Me> {
  const res = await apiRequest<Me>("/v1/setup/admin", {
    method: "POST",
    body: input,
    refreshOnExpiry: false,
  });
  return res.data;
}

export async function login(input: { email: string; password: string }): Promise<Me> {
  const res = await apiRequest<Me>("/v1/auth/login", {
    method: "POST",
    body: input,
    refreshOnExpiry: false,
  });
  return res.data;
}

export async function logout(): Promise<void> {
  await apiRequest("/v1/auth/logout", { method: "POST", notifySessionLost: false });
}

export async function fetchMe(
  options: { signal?: AbortSignal; notifySessionLost?: boolean } = {},
): Promise<Me> {
  return (await apiRequest<Me>("/v1/auth/me", options)).data;
}

export async function stepUp(password: string): Promise<{ step_up_expires_at: string }> {
  const res = await apiRequest<{ step_up_expires_at: string }>("/v1/auth/step-up", {
    method: "POST",
    body: { password },
  });
  return res.data;
}

export async function changePassword(input: {
  current_password: string;
  new_password: string;
}): Promise<void> {
  await apiRequest("/v1/auth/password", { method: "POST", body: input });
}

export async function switchTenant(tenantId: string): Promise<Me> {
  const res = await apiRequest<Me>("/v1/auth/tenant", {
    method: "POST",
    body: { tenant_id: tenantId },
  });
  return res.data;
}

export function fetchLoginSessions(
  cursor: string | null,
  signal?: AbortSignal,
): Promise<Page<LoginSession>> {
  return fetchPage(withQuery("/v1/auth/sessions", { cursor }), signal);
}

export async function revokeLoginSession(id: string): Promise<void> {
  await apiRequest(`/v1/auth/sessions/${encodeURIComponent(id)}`, { method: "DELETE" });
}

export async function revokeOtherLoginSessions(): Promise<{ revoked: number }> {
  const res = await apiRequest<{ revoked: number }>("/v1/auth/sessions/revoke-all", {
    method: "POST",
  });
  return res.data;
}

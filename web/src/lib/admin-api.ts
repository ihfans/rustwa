import { apiRequest, withQuery } from "./api";
import { fetchPage, type Page } from "./paging";
import type { AuditEntry } from "./tenant-api";

export interface Tenant {
  id: string;
  name: string;
  slug: string;
  status: string;
  country: string | null;
  default_timezone: string;
  default_locale: string;
  created_at: string;
  member_count: number;
}

/** A null limit means unlimited. */
export interface Quota {
  key: string;
  plan_limit: number | null;
  overridden: boolean;
  override_limit: number | null;
  effective_limit: number | null;
  used: number;
}

export interface TenantQuotas {
  plan: { code: string; name: string };
  quotas: Quota[];
}

export interface QuotaChange {
  /** New overrides; null means unlimited. */
  set: Record<string, number | null>;
  /** Quotas that go back to the plan. */
  reset: string[];
  reason: string;
}

export interface PlatformUser {
  id: string;
  email: string;
  name: string;
  status: string;
  platform_role: string | null;
  two_factor_enabled: boolean;
  tenant_count: number;
  last_login_at: string | null;
  created_at: string;
}

export const USER_STATUSES = ["active", "disabled"] as const;
export const USER_QUERY_MAX = 200;

export interface UserFilter {
  query?: string;
  status?: string;
}

/** The scope of the platform's own audit entries; tenants use their ID. */
export const PLATFORM_SCOPE = "platform";

export const AUDIT_ACTION_MAX = 128;

export interface AuditFilter {
  scope?: string;
  action?: string;
}

/** `tenant_id` is null for entries of the platform itself. */
export type PlatformAuditEntry = AuditEntry & {
  tenant_id: string | null;
  /** Free text typed by a person. */
  reason: string | null;
};

export interface AuditVerification {
  scope: string;
  valid: boolean;
  entries_checked: number;
  /** Entries without a hash; nothing vouches for them. */
  unchained_entries: number;
  checkpoints_checked: number;
  /** Signed with a key this server does not have. */
  checkpoints_unchecked: number;
  problem: { kind: string; seq: number | null } | null;
  verified_at: string;
}

export const adminKeys = {
  tenants: ["admin", "tenants"] as const,
  tenantList: (status: string) => ["admin", "tenants", status] as const,
  tenantSuggestions: ["admin", "tenants", "list", "suggestions"] as const,
  tenant: (id: string) => ["admin", "tenants", "detail", id] as const,
  quotas: (id: string) => ["admin", "tenants", "detail", id, "quotas"] as const,
  users: (filter: UserFilter) =>
    ["admin", "users", filter.query ?? "", filter.status ?? ""] as const,
  audit: (filter: AuditFilter) =>
    ["admin", "audit", filter.scope ?? "", filter.action ?? ""] as const,
};

export function fetchTenants(
  status: string,
  cursor: string | null,
  signal?: AbortSignal,
): Promise<Page<Tenant>> {
  return fetchPage(withQuery("/admin/v1/tenants", { status, cursor }), signal);
}

export async function fetchTenant(id: string, signal?: AbortSignal): Promise<Tenant> {
  const res = await apiRequest<Tenant>(
    `/admin/v1/tenants/${encodeURIComponent(id)}`,
    signal ? { signal } : {},
  );
  return res.data;
}

export async function suspendTenant(id: string, reason: string): Promise<void> {
  await apiRequest(`/admin/v1/tenants/${encodeURIComponent(id)}/suspend`, {
    method: "POST",
    body: { reason },
  });
}

export async function reactivateTenant(id: string): Promise<void> {
  await apiRequest(`/admin/v1/tenants/${encodeURIComponent(id)}/reactivate`, { method: "POST" });
}

/** The newest tenants, to suggest while choosing one. */
export async function fetchTenantSuggestions(signal?: AbortSignal): Promise<Tenant[]> {
  return (await fetchPage<Tenant>(withQuery("/admin/v1/tenants", { limit: "100" }), signal)).items;
}

export async function fetchQuotas(tenantId: string, signal?: AbortSignal): Promise<TenantQuotas> {
  const res = await apiRequest<TenantQuotas>(
    `/admin/v1/tenants/${encodeURIComponent(tenantId)}/quotas`,
    signal ? { signal } : {},
  );
  return res.data;
}

export async function updateQuotas(tenantId: string, change: QuotaChange): Promise<TenantQuotas> {
  const res = await apiRequest<TenantQuotas>(
    `/admin/v1/tenants/${encodeURIComponent(tenantId)}/quotas`,
    { method: "PATCH", body: change },
  );
  return res.data;
}

export function fetchPlatformUsers(
  { query, status }: UserFilter,
  cursor: string | null,
  signal?: AbortSignal,
): Promise<Page<PlatformUser>> {
  return fetchPage(withQuery("/admin/v1/users", { query, status, cursor }), signal);
}

export function fetchPlatformAuditLogs(
  { scope, action }: AuditFilter,
  cursor: string | null,
  signal?: AbortSignal,
): Promise<Page<PlatformAuditEntry>> {
  return fetchPage(withQuery("/admin/v1/audit-logs", { scope, action, cursor }), signal);
}

export async function verifyAuditLog(scope: string): Promise<AuditVerification> {
  const res = await apiRequest<AuditVerification>("/admin/v1/audit-logs/verify", {
    method: "POST",
    body: { scope },
  });
  return res.data;
}

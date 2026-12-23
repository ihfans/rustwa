import { apiRequest, withQuery } from "./api";
import { fetchPage, type Page } from "./paging";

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

export const adminKeys = {
  tenants: ["admin", "tenants"] as const,
  tenantList: (status: string) => ["admin", "tenants", status] as const,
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

import {
  AUDIT_ACTION_MAX,
  type AuditFilter,
  PLATFORM_SCOPE,
  USER_QUERY_MAX,
  USER_STATUSES,
  type UserFilter,
} from "./admin-api";

/** The router reads `?query=123` as a number, so accept those as text too. */
function text(value: unknown): string {
  return typeof value === "string" || typeof value === "number" || typeof value === "boolean"
    ? String(value).trim()
    : "";
}

export function validateUserSearch(search: Record<string, unknown>): UserFilter {
  const query = text(search.query).slice(0, USER_QUERY_MAX);
  const status = USER_STATUSES.find((value) => value === search.status);
  return { ...(query ? { query } : {}), ...(status ? { status } : {}) };
}

/** "One tenant" is selected, but which one is not entered yet. */
export const TENANT_SCOPE_PENDING = "tenant";

const TENANT_ID = /^ten_[0-9a-z]{26}$/i;
export const isTenantId = (value: string) => TENANT_ID.test(value);

export function validateAuditSearch(search: Record<string, unknown>): AuditFilter {
  const scope = text(search.scope);
  const action = text(search.action).slice(0, AUDIT_ACTION_MAX);
  // An unreadable scope must not quietly turn into "everything".
  const known = scope === PLATFORM_SCOPE || isTenantId(scope) ? scope : TENANT_SCOPE_PENDING;
  return { ...(scope ? { scope: known } : {}), ...(action ? { action } : {}) };
}

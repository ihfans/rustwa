import type { TFunction } from "i18next";
import { ApiError } from "./api";

/** Translate a server-defined value, falling back to the raw value when unknown. */
function known(t: TFunction, group: string, value: string): string {
  return t(`${group}.${value}` as never, { defaultValue: value }) as string;
}

export const roleLabel = (t: TFunction, role: string) => known(t, "roles", role);
export const statusLabel = (t: TFunction, status: string) => known(t, "statuses", status);
export const platformRoleLabel = (t: TFunction, role: string) => known(t, "platformRoles", role);
export const auditProblemLabel = (t: TFunction, kind: string) =>
  known(t, "adminAudit.problems", kind);
/** A quota this version does not know yet still reads as words: `max_sessions` is "max sessions". */
export const quotaLabel = (t: TFunction, key: string) =>
  t(`quotas.keys.${key}` as never, { defaultValue: key.replaceAll("_", " ") }) as string;
/** Quotas in bytes are shown in larger units. */
export const isByteQuota = (key: string) => key.endsWith("_bytes");
export const permissionLabel = (t: TFunction, permission: string) =>
  known(t, "permissions", permission);

export const sessionStatusLabel = (t: TFunction, status: string) =>
  known(t, "waSessions.statuses", status);
export const providerLabel = (t: TFunction, provider: string) =>
  known(t, "waSessions.providers", provider);
/** Error codes that sessions, messages and webhook deliveries report about themselves. */
export const reportedErrorLabel = (t: TFunction, code: string) => known(t, "reportedErrors", code);

export const notificationEventLabel = (t: TFunction, event: string) =>
  known(t, "notifications.events", event);

/** Explanation for a WEAK_PASSWORD error; null for every other error. */
export function weakPasswordMessage(t: TFunction, error: unknown): string | null {
  if (!(error instanceof ApiError) || error.code !== "WEAK_PASSWORD") return null;
  const reason = (error.details as { reason?: unknown } | null | undefined)?.reason;
  if (reason === "too_short") return t("password.tooShort");
  if (reason === "too_long") return t("password.tooLong");
  if (reason === "common") return t("password.common");
  return error.message;
}

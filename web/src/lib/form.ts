import type { TFunction } from "i18next";

/**
 * Zod schemas carry i18n keys as their messages; translate at render time so
 * the message follows the active language.
 */
export function translateFieldError(t: TFunction, message: string | undefined): string | undefined {
  if (!message) return undefined;
  return t(message as never) as string;
}

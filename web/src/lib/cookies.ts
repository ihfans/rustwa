export const CSRF_COOKIE = "rw_csrf";

export function readCookie(name: string): string | null {
  if (typeof document === "undefined") return null;
  for (const part of document.cookie.split(";")) {
    const separator = part.indexOf("=");
    if (separator < 0 || part.slice(0, separator).trim() !== name) continue;
    const raw = part.slice(separator + 1).trim();
    try {
      return decodeURIComponent(raw);
    } catch {
      return raw;
    }
  }
  return null;
}

/**
 * The CSRF cookie is the only session cookie scripts can read, so its presence
 * is a hint (never proof) that this browser has a login session.
 */
export function csrfToken(): string | null {
  return readCookie(CSRF_COOKIE) || null;
}

/** Forget a dead session's CSRF cookie, unless another tab already replaced it. */
export function dropCsrfToken(expected: string | null): void {
  if (expected === null || csrfToken() !== expected) return;
  // biome-ignore lint/suspicious/noDocumentCookie: the Cookie Store API is not available on plain HTTP
  document.cookie = `${CSRF_COOKIE}=; Max-Age=0; Path=/; SameSite=Lax`;
}

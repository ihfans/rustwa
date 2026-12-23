/**
 * Accept only a path on this origin as a post-login target. Returns null for
 * anything else (absolute URLs, protocol-relative URLs, scripts, backslash or
 * control-character tricks) and for the sign-in pages themselves.
 */
export function safeRedirectPath(value: unknown): string | null {
  if (typeof value !== "string" || !value.startsWith("/")) return null;
  for (const char of value) {
    const code = char.charCodeAt(0);
    if (char === "\\" || code < 0x20 || code === 0x7f) return null;
  }
  let url: URL;
  try {
    url = new URL(value, window.location.origin);
  } catch {
    return null;
  }
  if (url.origin !== window.location.origin) return null;
  // "/.//host" normalises to "//host", which a browser would treat as another site.
  if (url.pathname.startsWith("//")) return null;
  if (/^\/(login|setup)(\/|$)/.test(url.pathname)) return null;
  return url.pathname + url.search + url.hash;
}

export interface LoginSearch {
  redirect?: string;
  reason?: "expired";
}

export function validateLoginSearch(search: Record<string, unknown>): LoginSearch {
  const redirect = safeRedirectPath(search.redirect);
  return {
    ...(redirect ? { redirect } : {}),
    ...(search.reason === "expired" ? { reason: "expired" as const } : {}),
  };
}

/** Search parameters that bring the user back to `href` after signing in. */
export function loginSearchFor(href: string, reason?: "expired"): LoginSearch {
  const redirect = safeRedirectPath(href);
  return {
    ...(redirect && redirect !== "/" ? { redirect } : {}),
    ...(reason ? { reason } : {}),
  };
}

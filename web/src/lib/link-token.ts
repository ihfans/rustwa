import { redirect } from "@tanstack/react-router";

type LinkPage = "/invite" | "/reset-password";

/** In memory only: after a reload the person opens the link from the email again. */
const tokens = new Map<LinkPage, string>();

/**
 * Emailed links carry their token in the URL fragment, which browsers do not
 * send to servers. Take it out of the address bar and history right away.
 */
export function captureLinkToken(page: LinkPage, hash: string): void {
  const token = new URLSearchParams(hash.replace(/^#/, "")).get("token");
  if (!token) return;
  tokens.set(page, token);
  throw redirect({ to: page, replace: true });
}

export const linkToken = (page: LinkPage): string | null => tokens.get(page) ?? null;

export function dropLinkToken(page: LinkPage): void {
  tokens.delete(page);
}

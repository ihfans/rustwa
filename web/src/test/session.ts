import type { Me } from "@/lib/auth";
import { jsonResponse } from "./fetch";

export function setCsrfCookie(value: string): void {
  // biome-ignore lint/suspicious/noDocumentCookie: jsdom has no Cookie Store API
  document.cookie = `rw_csrf=${value}; Path=/`;
}

export function makeMe(overrides: Partial<Me> = {}): Me {
  return {
    user: {
      id: "usr_1",
      email: "owner@example.com",
      name: "Olive Owner",
      locale: "en",
      timezone: "UTC",
    },
    tenant: { id: "ten_1", name: "Acme", slug: "acme", status: "active", role: "owner" },
    tenants: [{ id: "ten_1", name: "Acme", slug: "acme", role: "owner" }],
    platform_roles: [],
    permissions: ["message.send", "contact.read", "user.manage", "api_key.manage", "audit.read"],
    session: { id: "lgn_1", expires_at: "2027-01-01T00:00:00Z", step_up_expires_at: null },
    ...overrides,
  };
}

export const ok = (data: unknown, meta: unknown = {}, status = 200) =>
  jsonResponse({ success: true, data, meta }, status);

export const fail = (status: number, code: string, details: unknown = {}) =>
  jsonResponse(
    {
      success: false,
      error: { code, message: `server says ${code}`, details, request_id: "req_1" },
    },
    status,
  );

/** Header sent with the n-th call of a fetch mock. */
export function sentHeader(init: RequestInit | undefined, name: string): string | undefined {
  return (init?.headers as Record<string, string> | undefined)?.[name];
}

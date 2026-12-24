import { apiRequest } from "./api";
import type { Me } from "./auth";

export interface InvitationInfo {
  tenant_name: string;
  invited_by: string;
  email: string;
  role: string;
  account_exists: boolean;
}

export interface RegisterInvitedInput {
  token: string;
  name: string;
  password: string;
  locale?: string;
  timezone?: string;
}

/** Requests of someone who is not signed in, so there is no session to renew. */
async function publicPost<T>(path: string, body: unknown, signal?: AbortSignal): Promise<T> {
  const res = await apiRequest<T>(path, {
    method: "POST",
    body,
    refreshOnExpiry: false,
    ...(signal ? { signal } : {}),
  });
  return res.data;
}

export const requestPasswordReset = (email: string) =>
  publicPost<unknown>("/v1/auth/password/forgot", { email });

export const resetPassword = (token: string, newPassword: string) =>
  publicPost<unknown>("/v1/auth/password/reset", { token, new_password: newPassword });

export const lookupInvitation = (token: string, signal?: AbortSignal) =>
  publicPost<InvitationInfo>("/v1/auth/invitations/lookup", { token }, signal);

export const registerInvited = (input: RegisterInvitedInput) =>
  publicPost<Me>("/v1/auth/invitations/register", input);

export async function acceptInvitation(token: string): Promise<Me> {
  const res = await apiRequest<Me>("/v1/auth/invitations/accept", {
    method: "POST",
    body: { token },
  });
  return res.data;
}

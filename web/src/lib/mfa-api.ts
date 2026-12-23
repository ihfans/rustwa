import { apiRequest } from "./api";
import type { Me } from "./auth";
import { type CreationOptions, createPasskey, getPasskey, type RequestOptions } from "./webauthn";

export type MfaMethod = "passkey" | "totp" | "recovery_code";

/** A correct password for an account that has a second factor. */
export interface MfaPending {
  mfa_required: true;
  mfa_token: string;
  methods: MfaMethod[];
  expires_at: string;
}

/** A second factor typed or proven by the person. */
export type Factor = { code: string } | { recovery_code: string } | { passkey: unknown };

export interface Passkey {
  id: string;
  name: string;
  created_at: string;
  last_used_at: string | null;
}

export interface MfaStatus {
  passkeys: Passkey[];
  totp_enabled: boolean;
  recovery_codes_left: number;
  methods: MfaMethod[];
  passkey_available: boolean;
  totp_available: boolean;
}

export interface TotpSetup {
  secret: string;
  otpauth_url: string;
}

export const mfaKeys = { status: ["auth", "mfa"] as const };

export async function finishLogin(token: string, factor: Factor): Promise<Me> {
  const res = await apiRequest<Me>("/v1/auth/login/mfa", {
    method: "POST",
    body: { mfa_token: token, ...factor },
    refreshOnExpiry: false,
  });
  return res.data;
}

export async function finishLoginWithPasskey(token: string): Promise<Me> {
  const res = await apiRequest<RequestOptions>("/v1/auth/login/options", {
    method: "POST",
    body: { mfa_token: token },
    refreshOnExpiry: false,
  });
  return finishLogin(token, { passkey: await getPasskey(res.data) });
}

export async function stepUp(proof: { password?: string } & Partial<Record<string, unknown>>) {
  await apiRequest("/v1/auth/step-up", { method: "POST", body: proof });
}

export async function stepUpWithPasskey(): Promise<void> {
  const res = await apiRequest<RequestOptions>("/v1/auth/step-up/options", { method: "POST" });
  await stepUp({ passkey: await getPasskey(res.data) });
}

export async function fetchMfaStatus(signal?: AbortSignal): Promise<MfaStatus> {
  return (await apiRequest<MfaStatus>("/v1/auth/mfa", signal ? { signal } : {})).data;
}

/** Fetching the options is a separate step, so that a step-up prompt never interrupts the browser's. */
export async function fetchPasskeyOptions(): Promise<CreationOptions> {
  const path = "/v1/auth/passkeys/options";
  return (await apiRequest<CreationOptions>(path, { method: "POST" })).data;
}

export async function addPasskey(
  options: CreationOptions,
  name: string,
): Promise<{ passkey: Passkey; recovery_codes: string[] | null }> {
  const credential = await createPasskey(options);
  const res = await apiRequest<{ passkey: Passkey; recovery_codes: string[] | null }>(
    "/v1/auth/passkeys",
    { method: "POST", body: { credential, ...(name ? { name } : {}) } },
  );
  return res.data;
}

export async function removePasskey(id: string): Promise<void> {
  await apiRequest(`/v1/auth/passkeys/${encodeURIComponent(id)}`, { method: "DELETE" });
}

export async function startTotp(): Promise<TotpSetup> {
  return (await apiRequest<TotpSetup>("/v1/auth/totp", { method: "POST" })).data;
}

export async function confirmTotp(code: string): Promise<string[] | null> {
  const res = await apiRequest<{ recovery_codes: string[] | null }>("/v1/auth/totp/confirm", {
    method: "POST",
    body: { code },
  });
  return res.data.recovery_codes;
}

export async function disableTotp(): Promise<void> {
  await apiRequest("/v1/auth/totp", { method: "DELETE" });
}

export async function replaceRecoveryCodes(): Promise<string[]> {
  const res = await apiRequest<{ recovery_codes: string[] }>("/v1/auth/recovery-codes", {
    method: "POST",
  });
  return res.data.recovery_codes;
}

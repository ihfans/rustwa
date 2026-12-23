import { apiRequest } from "./api";

/** Shape assumed for GET /v1/health (fields optional; backend owns the contract). */
export interface HealthInfo {
  status?: string;
  [key: string]: unknown;
}

/** Shape assumed for GET /v1/version (the backend always includes `attribution`). */
export interface VersionInfo {
  version?: string;
  commit?: string;
  build_date?: string;
  attribution?: string;
  [key: string]: unknown;
}

export interface SetupVerifyResult {
  setup_session_token: string;
  setup_session_expires_at?: string;
}

export interface SetupStatusInfo {
  status: string;
  setup_required: boolean;
}

export const systemKeys = {
  setup: ["system", "setup"] as const,
  health: ["system", "health"] as const,
  version: ["system", "version"] as const,
};

export async function fetchHealth(signal?: AbortSignal): Promise<HealthInfo> {
  const res = await apiRequest<HealthInfo>("/v1/health", signal ? { signal } : {});
  return res.data ?? {};
}

export async function fetchVersion(signal?: AbortSignal): Promise<VersionInfo> {
  const res = await apiRequest<VersionInfo>("/v1/version", signal ? { signal } : {});
  return res.data ?? {};
}

export async function fetchSetupStatus(signal?: AbortSignal): Promise<SetupStatusInfo> {
  const res = await apiRequest<SetupStatusInfo>("/v1/setup/status", signal ? { signal } : {});
  return res.data;
}

export async function verifySetupToken(token: string): Promise<SetupVerifyResult> {
  const res = await apiRequest<SetupVerifyResult>("/v1/setup/verify", {
    method: "POST",
    body: { token },
    refreshOnExpiry: false,
  });
  return res.data;
}

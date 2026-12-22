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
  [key: string]: unknown;
}

export const systemKeys = {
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

export async function verifySetupToken(token: string): Promise<SetupVerifyResult> {
  const res = await apiRequest<SetupVerifyResult>("/v1/setup/verify", {
    method: "POST",
    body: { token },
  });
  return res.data ?? {};
}

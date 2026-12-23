import { type QueryClient, useQuery, useQueryClient } from "@tanstack/react-query";
import { redirect, useRouter } from "@tanstack/react-router";
import { useCallback } from "react";
import { ApiError } from "./api";
import { fetchMe, logout, type Me } from "./auth";
import { csrfToken, dropCsrfToken } from "./cookies";
import { loginSearchFor } from "./redirect";
import { markSessionRenewed, uniqueMark } from "./refresh";
import { tenantKeys } from "./tenant-api";

export const authKeys = {
  me: ["auth", "me"] as const,
  sessions: ["auth", "sessions"] as const,
};

/** Changes whenever this browser signs in, signs out or switches tenant. */
export const SESSION_CHANGE_KEY = "rustwa.auth.changed";

/** Tell other tabs, which share the same cookies, to re-read who is signed in. */
function announceSessionChange(): void {
  try {
    window.localStorage.setItem(SESSION_CHANGE_KEY, uniqueMark());
  } catch {
    // Without storage, other tabs find out on their next request.
  }
}

/** Current user, tenant and permissions; undefined only while signing out. */
export function useMe(): Me | undefined {
  return useQuery({
    queryKey: authKeys.me,
    queryFn: ({ signal }) => fetchMe({ signal }),
    staleTime: 60_000,
    refetchOnWindowFocus: true,
  }).data;
}

/** Permission check for showing or hiding actions. The server always decides. */
export function useCan(): (permission: string) => boolean {
  const permissions = useMe()?.permissions;
  return useCallback((permission) => permissions?.includes(permission) ?? false, [permissions]);
}

export class PlatformAccessError extends Error {
  override readonly name = "PlatformAccessError";
}

/** Route guard: resolve the signed-in user or redirect to sign-in or setup. */
export async function requireSession(queryClient: QueryClient, href: string): Promise<Me> {
  try {
    return await queryClient.ensureQueryData({
      queryKey: authKeys.me,
      queryFn: ({ signal }) => fetchMe({ signal, notifySessionLost: false }),
    });
  } catch (error) {
    if (error instanceof ApiError) {
      if (error.status === 401) throw redirect({ to: "/login", search: loginSearchFor(href) });
      if (error.code === "SETUP_REQUIRED") throw redirect({ to: "/setup" });
    }
    throw error;
  }
}

/** Platform staff must have proven a passkey in this session. */
export class PasskeyRequiredError extends Error {
  override readonly name = "PasskeyRequiredError";
}

/** Route guard for the admin panel: also needs a platform role and a passkey. */
export async function requirePlatformRole(queryClient: QueryClient, href: string): Promise<void> {
  const me = await requireSession(queryClient, href);
  if (me.platform_roles.length === 0) throw new PlatformAccessError();
  if (me.session.mfa_method !== "passkey") throw new PasskeyRequiredError();
}

/** For the sign-in page: is there already a usable session? Never throws. */
export async function hasActiveSession(queryClient: QueryClient): Promise<boolean> {
  if (!csrfToken()) return false;
  try {
    await queryClient.fetchQuery({
      queryKey: authKeys.me,
      queryFn: ({ signal }) => fetchMe({ signal, notifySessionLost: false }),
      staleTime: 0,
    });
    return true;
  } catch {
    return false;
  }
}

/** Start using a session the server just created. */
export function adoptSession(queryClient: QueryClient, me: Me): void {
  queryClient.clear();
  queryClient.setQueryData(authKeys.me, me);
  markSessionRenewed();
  announceSessionChange();
}

/** Apply a tenant switch and drop everything cached for the previous tenant. */
export function adoptTenant(queryClient: QueryClient, previousId: string | undefined, me: Me) {
  queryClient.setQueryData(authKeys.me, me);
  if (previousId) queryClient.removeQueries({ queryKey: tenantKeys.all(previousId) });
  announceSessionChange();
}

/** Sign out on the server first; local state is cleared only once that worked. */
export function useLogout(): () => Promise<void> {
  const queryClient = useQueryClient();
  const router = useRouter();
  return useCallback(async () => {
    const csrf = csrfToken();
    try {
      await logout();
    } catch (error) {
      // A session that is already gone counts as signed out.
      if (!(error instanceof ApiError && error.status === 401)) throw error;
    }
    dropCsrfToken(csrf);
    announceSessionChange();
    await router.navigate({ to: "/login" });
    queryClient.clear();
  }, [queryClient, router]);
}

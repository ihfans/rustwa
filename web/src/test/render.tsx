import { createMemoryHistory } from "@tanstack/react-router";
import { render, screen } from "@testing-library/react";
import { App } from "@/app";
import type { Me } from "@/lib/auth";
import { createQueryClient } from "@/lib/query-client";
import { authKeys } from "@/lib/session";
import { createAppRouter } from "@/router";

/**
 * Render the full app at `path` with an in-memory history. Pass `me` to start
 * signed in; without it the route guards ask the (mocked) server.
 */
export async function renderAt(path: string, { me }: { me?: Me } = {}) {
  const queryClient = createQueryClient();
  queryClient.setDefaultOptions({ queries: { retry: false } });
  if (me) queryClient.setQueryData(authKeys.me, me);
  const router = createAppRouter({
    queryClient,
    history: createMemoryHistory({ initialEntries: [path] }),
  });
  const utils = render(<App router={router} queryClient={queryClient} />);
  await router.load();
  return { ...utils, router, queryClient, screen };
}

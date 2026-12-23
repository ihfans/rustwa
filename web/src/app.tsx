import { type QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { RouterProvider } from "@tanstack/react-router";
import { useEffect } from "react";
import { StepUpProvider } from "./components/step-up";
import { onSessionLost } from "./lib/api";
import { loginSearchFor } from "./lib/redirect";
import { authKeys, SESSION_CHANGE_KEY } from "./lib/session";
import type { createAppRouter } from "./router";

type AppRouter = ReturnType<typeof createAppRouter>;

const PUBLIC_PATHS = ["/login", "/setup", "/status"];

/** Reacts to the session ending here, or changing in another tab. */
function useSessionEvents(router: AppRouter, queryClient: QueryClient): void {
  useEffect(
    () =>
      onSessionLost(() => {
        const { pathname, href } = router.state.location;
        if (PUBLIC_PATHS.includes(pathname)) return;
        void router
          .navigate({ to: "/login", search: loginSearchFor(href, "expired"), replace: true })
          .then(() => queryClient.clear());
      }),
    [router, queryClient],
  );

  useEffect(() => {
    const onStorage = async (event: StorageEvent) => {
      if (event.key !== SESSION_CHANGE_KEY) return;
      // First learn who is signed in now, then drop what belonged to before.
      await queryClient.refetchQueries({ queryKey: authKeys.me });
      queryClient.removeQueries({ type: "inactive" });
      await queryClient.invalidateQueries({
        predicate: ({ queryKey }) => !(queryKey[0] === "auth" && queryKey[1] === "me"),
      });
      await router.invalidate();
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, [router, queryClient]);
}

export function App({ router, queryClient }: { router: AppRouter; queryClient: QueryClient }) {
  useSessionEvents(router, queryClient);
  return (
    <QueryClientProvider client={queryClient}>
      <StepUpProvider>
        <RouterProvider router={router} />
      </StepUpProvider>
    </QueryClientProvider>
  );
}

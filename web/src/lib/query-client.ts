import { QueryClient } from "@tanstack/react-query";
import { ApiError } from "./api";

/** Retry only what may succeed on a second try; a 4xx answer is final. */
function shouldRetry(failureCount: number, error: unknown): boolean {
  if (failureCount >= 1) return false;
  return !(error instanceof ApiError) || error.isNetworkError || error.status >= 500;
}

export function createQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: { retry: shouldRetry, refetchOnWindowFocus: false, staleTime: 15_000 },
    },
  });
}

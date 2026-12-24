import { useInfiniteQuery } from "@tanstack/react-query";
import { apiRequest } from "./api";

export interface Page<T> {
  items: T[];
  nextCursor: string | null;
}

export async function fetchPage<T>(path: string, signal?: AbortSignal): Promise<Page<T>> {
  const { data, meta } = await apiRequest<T[]>(path, signal ? { signal } : {});
  return {
    items: data ?? [],
    nextCursor:
      meta.has_more === true && typeof meta.next_cursor === "string" ? meta.next_cursor : null,
  };
}

/** Cursor-paginated list; pages load on demand. */
export function usePagedQuery<T>(
  queryKey: readonly unknown[],
  load: (cursor: string | null, signal: AbortSignal) => Promise<Page<T>>,
  /** Milliseconds until the loaded pages are fetched again; false for never. */
  refreshEvery?: (items: T[], error: unknown) => number | false,
) {
  return useInfiniteQuery({
    queryKey,
    queryFn: ({ pageParam, signal }) => load(pageParam, signal),
    initialPageParam: null as string | null,
    getNextPageParam: (last) => last.nextCursor,
    refetchInterval: ({ state }) =>
      refreshEvery?.(state.data?.pages.flatMap((page) => page.items) ?? [], state.error) ?? false,
  });
}
export type PagedQuery<T> = ReturnType<typeof usePagedQuery<T>>;

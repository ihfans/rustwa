import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { ErrorDetails } from "@/components/error-details";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { ApiError, isNotFound } from "@/lib/api";
import type { PagedQuery } from "@/lib/paging";

/** Loading, error, no-access, empty and "load more" states around a list. */
export function PagedList<T>({
  query,
  empty,
  notFound,
  children,
}: {
  query: PagedQuery<T>;
  empty: string;
  /** Shown instead of the error when the server has no such list at all. */
  notFound?: ReactNode;
  children: (items: T[]) => ReactNode;
}) {
  const { t } = useTranslation();
  if (query.isPending) {
    return (
      <p role="status" className="text-sm text-muted-foreground">
        {t("common.loading")}
      </p>
    );
  }
  if (query.error instanceof ApiError && query.error.code === "FORBIDDEN") {
    return <Alert>{t("errors.noAccess")}</Alert>;
  }
  if (notFound && !query.data && isNotFound(query.error)) return notFound;
  const error = query.error ? (
    <div className="flex flex-col items-start gap-3">
      <ErrorDetails error={query.error} title={t("errors.loadFailed")} />
      <Button
        variant="outline"
        size="sm"
        onClick={() => void (query.isFetchNextPageError ? query.fetchNextPage() : query.refetch())}
      >
        {t("common.retry")}
      </Button>
    </div>
  ) : null;
  if (!query.data) return error;

  const items = query.data.pages.flatMap((page) => page.items);
  return (
    <div className="flex flex-col gap-4">
      {items.length === 0 && !query.hasNextPage ? (
        <p className="rounded-lg border border-dashed bg-card px-6 py-10 text-center text-sm text-muted-foreground">
          {empty}
        </p>
      ) : (
        children(items)
      )}
      {error}
      {query.hasNextPage && !query.isFetchNextPageError ? (
        <Button
          variant="outline"
          className="self-center"
          aria-disabled={query.isFetchingNextPage || undefined}
          onClick={() => {
            if (!query.isFetchingNextPage) void query.fetchNextPage();
          }}
        >
          {query.isFetchingNextPage ? t("common.loading") : t("common.loadMore")}
        </Button>
      ) : null}
    </div>
  );
}

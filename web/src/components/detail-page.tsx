import type { UseQueryResult } from "@tanstack/react-query";
import { Link, type LinkProps } from "@tanstack/react-router";
import { ArrowLeft } from "lucide-react";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { ErrorDetails } from "@/components/error-details";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { ApiError, isNotFound } from "@/lib/api";

/** Back link with the loading, error, no-access and content states of one resource. */
export function DetailPage<T>({
  back,
  backLabel,
  failedTitle,
  notFound,
  query,
  children,
}: {
  back: LinkProps["to"];
  backLabel: string;
  failedTitle: string;
  notFound: string;
  query: UseQueryResult<T>;
  children: (data: T) => ReactNode;
}) {
  const { t } = useTranslation();
  const { data, error } = query;
  let content: ReactNode;
  if (isNotFound(error)) content = <Alert>{notFound}</Alert>;
  else if (data !== undefined) content = children(data);
  else if (error instanceof ApiError && error.code === "FORBIDDEN") {
    content = <Alert>{t("errors.noAccess")}</Alert>;
  } else if (error) {
    content = (
      <>
        <ErrorDetails error={error} title={failedTitle} />
        <Button
          variant="outline"
          size="sm"
          className="self-start"
          onClick={() => void query.refetch()}
        >
          {t("common.retry")}
        </Button>
      </>
    );
  } else {
    content = (
      <p role="status" className="text-sm text-muted-foreground">
        {t("common.loading")}
      </p>
    );
  }
  return (
    <div className="flex flex-col gap-4">
      <Link
        to={back}
        className="inline-flex items-center gap-1 self-start text-sm underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-ring"
      >
        <ArrowLeft aria-hidden="true" className="size-3.5 rtl:rotate-180" />
        {backLabel}
      </Link>
      {content}
    </div>
  );
}

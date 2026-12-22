import { useTranslation } from "react-i18next";
import { Alert } from "@/components/ui/alert";
import { ApiError, CLIENT_ERROR_CODES } from "@/lib/api";

export function errorMessage(error: unknown, t: ReturnType<typeof useTranslation>["t"]): string {
  if (error instanceof ApiError) {
    if (error.code === CLIENT_ERROR_CODES.network) return t("errors.network");
    if (error.code === CLIENT_ERROR_CODES.invalidResponse) return t("errors.invalidResponse");
    if (error.code.startsWith("HTTP_")) return t("errors.http", { status: error.status });
    // Backend messages are already localised via Accept-Language.
    return error.message;
  }
  return t("errors.invalidResponse");
}

export function ErrorDetails({ error, title }: { error: unknown; title?: string }) {
  const { t } = useTranslation();
  const apiError = error instanceof ApiError ? error : null;
  return (
    <Alert tone="error">
      {title ? <p className="font-semibold">{title}</p> : null}
      <p>{errorMessage(error, t)}</p>
      {apiError ? (
        <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs text-muted-foreground">
          <dt>{t("errors.code")}</dt>
          <dd className="font-mono break-all">{apiError.code}</dd>
          {apiError.requestId ? (
            <>
              <dt>{t("errors.requestId")}</dt>
              <dd className="font-mono break-all">{apiError.requestId}</dd>
            </>
          ) : null}
        </dl>
      ) : null}
    </Alert>
  );
}

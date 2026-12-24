import type { TFunction } from "i18next";
import { useTranslation } from "react-i18next";
import { Alert } from "@/components/ui/alert";
import { ApiError, CLIENT_ERROR_CODES } from "@/lib/api";

export function errorMessage(error: unknown, t: TFunction): string {
  if (error instanceof ApiError) {
    if (error.code === CLIENT_ERROR_CODES.network) return t("errors.network");
    if (error.code === CLIENT_ERROR_CODES.invalidResponse) return t("errors.invalidResponse");
    if (error.code.startsWith("HTTP_")) return t("errors.http", { status: error.status });
    const reason = (error.details as { reason?: unknown } | null | undefined)?.reason;
    if (reason === "mail_not_configured") return t("errors.mailNotConfigured");
    if (error.code === "CONFLICT") {
      if (reason === "already_member") return t("errors.alreadyMember");
      if (reason === "already_invited") return t("errors.alreadyInvited");
      if (reason === "account_exists") return t("errors.accountExists");
      if (reason === "last_owner") return t("errors.lastOwner");
      if (reason === "last_passkey") return t("errors.lastPasskey");
      if (reason === "own_second_factor_missing") return t("errors.ownSecondFactorMissing");
      if (reason === "verification_running") return t("errors.verificationRunning");
      if (reason === "webhook_disabled") return t("errors.webhookDisabled");
      if (reason === "delivery_pending") return t("errors.deliveryPending");
      if (reason === "not_subscribed") return t("errors.notSubscribed");
      if (reason === "session_in_use") return t("errors.sessionInUse");
      if (reason === "already_paired") return t("errors.alreadyPaired");
      if (reason === "own_address_not_included") return t("errors.ownAddressNotIncluded");
    }
    // Backend messages are already localised via Accept-Language.
    return error.message;
  }
  return t("errors.invalidResponse");
}

/** Field-level reasons from VALIDATION_ERROR, e.g. { "expires_at": "in_the_past" }. */
function validationReasons(error: ApiError | null): [string, string][] {
  if (error?.code !== "VALIDATION_ERROR") return [];
  if (typeof error.details !== "object" || error.details === null) return [];
  return Object.entries(error.details).filter(
    (entry): entry is [string, string] => typeof entry[1] === "string",
  );
}

export function ErrorDetails({ error, title }: { error: unknown; title?: string }) {
  const { t } = useTranslation();
  const apiError = error instanceof ApiError ? error : null;
  return (
    <Alert tone="error">
      {title ? <p className="font-semibold">{title}</p> : null}
      <p>{errorMessage(error, t)}</p>
      {apiError?.retryAfterSeconds ? (
        <p>{t("errors.retryAfter", { count: apiError.retryAfterSeconds })}</p>
      ) : null}
      {apiError ? (
        <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs text-muted-foreground">
          {validationReasons(apiError).map(([field, reason]) => (
            <div key={field} className="contents">
              <dt className="font-mono">{field}</dt>
              <dd className="font-mono break-all">{reason}</dd>
            </div>
          ))}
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

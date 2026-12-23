import { type ErrorComponentProps, Link, useRouter } from "@tanstack/react-router";
import { useTranslation } from "react-i18next";
import { ErrorDetails } from "@/components/error-details";
import { AccountPanel } from "@/components/layout/account-panel";
import { PublicFrame } from "@/components/layout/public-layout";
import { Button, buttonVariants } from "@/components/ui/button";
import { ApiError } from "@/lib/api";
import { PasskeyRequiredError, PlatformAccessError } from "@/lib/session";

/** Full-page state when a route cannot be shown at all. */
export function RouteError({ error }: ErrorComponentProps) {
  const { t } = useTranslation();
  const router = useRouter();
  if (error instanceof PlatformAccessError) {
    return (
      <PublicFrame>
        <div className="flex max-w-md flex-col items-center gap-3 text-center">
          <h1 className="text-2xl font-semibold">{t("forbidden.title")}</h1>
          <p className="text-muted-foreground">{t("forbidden.adminDescription")}</p>
          <Link to="/" className={buttonVariants({ variant: "outline" })}>
            {t("admin.backToDashboard")}
          </Link>
        </div>
      </PublicFrame>
    );
  }
  if (error instanceof PasskeyRequiredError) {
    return (
      <PublicFrame>
        <div className="flex max-w-md flex-col items-center gap-3 text-center">
          <h1 className="text-2xl font-semibold">{t("mfa.passkeyNeededTitle")}</h1>
          <p className="text-muted-foreground">{t("mfa.platformNotice")}</p>
          <Link to="/settings" className={buttonVariants()}>
            {t("mfa.openSettings")}
          </Link>
        </div>
      </PublicFrame>
    );
  }
  return (
    <PublicFrame>
      <div className="flex w-full max-w-md flex-col gap-4">
        <h1 className="text-2xl font-semibold">{t("errors.pageFailed")}</h1>
        {error instanceof ApiError ? (
          <ErrorDetails error={error} />
        ) : (
          <p role="alert">{t("errors.unexpected")}</p>
        )}
        <Button className="self-start" onClick={() => void router.invalidate()}>
          {t("common.retry")}
        </Button>
        {/* A signed-in user the server keeps refusing still needs a way out. */}
        {error instanceof ApiError && error.status === 403 ? <AccountPanel /> : null}
      </div>
    </PublicFrame>
  );
}

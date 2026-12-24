import { Info, ShieldAlert, ShieldCheck } from "lucide-react";
import { type ReactNode, useState } from "react";
import { useTranslation } from "react-i18next";
import { DateTime } from "@/components/date-time";
import { ErrorDetails } from "@/components/error-details";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { type AuditVerification, PLATFORM_SCOPE, verifyAuditLog } from "@/lib/admin-api";
import { isNotFound } from "@/lib/api";
import { auditProblemLabel } from "@/lib/labels";
import { useAction } from "@/lib/use-action";
import { useFormatLimit } from "@/lib/use-format-limit";
import { AdminNotServedHere } from "./admin-not-served-here";

/** Checks one audit log on request. Render with `key={scope}` so results never mix. */
export function AuditVerify({ scope }: { scope: string }) {
  const { t } = useTranslation();
  const verify = useAction(() => verifyAuditLog(scope));
  const [result, setResult] = useState<AuditVerification | null>(null);
  const label =
    scope === PLATFORM_SCOPE ? t("adminAudit.verifyPlatform") : t("adminAudit.verifyTenant");
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("adminAudit.verifyTitle")}</CardTitle>
        <CardDescription>{t("adminAudit.verifyDescription")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <Button
          variant="outline"
          className="self-start"
          aria-disabled={verify.pending || undefined}
          onClick={async () => {
            if (verify.pending) return;
            // An old "no changes" must not stay next to a check that failed to run.
            setResult(null);
            const outcome = await verify.run();
            if (outcome.ok) setResult(outcome.data);
          }}
        >
          {verify.pending ? t("common.working") : label}
        </Button>
        {scope === PLATFORM_SCOPE && isNotFound(verify.error) ? (
          <AdminNotServedHere />
        ) : verify.error ? (
          <ErrorDetails error={verify.error} title={t("adminAudit.verifyFailed")} />
        ) : null}
        {result ? <VerifyResult result={result} /> : null}
      </CardContent>
    </Card>
  );
}

function VerifyResult({ result }: { result: AuditVerification }) {
  const { t } = useTranslation();
  const format = useFormatLimit();
  const { problem } = result;
  const broken = !result.valid || problem !== null;
  const verdict = broken
    ? "broken"
    : result.entries_checked === 0
      ? "nothing"
      : result.checkpoints_checked === 0
        ? "consistent"
        : result.checkpoints_unchecked > 0
          ? "partial"
          : "valid";
  const Icon = broken ? ShieldAlert : verdict === "valid" ? ShieldCheck : Info;

  return (
    <Alert
      tone={broken ? "error" : verdict === "valid" ? "success" : "info"}
      className={broken ? "border-2 border-destructive" : undefined}
    >
      <p
        className={
          broken
            ? "flex items-center gap-2 text-lg font-bold text-destructive"
            : "flex items-center gap-2 font-semibold"
        }
      >
        <Icon aria-hidden="true" className={broken ? "size-6 shrink-0" : "size-5 shrink-0"} />
        {t(`adminAudit.${verdict}`)}
      </p>
      <p className="mt-1">{t(`adminAudit.${verdict}Description`)}</p>
      {result.checkpoints_unchecked > 0 ? (
        <p className="mt-1">{t("adminAudit.uncheckedNote")}</p>
      ) : null}
      {!broken && result.unchained_entries > 0 ? (
        <p className="mt-1">{t("adminAudit.unchainedNote")}</p>
      ) : null}
      <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
        {broken ? (
          <>
            <Row label={t("adminAudit.problem")}>
              {problem ? auditProblemLabel(t, problem.kind) : t("adminAudit.unknownProblem")}
            </Row>
            <Row label={t("adminAudit.position")}>
              {problem && problem.seq !== null
                ? t("adminAudit.entry", { seq: problem.seq })
                : t("adminAudit.noPosition")}
            </Row>
          </>
        ) : null}
        <Row label={t("adminAudit.scope")}>
          {result.scope === PLATFORM_SCOPE ? (
            t("adminAudit.scopePlatform")
          ) : (
            <code className="break-all text-xs">{result.scope}</code>
          )}
        </Row>
        <Row label={t("adminAudit.entriesChecked")}>{format(result.entries_checked)}</Row>
        <Row label={t("adminAudit.checkpointsChecked")}>{format(result.checkpoints_checked)}</Row>
        <Row label={t("adminAudit.checkpointsUnchecked")}>
          {format(result.checkpoints_unchecked)}
        </Row>
        <Row label={t("adminAudit.unchained")}>{format(result.unchained_entries)}</Row>
        <Row label={t("adminAudit.verifiedAt")}>
          <DateTime value={result.verified_at} />
        </Row>
      </dl>
    </Alert>
  );
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0">{children}</dd>
    </>
  );
}

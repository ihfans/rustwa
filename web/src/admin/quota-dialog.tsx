import type { TFunction } from "i18next";
import { useId, useState } from "react";
import { useTranslation } from "react-i18next";
import { ConfirmDialog } from "@/components/confirm-dialog";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { type Quota, type QuotaChange, type TenantQuotas, updateQuotas } from "@/lib/admin-api";
import { ApiError } from "@/lib/api";
import { isByteQuota, quotaLabel } from "@/lib/labels";
import { useFormatLimit } from "@/lib/use-format-limit";
import { ReasonField } from "./reason-field";

type Choice = "plan" | "number" | "unlimited";

const currentChoice = (quota: Quota): Choice =>
  !quota.overridden ? "plan" : quota.override_limit === null ? "unlimited" : "number";

/** Whole number from 0; null for anything else. */
function parseLimit(text: string): number | null {
  const value = /^\d+$/.test(text.trim()) ? Number(text) : Number.NaN;
  return Number.isSafeInteger(value) ? value : null;
}

/** Server validation errors that belong to a field of this dialog. */
function fieldErrors(
  t: TFunction,
  error: unknown,
  key: string,
): { limit?: string; reason?: string; all: boolean } {
  if (!(error instanceof ApiError) || error.code !== "VALIDATION_ERROR") return { all: false };
  const details = Object.entries((error.details ?? {}) as Record<string, unknown>);
  const found: { limit?: string; reason?: string } = {};
  let placed = 0;
  const reasons: Record<string, string> = {
    required: t("adminTenants.reasonRequired"),
    too_long: t("adminTenants.reasonTooLong"),
    invalid: t("adminTenants.reasonInvalid"),
  };
  const limits: Record<string, string> = {
    unchanged: t("quotas.unchanged"),
    unknown: t("quotas.unknown"),
  };
  for (const [field, code] of details) {
    const reasonText = reasons[String(code)];
    if (field === "reason" && reasonText) {
      found.reason = reasonText;
      placed += 1;
    } else if (field === key || field === "set") {
      found.limit = limits[String(code)] ?? t("quotas.refused");
      placed += 1;
    }
  }
  return { ...found, all: placed > 0 && placed === details.length };
}

export function QuotaDialog({
  tenantId,
  quota,
  onSaved,
  onClose,
}: {
  tenantId: string;
  quota: Quota;
  onSaved: (quotas: TenantQuotas) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const formatLimit = useFormatLimit();
  const id = useId();
  const [choice, setChoice] = useState<Choice>(currentChoice(quota));
  const [limitText, setLimitText] = useState(String(quota.effective_limit ?? quota.used));
  const [reason, setReason] = useState("");
  const [problems, setProblems] = useState<{ limit?: string; choice?: string; reason?: string }>(
    {},
  );
  /** A refused limit no longer applies once another option is chosen. */
  const [outdated, setOutdated] = useState<unknown>(null);
  const limit = parseLimit(limitText);

  const limitHint = [
    ...(isByteQuota(quota.key) && limit !== null
      ? [t("quotas.readable", { size: formatLimit(limit, quota.key) })]
      : []),
    ...(limit !== null && limit < quota.used ? [t("quotas.belowUse")] : []),
  ].join(" ");

  const validate = () => {
    const unchanged =
      choice === currentChoice(quota) && (choice !== "number" || limit === quota.override_limit);
    const next = {
      ...(choice === "number" && limit === null ? { limit: t("quotas.numberInvalid") } : {}),
      ...(unchanged ? { choice: t("quotas.unchanged") } : {}),
      ...(reason.trim() ? {} : { reason: t("adminTenants.reasonRequired") }),
    };
    setProblems(next);
    return Object.keys(next).length === 0;
  };
  const change = (): QuotaChange => ({
    set: choice === "plan" ? {} : { [quota.key]: choice === "unlimited" ? null : limit },
    reset: choice === "plan" ? [quota.key] : [],
    reason: reason.trim(),
  });

  const options: { value: Choice; label: string }[] = [
    {
      value: "plan",
      label: t("quotas.usePlan", { limit: formatLimit(quota.plan_limit, quota.key) }),
    },
    { value: "number", label: t("quotas.useNumber") },
    { value: "unlimited", label: t("quotas.unlimited") },
  ];

  return (
    <ConfirmDialog
      title={t("quotas.editNamed", { name: quotaLabel(t, quota.key) })}
      description={t("quotas.inUse", { used: formatLimit(quota.used, quota.key) })}
      confirmLabel={t("common.save")}
      destructive={false}
      validate={validate}
      showsError={(error) => fieldErrors(t, error, quota.key).all}
      onConfirm={() => updateQuotas(tenantId, change())}
      onSuccess={onSaved}
      onClose={onClose}
    >
      {(error) => {
        const server = fieldErrors(t, error === outdated ? null : error, quota.key);
        const limitError = problems.limit ?? server.limit;
        const choiceError = problems.choice ?? (choice === "number" ? undefined : server.limit);
        return (
          <div className="flex flex-col gap-4">
            <fieldset aria-describedby={choiceError ? `${id}-choice-error` : undefined}>
              <legend className="text-sm font-medium">{t("quotas.choice")}</legend>
              <div className="mt-2 flex flex-col gap-1">
                {options.map(({ value, label }) => (
                  <label
                    key={value}
                    className="flex items-center gap-2 rounded px-1 py-1.5 text-sm hover:bg-muted"
                  >
                    <input
                      type="radio"
                      name={`${id}-choice`}
                      className="size-4 accent-primary"
                      data-autofocus={choice === value ? true : undefined}
                      checked={choice === value}
                      onChange={() => {
                        setChoice(value);
                        setProblems({});
                        setOutdated(error);
                      }}
                    />
                    {label}
                  </label>
                ))}
              </div>
              {choiceError ? (
                <p id={`${id}-choice-error`} role="alert" className="mt-1 text-sm text-destructive">
                  {choiceError}
                </p>
              ) : null}
            </fieldset>
            {choice === "number" ? (
              <Field
                label={isByteQuota(quota.key) ? t("quotas.numberBytes") : t("quotas.number")}
                hint={limitHint || undefined}
                error={limitError}
              >
                {(control) => (
                  <Input
                    {...control}
                    inputMode="numeric"
                    autoComplete="off"
                    value={limitText}
                    onChange={(e) => setLimitText(e.target.value)}
                  />
                )}
              </Field>
            ) : null}
            <ReasonField
              value={reason}
              onChange={setReason}
              error={problems.reason ?? server.reason}
            />
          </div>
        );
      }}
    </ConfirmDialog>
  );
}

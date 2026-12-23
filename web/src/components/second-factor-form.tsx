import { Fingerprint } from "lucide-react";
import { type ReactNode, useState } from "react";
import { useTranslation } from "react-i18next";
import { ErrorDetails } from "@/components/error-details";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { ApiError } from "@/lib/api";
import type { MfaMethod } from "@/lib/mfa-api";
import { PasskeyCancelledError, passkeysSupported } from "@/lib/webauthn";

export type TypedFactor = { code: string } | { recovery_code: string };

/** Offer the passkey first, then typed codes, for sign-in and for confirmations. */
export function SecondFactorForm({
  methods,
  pending,
  error,
  submitLabel,
  onPasskey,
  onTyped,
  children,
  footer,
}: {
  methods: MfaMethod[];
  pending: boolean;
  error: unknown;
  submitLabel: string;
  onPasskey: () => void;
  onTyped: (factor: TypedFactor) => void;
  /** Extra fields before the code, such as the password. */
  children?: ReactNode;
  /** Buttons next to submit. */
  footer?: ReactNode;
}) {
  const { t } = useTranslation();
  const hasPasskey = methods.includes("passkey");
  const hasTotp = methods.includes("totp");
  const hasRecovery = methods.includes("recovery_code");
  const [kind, setKind] = useState<"code" | "recovery_code" | null>(
    hasTotp ? "code" : hasPasskey ? null : "recovery_code",
  );
  const [value, setValue] = useState("");
  const [missing, setMissing] = useState(false);
  const wrong = error instanceof ApiError && error.code === "MFA_INVALID";
  const choose = (next: "code" | "recovery_code") => {
    setKind(next);
    setValue("");
    setMissing(false);
  };

  return (
    <form
      noValidate
      className="flex flex-col gap-4"
      onSubmit={(event) => {
        event.preventDefault();
        if (pending || kind === null) return;
        const typed = value.trim();
        setMissing(typed === "");
        if (typed === "") return;
        onTyped(kind === "code" ? { code: typed } : { recovery_code: typed });
      }}
    >
      {hasPasskey ? (
        passkeysSupported() ? (
          <Button data-autofocus aria-disabled={pending || undefined} onClick={onPasskey}>
            <Fingerprint aria-hidden="true" />
            {t("mfa.usePasskey")}
          </Button>
        ) : (
          <Alert>{t("mfa.passkeyUnsupported")}</Alert>
        )
      ) : null}
      {kind ? (
        <>
          {children}
          <Field
            key={kind}
            label={kind === "code" ? t("mfa.code") : t("mfa.recoveryCode")}
            hint={kind === "code" ? t("mfa.codeHint") : t("mfa.recoveryCodeHint")}
            error={missing ? t("mfa.codeRequired") : wrong ? t("mfa.codeWrong") : undefined}
          >
            {(control) => (
              <Input
                {...control}
                data-autofocus={hasPasskey || children ? undefined : true}
                autoComplete={kind === "code" ? "one-time-code" : "off"}
                inputMode={kind === "code" ? "numeric" : "text"}
                className="font-mono"
                value={value}
                onChange={(event) => setValue(event.target.value)}
              />
            )}
          </Field>
        </>
      ) : null}
      {error && !(wrong && kind) ? (
        error instanceof PasskeyCancelledError ? (
          <Alert tone="error">{t("mfa.passkeyCancelled")}</Alert>
        ) : (
          <ErrorDetails error={error} />
        )
      ) : null}
      <div className="flex flex-wrap justify-end gap-2">
        {footer}
        {kind ? (
          <Button
            type="submit"
            variant={hasPasskey ? "outline" : "default"}
            aria-disabled={pending || undefined}
          >
            {pending ? t("common.working") : submitLabel}
          </Button>
        ) : null}
      </div>
      {hasTotp && kind !== "code" ? (
        <Button variant="ghost" size="sm" onClick={() => choose("code")}>
          {t("mfa.useCode")}
        </Button>
      ) : null}
      {hasRecovery && kind !== "recovery_code" ? (
        <Button variant="ghost" size="sm" onClick={() => choose("recovery_code")}>
          {t("mfa.useRecoveryCode")}
        </Button>
      ) : null}
    </form>
  );
}

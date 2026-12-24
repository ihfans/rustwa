import type { UseFormRegisterReturn } from "react-hook-form";
import { useTranslation } from "react-i18next";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { translateFieldError } from "@/lib/form";

/** A new password, typed twice. Errors are i18n keys, or `weak` from the server. */
export function NewPasswordFields({
  label,
  password,
  confirm,
  passwordError,
  confirmError,
  weak,
}: {
  label: string;
  password: UseFormRegisterReturn;
  confirm: UseFormRegisterReturn;
  passwordError: string | undefined;
  confirmError: string | undefined;
  weak: string | null;
}) {
  const { t } = useTranslation();
  return (
    <>
      <Field
        label={label}
        hint={t("password.hint")}
        error={translateFieldError(t, passwordError) ?? weak ?? undefined}
      >
        {(control) => (
          <Input {...control} type="password" autoComplete="new-password" {...password} />
        )}
      </Field>
      <Field label={t("password.confirm")} error={translateFieldError(t, confirmError)}>
        {(control) => (
          <Input {...control} type="password" autoComplete="new-password" {...confirm} />
        )}
      </Field>
    </>
  );
}

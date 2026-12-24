import { useTranslation } from "react-i18next";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";

/** Why a platform action is taken; the server stores it in the audit log. */
export function ReasonField({
  value,
  onChange,
  error,
  autoFocus,
}: {
  value: string;
  onChange: (value: string) => void;
  error: string | undefined;
  autoFocus?: boolean;
}) {
  const { t } = useTranslation();
  return (
    <Field label={t("adminTenants.reason")} hint={t("adminTenants.reasonHint")} error={error}>
      {(control) => (
        <Input
          {...control}
          data-autofocus={autoFocus}
          autoComplete="off"
          required
          value={value}
          onChange={(e) => onChange(e.target.value)}
        />
      )}
    </Field>
  );
}

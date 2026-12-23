import { useQueryClient } from "@tanstack/react-query";
import { useId } from "react";
import { useTranslation } from "react-i18next";
import { ErrorDetails } from "@/components/error-details";
import { Select } from "@/components/ui/select";
import { switchTenant } from "@/lib/auth";
import { roleLabel } from "@/lib/labels";
import { adoptTenant, useMe } from "@/lib/session";
import { useAction } from "@/lib/use-action";

/** Active workspace; a selector when the user belongs to more than one. */
export function TenantSwitcher() {
  const { t } = useTranslation();
  const id = useId();
  const me = useMe();
  const queryClient = useQueryClient();
  const action = useAction(switchTenant);
  if (!me) return null;

  const change = async (tenantId: string) => {
    const result = await action.run(tenantId);
    if (result.ok) adoptTenant(queryClient, me.tenant?.id, result.data);
  };

  if (me.tenants.length < 2) {
    return (
      <p className="text-sm">
        <span className="block text-xs text-muted-foreground">{t("tenant.label")}</span>
        <span className="font-medium break-words">{me.tenant?.name ?? t("tenant.none")}</span>
      </p>
    );
  }
  return (
    <div className="flex flex-col gap-1.5">
      <label htmlFor={id} className="text-xs text-muted-foreground">
        {t("tenant.label")}
      </label>
      <Select
        id={id}
        value={me.tenant?.id ?? ""}
        aria-disabled={action.pending || undefined}
        onChange={(e) => void change(e.target.value)}
      >
        {me.tenant ? null : <option value="">{t("tenant.choose")}</option>}
        {me.tenants.map((tenant) => (
          <option key={tenant.id} value={tenant.id}>
            {t("tenant.option", { name: tenant.name, role: roleLabel(t, tenant.role) })}
          </option>
        ))}
      </Select>
      {action.error ? <ErrorDetails error={action.error} title={t("tenant.switchFailed")} /> : null}
    </div>
  );
}

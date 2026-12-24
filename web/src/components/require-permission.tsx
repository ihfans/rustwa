import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { PageHeader } from "@/components/page-header";
import { RequireTenant } from "@/components/require-tenant";
import { Alert } from "@/components/ui/alert";
import { useCan } from "@/lib/session";

/** Render a workspace page only for people with the permission. The server always decides. */
export function RequirePermission({
  permission,
  title,
  children,
}: {
  permission: string;
  title: string;
  children: (tenantId: string) => ReactNode;
}) {
  const { t } = useTranslation();
  const allowed = useCan()(permission);
  return (
    <RequireTenant>
      {(_me, tenant) =>
        allowed ? (
          children(tenant.id)
        ) : (
          <div className="flex flex-col gap-4">
            <PageHeader title={title} />
            <Alert>{t("errors.noAccess")}</Alert>
          </div>
        )
      }
    </RequireTenant>
  );
}

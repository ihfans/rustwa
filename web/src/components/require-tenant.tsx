import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Alert } from "@/components/ui/alert";
import type { Me } from "@/lib/auth";
import { useMe } from "@/lib/session";

/** Render a workspace page only when a workspace is active. */
export function RequireTenant({
  children,
}: {
  children: (me: Me, tenant: NonNullable<Me["tenant"]>) => ReactNode;
}) {
  const { t } = useTranslation();
  const me = useMe();
  if (!me) return null;
  if (!me.tenant) return <Alert>{t("tenant.noneDescription")}</Alert>;
  return children(me, me.tenant);
}

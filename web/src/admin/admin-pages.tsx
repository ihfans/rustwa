import { useTranslation } from "react-i18next";
import { ComingSoon } from "@/components/coming-soon";
import { SystemStatusPanel } from "@/pages/status";

export { AdminAuditPage } from "./admin-audit";
export { AdminTenantDetailPage } from "./admin-tenant-detail";
export { AdminTenantsPage } from "./admin-tenants";
export { AdminUsersPage } from "./admin-users";

export function AdminOverviewPage() {
  const { t } = useTranslation();
  return <ComingSoon title={t("admin.nav.overview")} />;
}
export function AdminSessionsPage() {
  const { t } = useTranslation();
  return <ComingSoon title={t("admin.nav.sessions")} />;
}
export function AdminCampaignsPage() {
  const { t } = useTranslation();
  return <ComingSoon title={t("admin.nav.campaignsAbuse")} />;
}
/** Kesehatan Sistem: reuses the live health/version panel until /admin/v1 health exists. */
export function AdminHealthPage() {
  const { t } = useTranslation();
  return (
    <div className="flex flex-col gap-4">
      <h1 className="text-2xl font-semibold tracking-tight">{t("admin.nav.systemHealth")}</h1>
      <SystemStatusPanel />
    </div>
  );
}
export function AdminSecurityPage() {
  const { t } = useTranslation();
  return <ComingSoon title={t("admin.nav.security")} />;
}

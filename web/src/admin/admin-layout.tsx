import { Link } from "@tanstack/react-router";
import {
  ArrowLeft,
  Building2,
  HeartPulse,
  LayoutDashboard,
  Megaphone,
  ScrollText,
  ShieldCheck,
  Smartphone,
  Users,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import { AccountPanel } from "@/components/layout/account-panel";
import { AppShell, type NavItem } from "@/components/layout/app-shell";
import { useCan } from "@/lib/session";

/**
 * Super Admin panel shell. Loaded lazily in its own chunk.
 * Authorization is enforced by the backend (`/admin/v1`), not by this UI;
 * the menu only leaves out pages that would answer "no access".
 */
export function AdminLayout() {
  const { t } = useTranslation();
  const can = useCan();
  const all: (NavItem & { permission?: string })[] = [
    { to: "/admin", label: t("admin.nav.overview"), icon: LayoutDashboard, exact: true },
    {
      to: "/admin/tenants",
      label: t("admin.nav.tenants"),
      icon: Building2,
      permission: "platform.tenant.read",
    },
    {
      to: "/admin/users",
      label: t("admin.nav.users"),
      icon: Users,
      permission: "platform.user.read",
    },
    {
      to: "/admin/sessions",
      label: t("admin.nav.sessions"),
      icon: Smartphone,
      permission: "platform.tenant.read",
    },
    {
      to: "/admin/campaigns",
      label: t("admin.nav.campaignsAbuse"),
      icon: Megaphone,
      permission: "platform.tenant.read",
    },
    { to: "/admin/health", label: t("admin.nav.systemHealth"), icon: HeartPulse },
    {
      to: "/admin/security",
      label: t("admin.nav.security"),
      icon: ShieldCheck,
      permission: "platform.security",
    },
    {
      to: "/admin/audit",
      label: t("admin.nav.audit"),
      icon: ScrollText,
      permission: "platform.security",
    },
  ];
  const items = all.filter(({ permission }) => !permission || can(permission));
  return (
    <AppShell
      title={t("admin.title")}
      navLabel={t("admin.navLabel")}
      items={items}
      navFooter={<AccountPanel />}
      footerExtra={
        <Link
          to="/"
          className="inline-flex items-center gap-1 underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-ring"
        >
          <ArrowLeft aria-hidden="true" className="size-3.5 rtl:rotate-180" />
          {t("admin.backToDashboard")}
        </Link>
      }
    />
  );
}

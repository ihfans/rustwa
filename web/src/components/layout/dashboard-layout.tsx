import { Link } from "@tanstack/react-router";
import {
  Activity,
  BarChart3,
  Bot,
  ContactRound,
  FileText,
  History,
  House,
  KeyRound,
  Megaphone,
  Settings,
  Smartphone,
  Users,
  Webhook,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import { AppShell, type NavItem } from "./app-shell";

export function DashboardLayout() {
  const { t } = useTranslation();
  const items: NavItem[] = [
    { to: "/", label: t("nav.home"), icon: House, exact: true },
    { to: "/sessions", label: t("nav.sessions"), icon: Smartphone },
    { to: "/contacts", label: t("nav.contacts"), icon: ContactRound },
    { to: "/campaigns", label: t("nav.campaigns"), icon: Megaphone },
    { to: "/templates", label: t("nav.templates"), icon: FileText },
    { to: "/history", label: t("nav.history"), icon: History },
    { to: "/auto-reply", label: t("nav.autoReply"), icon: Bot },
    { to: "/webhooks", label: t("nav.webhooks"), icon: Webhook },
    { to: "/api-keys", label: t("nav.apiKeys"), icon: KeyRound },
    { to: "/users", label: t("nav.users"), icon: Users },
    { to: "/usage", label: t("nav.usage"), icon: BarChart3 },
    { to: "/settings", label: t("nav.settings"), icon: Settings },
  ];
  return (
    <AppShell
      title={t("common.appName")}
      navLabel={t("nav.main")}
      items={items}
      footerExtra={
        <Link
          to="/status"
          className="inline-flex items-center gap-1 underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-ring"
        >
          <Activity aria-hidden="true" className="size-3.5" />
          {t("nav.status")}
        </Link>
      }
    />
  );
}

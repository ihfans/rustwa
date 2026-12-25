import { Link } from "@tanstack/react-router";
import {
  Activity,
  BarChart3,
  Bell,
  Bot,
  ContactRound,
  FileText,
  History,
  House,
  KeyRound,
  Megaphone,
  ScrollText,
  Settings,
  Smartphone,
  Users,
  Webhook,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import { Alert } from "@/components/ui/alert";
import { useCan, useMe } from "@/lib/session";
import { AccountPanel } from "./account-panel";
import { AppShell, type NavItem } from "./app-shell";
import { NotificationBell } from "./notification-bell";
import { TenantSwitcher } from "./tenant-switcher";

export function DashboardLayout() {
  const { t } = useTranslation();
  const me = useMe();
  const can = useCan();
  const items: NavItem[] = [
    { to: "/", label: t("nav.home"), icon: House, exact: true },
    ...(can("session.read")
      ? [{ to: "/sessions", label: t("nav.sessions"), icon: Smartphone } as const]
      : []),
    { to: "/contacts", label: t("nav.contacts"), icon: ContactRound },
    { to: "/campaigns", label: t("nav.campaigns"), icon: Megaphone },
    { to: "/templates", label: t("nav.templates"), icon: FileText },
    { to: "/history", label: t("nav.history"), icon: History },
    { to: "/auto-reply", label: t("nav.autoReply"), icon: Bot },
    ...(can("session.read")
      ? [{ to: "/notifications", label: t("nav.notifications"), icon: Bell } as const]
      : []),
    ...(can("webhook.manage")
      ? [{ to: "/webhooks", label: t("nav.webhooks"), icon: Webhook } as const]
      : []),
    ...(can("api_key.manage")
      ? [{ to: "/api-keys", label: t("nav.apiKeys"), icon: KeyRound } as const]
      : []),
    { to: "/users", label: t("nav.users"), icon: Users },
    ...(can("audit.read")
      ? [{ to: "/audit", label: t("nav.audit"), icon: ScrollText } as const]
      : []),
    { to: "/usage", label: t("nav.usage"), icon: BarChart3 },
    { to: "/settings", label: t("nav.settings"), icon: Settings },
  ];
  return (
    <AppShell
      title={t("common.appName")}
      navLabel={t("nav.main")}
      items={items}
      headerExtra={
        me?.tenant && can("session.read") ? (
          <NotificationBell key={me.tenant.id} tenantId={me.tenant.id} />
        ) : null
      }
      navHeader={<TenantSwitcher />}
      navFooter={<AccountPanel showAdminLink />}
      notice={
        me?.tenant?.status === "suspended" ? (
          <Alert tone="error" className="mb-4">
            {t("tenant.suspendedNotice")}
          </Alert>
        ) : me?.tenant?.require_2fa && !me.session.mfa_method ? (
          <Alert tone="error" className="mb-4">
            {t("mfa.workspaceNotice")}{" "}
            <Link to="/settings" className="font-medium underline underline-offset-2">
              {t("mfa.openSettings")}
            </Link>
          </Alert>
        ) : null
      }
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

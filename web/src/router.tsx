import type { QueryClient } from "@tanstack/react-query";
import {
  createRootRouteWithContext,
  createRoute,
  createRouter,
  lazyRouteComponent,
  Outlet,
  type RouterHistory,
  redirect,
  useMatches,
} from "@tanstack/react-router";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { ComingSoon } from "@/components/coming-soon";
import { DashboardLayout } from "@/components/layout/dashboard-layout";
import { PublicLayout } from "@/components/layout/public-layout";
import { RouteError } from "@/components/route-error";
import { validateAuditSearch, validateUserSearch } from "@/lib/admin-search";
import { captureLinkToken } from "@/lib/link-token";
import { validateLoginSearch } from "@/lib/redirect";
import { hasActiveSession, requirePlatformRole, requireSession } from "@/lib/session";
import { ApiKeysPage } from "@/pages/api-keys";
import { AuditPage } from "@/pages/audit";
import { HomePage } from "@/pages/home";
import { InvitePage } from "@/pages/invite";
import { LoginPage } from "@/pages/login";
import { NotFoundPage } from "@/pages/not-found";
import { NotificationChannelsPage } from "@/pages/notification-channels";
import { NotificationsPage } from "@/pages/notifications";
import { ForgotPasswordPage, ResetPasswordPage } from "@/pages/password-reset";
import { SessionDetailPage } from "@/pages/session-detail";
import { SessionsPage } from "@/pages/sessions";
import { SettingsPage } from "@/pages/settings";
import { SetupPage } from "@/pages/setup";
import { StatusPage } from "@/pages/status";
import { UsersPage } from "@/pages/users";
import { WebhookDetailPage } from "@/pages/webhook-detail";
import { WebhooksPage } from "@/pages/webhooks";

/**
 * Code-based TanStack Router tree (chosen over file-based routing to avoid a
 * codegen step/plugin; revisit if the route count grows large).
 *
 *   /                      tenant dashboard (DashboardLayout), needs a login
 *   /login /setup /status  public pages (PublicLayout)
 *   /forgot-password /reset-password /invite  public pages for emailed links
 *   /admin/*               Super Admin panel - lazy-loaded, needs a platform role
 *
 * Guards only decide what to show; the server authorizes every request.
 */
export interface RouterContext {
  queryClient: QueryClient;
}

function PendingFallback() {
  const { t } = useTranslation();
  return (
    <p role="status" className="p-6 text-sm text-muted-foreground">
      {t("common.loading")}
    </p>
  );
}

const rootRoute = createRootRouteWithContext<RouterContext>()({
  component: Outlet,
  notFoundComponent: NotFoundPage,
});

// ---- Tenant dashboard -------------------------------------------------------
const dashboardRoute = createRoute({
  getParentRoute: () => rootRoute,
  id: "dashboard",
  beforeLoad: ({ context, location }) =>
    requireSession(context.queryClient, location.href).then(() => undefined),
  component: DashboardLayout,
});

const homeRoute = createRoute({
  getParentRoute: () => dashboardRoute,
  path: "/",
  component: HomePage,
});

type NavKey = "contacts" | "campaigns" | "templates" | "history" | "autoReply" | "usage";

/** Placeholder for modules built in later phases; title comes from route staticData. */
function ModuleComingSoon() {
  const { t } = useTranslation();
  const navKey = useMatches({ select: (matches) => matches.at(-1)?.staticData.navKey });
  return <ComingSoon title={navKey ? t(`nav.${navKey}`) : t("comingSoon.title")} />;
}

const moduleRoute = <TPath extends string>(path: TPath, navKey: NavKey) =>
  createRoute({
    getParentRoute: () => dashboardRoute,
    path,
    component: ModuleComingSoon,
    staticData: { navKey },
  });

const page = <TPath extends string>(path: TPath, component: () => ReactNode) =>
  createRoute({ getParentRoute: () => dashboardRoute, path, component });

const dashboardChildren = [
  homeRoute,
  moduleRoute("contacts", "contacts"),
  moduleRoute("campaigns", "campaigns"),
  moduleRoute("templates", "templates"),
  moduleRoute("history", "history"),
  moduleRoute("auto-reply", "autoReply"),
  moduleRoute("usage", "usage"),
  page("sessions", SessionsPage),
  page("sessions/$sessionId", SessionDetailPage),
  page("webhooks", WebhooksPage),
  page("webhooks/$webhookId", WebhookDetailPage),
  page("notifications", NotificationsPage),
  page("notifications/channels", NotificationChannelsPage),
  page("api-keys", ApiKeysPage),
  page("users", UsersPage),
  page("audit", AuditPage),
  page("settings", SettingsPage),
] as const;

// ---- Public pages -----------------------------------------------------------
const publicRoute = createRoute({
  getParentRoute: () => rootRoute,
  id: "public",
  component: PublicLayout,
});
const loginRoute = createRoute({
  getParentRoute: () => publicRoute,
  path: "login",
  validateSearch: validateLoginSearch,
  beforeLoad: async ({ context, search }) => {
    if (await hasActiveSession(context.queryClient)) {
      throw redirect({ href: search.redirect ?? "/" });
    }
  },
  component: LoginPage,
});
const setupRoute = createRoute({
  getParentRoute: () => publicRoute,
  path: "setup",
  component: SetupPage,
});
const forgotPasswordRoute = createRoute({
  getParentRoute: () => publicRoute,
  path: "forgot-password",
  component: ForgotPasswordPage,
});
const resetPasswordRoute = createRoute({
  getParentRoute: () => publicRoute,
  path: "reset-password",
  beforeLoad: ({ location }) => captureLinkToken("/reset-password", location.hash),
  component: ResetPasswordPage,
});
const inviteRoute = createRoute({
  getParentRoute: () => publicRoute,
  path: "invite",
  beforeLoad: async ({ context, location }) => {
    captureLinkToken("/invite", location.hash);
    return { signedIn: await hasActiveSession(context.queryClient) };
  },
  component: InvitePage,
});
const statusRoute = createRoute({
  getParentRoute: () => publicRoute,
  path: "status",
  component: StatusPage,
});

// ---- Super Admin panel (code-split) ----------------------------------------
const adminPages = () => import("@/admin/admin-pages");

const adminRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "admin",
  beforeLoad: ({ context, location }) => requirePlatformRole(context.queryClient, location.href),
  component: lazyRouteComponent(() => import("@/admin/admin-layout"), "AdminLayout"),
});
const adminChild = <TPath extends string>(
  path: TPath,
  exportName: keyof Awaited<ReturnType<typeof adminPages>>,
) =>
  createRoute({
    getParentRoute: () => adminRoute,
    path,
    component: lazyRouteComponent(adminPages, exportName),
  });

// Filters live in the URL, so a filtered list can be reloaded and shared.
const adminUsersRoute = createRoute({
  getParentRoute: () => adminRoute,
  path: "users",
  validateSearch: validateUserSearch,
  component: lazyRouteComponent(adminPages, "AdminUsersPage"),
});
const adminAuditRoute = createRoute({
  getParentRoute: () => adminRoute,
  path: "audit",
  validateSearch: validateAuditSearch,
  component: lazyRouteComponent(adminPages, "AdminAuditPage"),
});

const adminChildren = [
  adminChild("/", "AdminOverviewPage"),
  adminChild("tenants", "AdminTenantsPage"),
  adminChild("tenants/$tenantId", "AdminTenantDetailPage"),
  adminUsersRoute,
  adminChild("sessions", "AdminSessionsPage"),
  adminChild("campaigns", "AdminCampaignsPage"),
  adminChild("health", "AdminHealthPage"),
  adminChild("security", "AdminSecurityPage"),
  adminAuditRoute,
] as const;

export const routeTree = rootRoute.addChildren([
  dashboardRoute.addChildren([...dashboardChildren]),
  publicRoute.addChildren([
    loginRoute,
    setupRoute,
    forgotPasswordRoute,
    resetPasswordRoute,
    inviteRoute,
    statusRoute,
  ]),
  adminRoute.addChildren([...adminChildren]),
]);

export function createAppRouter(opts: { queryClient: QueryClient; history?: RouterHistory }) {
  return createRouter({
    routeTree,
    context: { queryClient: opts.queryClient },
    defaultPendingComponent: PendingFallback,
    defaultErrorComponent: RouteError,
    defaultPreload: "intent",
    scrollRestoration: true,
    ...(opts.history ? { history: opts.history } : {}),
  });
}

declare module "@tanstack/react-router" {
  interface StaticDataRouteOption {
    navKey?: NavKey;
  }
  interface Register {
    router: ReturnType<typeof createAppRouter>;
  }
}

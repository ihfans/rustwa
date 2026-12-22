import type { QueryClient } from "@tanstack/react-query";
import {
  createRootRouteWithContext,
  createRoute,
  createRouter,
  lazyRouteComponent,
  Outlet,
  type RouterHistory,
  useMatches,
} from "@tanstack/react-router";
import { useTranslation } from "react-i18next";
import { ComingSoon } from "@/components/coming-soon";
import { DashboardLayout } from "@/components/layout/dashboard-layout";
import { PublicLayout } from "@/components/layout/public-layout";
import { HomePage } from "@/pages/home";
import { LoginPage } from "@/pages/login";
import { NotFoundPage } from "@/pages/not-found";
import { SetupPage } from "@/pages/setup";
import { StatusPage } from "@/pages/status";

/**
 * Code-based TanStack Router tree (chosen over file-based routing to avoid a
 * codegen step/plugin; revisit if the route count grows large).
 *
 *   /                      tenant dashboard (DashboardLayout)
 *   /login /setup /status  public pages (PublicLayout)
 *   /admin/*               Super Admin panel — lazy-loaded, separate chunk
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
  component: DashboardLayout,
});

const homeRoute = createRoute({
  getParentRoute: () => dashboardRoute,
  path: "/",
  component: HomePage,
});

type NavKey =
  | "sessions"
  | "contacts"
  | "campaigns"
  | "templates"
  | "history"
  | "autoReply"
  | "webhooks"
  | "apiKeys"
  | "users"
  | "usage"
  | "settings";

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

const dashboardChildren = [
  homeRoute,
  moduleRoute("sessions", "sessions"),
  moduleRoute("contacts", "contacts"),
  moduleRoute("campaigns", "campaigns"),
  moduleRoute("templates", "templates"),
  moduleRoute("history", "history"),
  moduleRoute("auto-reply", "autoReply"),
  moduleRoute("webhooks", "webhooks"),
  moduleRoute("api-keys", "apiKeys"),
  moduleRoute("users", "users"),
  moduleRoute("usage", "usage"),
  moduleRoute("settings", "settings"),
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
  component: LoginPage,
});
const setupRoute = createRoute({
  getParentRoute: () => publicRoute,
  path: "setup",
  component: SetupPage,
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

const adminChildren = [
  adminChild("/", "AdminOverviewPage"),
  adminChild("tenants", "AdminTenantsPage"),
  adminChild("sessions", "AdminSessionsPage"),
  adminChild("campaigns", "AdminCampaignsPage"),
  adminChild("health", "AdminHealthPage"),
  adminChild("security", "AdminSecurityPage"),
  adminChild("audit", "AdminAuditPage"),
] as const;

export const routeTree = rootRoute.addChildren([
  dashboardRoute.addChildren([...dashboardChildren]),
  publicRoute.addChildren([loginRoute, setupRoute, statusRoute]),
  adminRoute.addChildren([...adminChildren]),
]);

export function createAppRouter(opts: { queryClient: QueryClient; history?: RouterHistory }) {
  return createRouter({
    routeTree,
    context: { queryClient: opts.queryClient },
    defaultPendingComponent: PendingFallback,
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

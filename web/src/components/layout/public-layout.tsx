import { Link, Outlet } from "@tanstack/react-router";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { BrandLogo } from "@/components/brand-logo";
import { LanguageSwitcher } from "@/components/language-switcher";
import { PoweredBy } from "@/components/powered-by";
import { ThemeToggle } from "@/components/theme-toggle";

/** Header, centred main area and footer with the badge, without navigation. */
export function PublicFrame({ children }: { children: ReactNode }) {
  const { t } = useTranslation();
  return (
    <div className="flex min-h-dvh flex-col">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:start-2 focus:top-2 focus:z-50 focus:rounded-md focus:bg-primary focus:px-3 focus:py-2 focus:text-primary-foreground"
      >
        {t("common.skipToContent")}
      </a>
      <header className="flex h-14 items-center gap-2 px-4">
        <BrandLogo />
        <span className="text-base font-semibold tracking-tight">{t("common.appName")}</span>
        <div className="ms-auto flex items-center gap-2">
          <LanguageSwitcher />
          <ThemeToggle />
        </div>
      </header>
      <main
        id="main-content"
        tabIndex={-1}
        className="flex flex-1 items-start justify-center px-4 py-8 focus:outline-none sm:items-center"
      >
        {children}
      </main>
      <footer className="flex flex-wrap items-center justify-center gap-4 px-4 py-4 text-xs text-muted-foreground">
        <Link
          to="/status"
          className="underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-ring"
        >
          {t("nav.status")}
        </Link>
        <PoweredBy />
      </footer>
    </div>
  );
}

/** Layout for unauthenticated pages: login, setup, system status. */
export function PublicLayout() {
  return (
    <PublicFrame>
      <Outlet />
    </PublicFrame>
  );
}

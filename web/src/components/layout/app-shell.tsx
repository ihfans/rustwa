import { Link, type LinkProps, Outlet } from "@tanstack/react-router";
import type { LucideIcon } from "lucide-react";
import { Menu, X } from "lucide-react";
import { type ReactNode, useEffect, useId, useState } from "react";
import { useTranslation } from "react-i18next";
import { BrandLogo } from "@/components/brand-logo";
import { LanguageSwitcher } from "@/components/language-switcher";
import { PoweredBy } from "@/components/powered-by";
import { ThemeToggle } from "@/components/theme-toggle";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

export interface NavItem {
  to: LinkProps["to"];
  label: string;
  icon: LucideIcon;
  exact?: boolean;
}

/**
 * Shared shell for the tenant dashboard and the admin panel:
 * skip link, header, sidebar navigation (drawer on mobile), main, footer with badge.
 */
export function AppShell({
  title,
  navLabel,
  items,
  navHeader,
  navFooter,
  headerExtra,
  notice,
  footerExtra,
}: {
  title: string;
  navLabel: string;
  items: NavItem[];
  /** Rendered above and below the menu items, also inside the mobile drawer. */
  navHeader?: ReactNode;
  navFooter?: ReactNode;
  /** Shown in the header before the language and theme controls. */
  headerExtra?: ReactNode;
  /** Shown above every page, for example when the workspace is suspended. */
  notice?: ReactNode;
  footerExtra?: ReactNode;
}) {
  const { t } = useTranslation();
  const [open, setOpen] = useState(false);
  const navId = useId();

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open]);

  return (
    <div className="flex min-h-dvh flex-col">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:start-2 focus:top-2 focus:z-50 focus:rounded-md focus:bg-primary focus:px-3 focus:py-2 focus:text-primary-foreground"
      >
        {t("common.skipToContent")}
      </a>
      <header className="sticky top-0 z-30 flex h-14 items-center gap-2 border-b bg-card/95 px-3 backdrop-blur sm:px-4">
        <Button
          variant="ghost"
          size="icon"
          className="md:hidden"
          aria-controls={navId}
          aria-expanded={open}
          aria-label={open ? t("common.closeMenu") : t("common.openMenu")}
          onClick={() => setOpen((v) => !v)}
        >
          {open ? <X aria-hidden="true" /> : <Menu aria-hidden="true" />}
        </Button>
        <BrandLogo />
        <span className="truncate text-base font-semibold tracking-tight">{title}</span>
        <div className="ms-auto flex items-center gap-1 sm:gap-2">
          {headerExtra}
          <LanguageSwitcher />
          <ThemeToggle />
        </div>
      </header>
      <div className="flex flex-1">
        <nav
          id={navId}
          aria-label={navLabel}
          className={cn(
            "border-e bg-card md:sticky md:top-14 md:block md:h-[calc(100dvh-3.5rem)] md:w-60 md:shrink-0 md:overflow-y-auto",
            open ? "fixed inset-x-0 bottom-0 top-14 z-20 block overflow-y-auto" : "hidden",
          )}
        >
          {navHeader ? <div className="border-b p-3">{navHeader}</div> : null}
          <ul className="flex flex-col gap-0.5 p-3">
            {items.map((item) => (
              <li key={String(item.to)}>
                <Link
                  to={item.to}
                  activeOptions={{ exact: item.exact ?? false }}
                  onClick={() => setOpen(false)}
                  className="flex items-center gap-3 rounded-md px-3 py-2 text-sm text-muted-foreground transition-colors hover:bg-muted hover:text-foreground focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring data-[status=active]:bg-accent data-[status=active]:font-medium data-[status=active]:text-accent-foreground"
                >
                  <item.icon aria-hidden="true" className="size-4 shrink-0" />
                  <span>{item.label}</span>
                </Link>
              </li>
            ))}
          </ul>
          {navFooter ? <div className="border-t p-3">{navFooter}</div> : null}
        </nav>
        <div className="flex min-w-0 flex-1 flex-col">
          <main id="main-content" tabIndex={-1} className="flex-1 p-4 focus:outline-none sm:p-6">
            {notice}
            <Outlet />
          </main>
          <footer className="flex flex-wrap items-center justify-between gap-3 border-t px-4 py-3 text-xs text-muted-foreground sm:px-6">
            <div className="flex items-center gap-3">{footerExtra}</div>
            <PoweredBy />
          </footer>
        </div>
      </div>
    </div>
  );
}

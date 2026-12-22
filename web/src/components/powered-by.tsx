import { useTranslation } from "react-i18next";
import { cn } from "@/lib/utils";

/**
 * Attribution badge "by:sumberdev".
 * Must be rendered in the tenant dashboard footer, admin panel footer, login
 * page, setup page and other public pages. Only hidden with a valid signed
 * white-label license (not implemented yet - always rendered).
 */
export const POWERED_BY_TEXT = "by:sumberdev";
export const POWERED_BY_HREF = "https://sumberdev.com/?ref=rustwa&utm_source=badge";

type Variant = "auto" | "light" | "dark";

const variants: Record<Variant, string> = {
  // auto follows the active theme; colours chosen for WCAG AA (≥ 4.5:1).
  auto: "border-slate-300 bg-white text-slate-700 hover:text-slate-900 dark:border-slate-600 dark:bg-slate-900 dark:text-slate-200 dark:hover:text-white",
  light: "border-slate-300 bg-white text-slate-700 hover:text-slate-900",
  dark: "border-slate-600 bg-slate-900 text-slate-200 hover:text-white",
};

export function PoweredBy({
  variant = "auto",
  className,
}: {
  variant?: Variant;
  className?: string;
}) {
  const { t } = useTranslation();
  return (
    <a
      href={POWERED_BY_HREF}
      target="_blank"
      rel="noopener"
      title={t("common.poweredByLabel")}
      data-testid="powered-by"
      className={cn(
        "inline-flex items-center rounded-full border px-2.5 py-0.5 font-mono text-xs font-medium tracking-tight underline-offset-2 transition-colors hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring",
        variants[variant],
        className,
      )}
    >
      {POWERED_BY_TEXT}
      <span className="sr-only"> {t("common.opensInNewTab")}</span>
    </a>
  );
}

import { useTranslation } from "react-i18next";
import { currentLanguage } from "@/i18n";

/** Format a count or limit in the user's language; null means unlimited. */
export function useFormatLimit(): (value: number | null) => string {
  const { t, i18n } = useTranslation();
  const format = new Intl.NumberFormat(i18n.resolvedLanguage ?? currentLanguage());
  return (value) => (value === null ? t("quotas.unlimited") : format.format(value));
}

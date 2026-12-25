import { useTranslation } from "react-i18next";
import { currentLanguage } from "@/i18n";
import { isByteQuota } from "./labels";
import { useFormatBytes } from "./use-format-bytes";

/** Format a count, or a size when the quota key is in bytes; null means unlimited. */
export function useFormatLimit(): (value: number | null, key?: string) => string {
  const { t, i18n } = useTranslation();
  const formatBytes = useFormatBytes();
  const format = new Intl.NumberFormat(i18n.resolvedLanguage ?? currentLanguage());
  return (value, key = "") => {
    if (value === null) return t("quotas.unlimited");
    return isByteQuota(key) ? formatBytes(value) : format.format(value);
  };
}

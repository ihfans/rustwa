import { useTranslation } from "react-i18next";
import { currentLanguage } from "@/i18n";

const UNITS = ["b", "kib", "mib", "gib", "tib"] as const;

/** Format a size in the largest fitting binary unit, in the user's language. */
export function useFormatBytes(): (bytes: number) => string {
  const { t, i18n } = useTranslation();
  const format = new Intl.NumberFormat(i18n.resolvedLanguage ?? currentLanguage(), {
    maximumFractionDigits: 1,
  });
  return (bytes) => {
    let value = bytes;
    let unit = 0;
    // Compare the rounded value, so that a size just below 1 MiB does not read "1,024 KiB".
    while (Math.round(value * 10) / 10 >= 1_024 && unit < UNITS.length - 1) {
      value /= 1_024;
      unit += 1;
    }
    return t(`common.bytes.${UNITS[unit] ?? "b"}`, { value: format.format(value) });
  };
}

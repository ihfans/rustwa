import { useCallback } from "react";
import { useTranslation } from "react-i18next";
import { currentLanguage } from "@/i18n";
import { useMe } from "./session";

/** Format an RFC 3339 timestamp in the user's language and time zone. */
export function useFormatDate(): (iso: string) => string {
  const timeZone = useMe()?.user.timezone;
  const { i18n } = useTranslation();
  const language = i18n.resolvedLanguage ?? currentLanguage();
  return useCallback(
    (iso) => {
      const date = new Date(iso);
      if (Number.isNaN(date.getTime())) return iso;
      const options: Intl.DateTimeFormatOptions = { dateStyle: "medium", timeStyle: "short" };
      try {
        return new Intl.DateTimeFormat(language, { ...options, timeZone }).format(date);
      } catch {
        // Unknown time zone name: use the browser's zone.
        return new Intl.DateTimeFormat(language, options).format(date);
      }
    },
    [language, timeZone],
  );
}

import { Radio, RefreshCw } from "lucide-react";
import { useTranslation } from "react-i18next";
import type { StreamState } from "@/lib/event-stream";

/** Whether changes arrive by themselves or by asking every few seconds. */
export function LiveIndicator({ state }: { state: StreamState }) {
  const { t } = useTranslation();
  const live = state === "live";
  const Icon = live ? Radio : RefreshCw;
  return (
    <p className="inline-flex items-center gap-1.5 text-xs text-muted-foreground">
      <Icon aria-hidden="true" className="size-3.5" />
      {live ? t("waSessions.live") : t("waSessions.polling")}
    </p>
  );
}

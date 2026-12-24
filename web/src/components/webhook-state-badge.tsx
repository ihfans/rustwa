import { CircleAlert, CircleCheck, CirclePause } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Badge } from "@/components/ui/badge";
import type { Webhook } from "@/lib/webhooks-api";

export function WebhookStateBadge({ webhook }: { webhook: Webhook }) {
  const { t } = useTranslation();
  const state = webhook.enabled
    ? webhook.failing_since
      ? "struggling"
      : "active"
    : webhook.disabled_reason === "failing"
      ? "disabledFailing"
      : "disabled";
  const Icon = state === "active" ? CircleCheck : state === "disabled" ? CirclePause : CircleAlert;
  const tone = state === "active" ? "success" : state === "disabled" ? "neutral" : "danger";
  return (
    <Badge tone={tone} className="gap-1">
      <Icon aria-hidden="true" className="size-3.5" />
      {t(`webhooks.state.${state}`)}
    </Badge>
  );
}

export function EventList({ events }: { events: string[] }) {
  const { t } = useTranslation();
  if (events.includes("*")) return <span>{t("webhooks.allEvents")}</span>;
  return (
    <ul className="flex max-w-md flex-wrap gap-1">
      {events.map((event) => (
        <li key={event}>
          <Badge className="font-mono">{event}</Badge>
        </li>
      ))}
    </ul>
  );
}

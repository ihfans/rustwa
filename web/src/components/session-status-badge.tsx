import {
  CircleAlert,
  CircleCheck,
  CircleDashed,
  CirclePause,
  LoaderCircle,
  type LucideIcon,
  Smartphone,
} from "lucide-react";
import type { ComponentProps } from "react";
import { useTranslation } from "react-i18next";
import { Badge } from "@/components/ui/badge";
import { sessionStatusLabel } from "@/lib/labels";

const looks: Record<string, [NonNullable<ComponentProps<typeof Badge>["tone"]>, LucideIcon]> = {
  CREATED: ["neutral", CircleDashed],
  INITIALIZING: ["neutral", LoaderCircle],
  WAITING_FOR_PAIRING: ["neutral", Smartphone],
  CONNECTING: ["neutral", LoaderCircle],
  CONNECTED: ["success", CircleCheck],
  DISCONNECTED: ["danger", CircleAlert],
  RECONNECTING: ["neutral", LoaderCircle],
  AUTHENTICATION_REQUIRED: ["danger", CircleAlert],
  DEGRADED: ["danger", CircleAlert],
  FAILED: ["danger", CircleAlert],
  BANNED_OR_LOGGED_OUT: ["danger", CircleAlert],
  STOPPING: ["neutral", LoaderCircle],
  STOPPED: ["neutral", CirclePause],
};

/** Icon and words, so the state never depends on color alone. */
export function SessionStatusBadge({ status }: { status: string }) {
  const { t } = useTranslation();
  const [tone, Icon] = looks[status] ?? ["neutral", CircleDashed];
  return (
    <Badge tone={tone} className="gap-1">
      <Icon aria-hidden="true" className="size-3.5" />
      {sessionStatusLabel(t, status)}
    </Badge>
  );
}

/** Marks sessions that only imitate WhatsApp. */
export function ProviderName({ provider, simulated }: { provider: string; simulated: boolean }) {
  const { t } = useTranslation();
  return (
    <span className="inline-flex flex-wrap items-center gap-2">
      {t(`waSessions.providers.${provider}` as never, { defaultValue: provider }) as string}
      {simulated ? <Badge>{t("waSessions.simulated")}</Badge> : null}
    </span>
  );
}

import { useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { ArrowLeft, Plus } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { ConfirmDialog } from "@/components/confirm-dialog";
import { DateTime } from "@/components/date-time";
import { ErrorDetails } from "@/components/error-details";
import { Fact } from "@/components/fact";
import { PageHeader } from "@/components/page-header";
import { PagedList } from "@/components/paged-list";
import { ReportedErrorText } from "@/components/reported-error";
import { RequirePermission } from "@/components/require-permission";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { notificationEventLabel } from "@/lib/labels";
import {
  type ChannelTest,
  deleteChannel,
  fetchChannels,
  MAX_CHANNELS,
  type NotificationChannel,
  testChannel,
  updateChannel,
} from "@/lib/notifications-api";
import { usePagedQuery } from "@/lib/paging";
import { useCan } from "@/lib/session";
import { tenantKeys } from "@/lib/tenant-api";
import { useAction } from "@/lib/use-action";
import {
  CreateChannelDialog,
  EditChannelDialog,
  ReplaceDestinationDialog,
} from "./notification-channel-form";

export function NotificationChannelsPage() {
  const { t } = useTranslation();
  return (
    <RequirePermission permission="notification.manage" title={t("notificationChannels.title")}>
      {(tenantId) => <ChannelList key={tenantId} tenantId={tenantId} />}
    </RequirePermission>
  );
}

function ChannelList({ tenantId }: { tenantId: string }) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const canReadInbox = useCan()("session.read");
  const key = tenantKeys.notificationChannels(tenantId);
  const query = usePagedQuery(key, fetchChannels);
  const [creating, setCreating] = useState(false);
  const full = (query.data?.pages[0]?.items.length ?? 0) >= MAX_CHANNELS;
  const refresh = () => void queryClient.invalidateQueries({ queryKey: key });

  return (
    <div className="flex flex-col gap-4">
      {canReadInbox ? (
        <Link
          to="/notifications"
          className="inline-flex items-center gap-1 self-start text-sm underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-ring"
        >
          <ArrowLeft aria-hidden="true" className="size-3.5 rtl:rotate-180" />
          {t("notificationChannels.back")}
        </Link>
      ) : null}
      <PageHeader
        title={t("notificationChannels.title")}
        description={t("notificationChannels.description")}
        action={
          <Button disabled={full} onClick={() => setCreating(true)}>
            <Plus aria-hidden="true" />
            {t("notificationChannels.create")}
          </Button>
        }
      />
      {full ? (
        <p className="text-sm">{t("notificationChannels.full", { max: MAX_CHANNELS })}</p>
      ) : null}
      <PagedList query={query} empty={t("notificationChannels.empty")}>
        {(channels) => (
          <ul className="flex flex-col gap-4">
            {channels.map((channel) => (
              <li key={channel.id}>
                <ChannelCard channel={channel} onChanged={refresh} />
              </li>
            ))}
          </ul>
        )}
      </PagedList>
      {creating ? (
        <CreateChannelDialog
          onSaved={() => {
            setCreating(false);
            refresh();
          }}
          onClose={() => setCreating(false)}
        />
      ) : null}
    </div>
  );
}

function ChannelCard({
  channel,
  onChanged,
}: {
  channel: NotificationChannel;
  onChanged: () => void;
}) {
  const { t } = useTranslation();
  const [dialog, setDialog] = useState<"edit" | "replace" | "disable" | "delete" | null>(null);
  const [tested, setTested] = useState<ChannelTest | null>(null);
  const test = useAction(() => testChannel(channel.id));
  const enable = useAction(() => updateChannel(channel.id, { enabled: true }));
  const close = () => setDialog(null);
  const saved = () => {
    close();
    setTested(null);
    onChanged();
  };
  // Every card has the same buttons, so their names say which channel they belong to.
  const named = (action: string) =>
    t("notificationChannels.actionNamed", { action, name: channel.name });

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2">
          <bdi className="break-words">{channel.name}</bdi>
          <Badge tone={!channel.enabled ? "neutral" : channel.last_error ? "danger" : "success"}>
            {!channel.enabled
              ? t("notificationChannels.state.disabled")
              : channel.last_error
                ? t("notificationChannels.state.failing")
                : t("notificationChannels.state.active")}
          </Badge>
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-sm">
          <Fact label={t("notificationChannels.type")}>
            {
              t(`notificationChannels.types.${channel.type}` as never, {
                defaultValue: channel.type,
              }) as string
            }
          </Fact>
          <Fact label={t("notificationChannels.destination")}>
            <bdi className="break-all">{channel.destination}</bdi>
          </Fact>
          <Fact label={t("notificationChannels.events")}>
            <ul className="flex flex-wrap gap-1">
              {channel.events.map((event) => (
                <li key={event}>
                  <Badge>{notificationEventLabel(t, event)}</Badge>
                </li>
              ))}
            </ul>
          </Fact>
          <Fact label={t("notificationChannels.lastSuccess")}>
            <DateTime value={channel.last_success_at} fallback={t("common.never")} />
          </Fact>
          {channel.last_failure_at ? (
            <Fact label={t("notificationChannels.lastFailure")}>
              <DateTime value={channel.last_failure_at} />
            </Fact>
          ) : null}
          {channel.last_error ? (
            <Fact label={t("notificationChannels.lastError")}>
              <ReportedErrorText code={channel.last_error} />
            </Fact>
          ) : null}
        </dl>
        <div className="flex flex-wrap gap-2">
          <Button
            variant="outline"
            size="sm"
            aria-label={named(t("notificationChannels.test"))}
            aria-disabled={test.pending || undefined}
            onClick={async () => {
              setTested(null);
              const result = await test.run();
              if (!result.ok) return;
              setTested(result.data);
              onChanged();
            }}
          >
            {test.pending ? t("common.working") : t("notificationChannels.test")}
          </Button>
          <Button
            variant="outline"
            size="sm"
            aria-label={named(t("notificationChannels.edit"))}
            onClick={() => setDialog("edit")}
          >
            {t("notificationChannels.edit")}
          </Button>
          <Button
            variant="outline"
            size="sm"
            aria-label={named(t("notificationChannels.replace"))}
            onClick={() => setDialog("replace")}
          >
            {t("notificationChannels.replace")}
          </Button>
          {channel.enabled ? (
            <Button
              variant="outline"
              size="sm"
              aria-label={named(t("notificationChannels.disable"))}
              onClick={() => setDialog("disable")}
            >
              {t("notificationChannels.disable")}
            </Button>
          ) : (
            <Button
              variant="outline"
              size="sm"
              aria-label={named(t("notificationChannels.enable"))}
              aria-disabled={enable.pending || undefined}
              onClick={async () => {
                if ((await enable.run()).ok) onChanged();
              }}
            >
              {t("notificationChannels.enable")}
            </Button>
          )}
          <Button
            variant="outline"
            size="sm"
            aria-label={named(t("notificationChannels.delete"))}
            onClick={() => setDialog("delete")}
          >
            {t("notificationChannels.delete")}
          </Button>
        </div>
        {test.error ? <ErrorDetails error={test.error} title={t("errors.actionFailed")} /> : null}
        {enable.error ? (
          <ErrorDetails error={enable.error} title={t("errors.actionFailed")} />
        ) : null}
        <div role="status" className="text-sm empty:hidden">
          {!tested ? null : !tested.delivered ? (
            <>
              {t("notificationChannels.testFailed")}{" "}
              {tested.error ? <ReportedErrorText code={tested.error} /> : null}
            </>
          ) : channel.type === "email" ? (
            t("notificationChannels.testQueued")
          ) : (
            t("notificationChannels.testDelivered")
          )}
        </div>
      </CardContent>
      {dialog === "edit" ? (
        <EditChannelDialog channel={channel} onSaved={saved} onClose={close} />
      ) : null}
      {dialog === "replace" ? (
        <ReplaceDestinationDialog channel={channel} onSaved={saved} onClose={close} />
      ) : null}
      {dialog === "disable" ? (
        <ConfirmDialog
          title={named(t("notificationChannels.disable"))}
          description={t("notificationChannels.disableDescription")}
          confirmLabel={t("notificationChannels.disable")}
          onConfirm={() => updateChannel(channel.id, { enabled: false })}
          onSuccess={saved}
          onClose={close}
        />
      ) : null}
      {dialog === "delete" ? (
        <ConfirmDialog
          title={named(t("notificationChannels.delete"))}
          description={t("notificationChannels.deleteDescription")}
          confirmLabel={t("notificationChannels.delete")}
          onConfirm={() => deleteChannel(channel.id)}
          onSuccess={saved}
          onClose={close}
        />
      ) : null}
    </Card>
  );
}

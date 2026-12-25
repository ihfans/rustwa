import { useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { CircleAlert, Info, TriangleAlert } from "lucide-react";
import { useTranslation } from "react-i18next";
import { DateTime } from "@/components/date-time";
import { ErrorDetails } from "@/components/error-details";
import { PageHeader } from "@/components/page-header";
import { PagedList } from "@/components/paged-list";
import { ReportedErrorText } from "@/components/reported-error";
import { RequirePermission } from "@/components/require-permission";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { notificationEventLabel } from "@/lib/labels";
import {
  type AppNotification,
  fetchNotifications,
  markNotificationsRead,
  NOTIFICATION_POLL_MS,
  useUnreadCount,
} from "@/lib/notifications-api";
import { usePagedQuery } from "@/lib/paging";
import { useCan } from "@/lib/session";
import { pollDelay } from "@/lib/sessions-api";
import { tenantKeys } from "@/lib/tenant-api";
import { useAction } from "@/lib/use-action";

export function NotificationsPage() {
  const { t } = useTranslation();
  return (
    <RequirePermission permission="session.read" title={t("nav.notifications")}>
      {(tenantId) => <NotificationList key={tenantId} tenantId={tenantId} />}
    </RequirePermission>
  );
}

function NotificationList({ tenantId }: { tenantId: string }) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const canManage = useCan()("notification.manage");
  const unread = useUnreadCount(tenantId);
  const listKey = tenantKeys.notifications(tenantId);
  const query = usePagedQuery(listKey, fetchNotifications, (_items, error) =>
    pollDelay(error, NOTIFICATION_POLL_MS),
  );
  const items = query.data?.pages.flatMap((page) => page.items) ?? [];
  const newest = items[0];
  const nothingUnread = unread === 0 && items.every((item) => item.read);
  const markRead = useAction(markNotificationsRead);

  const markAll = async () => {
    if (!newest || nothingUnread) return;
    const result = await markRead.run(newest.id);
    if (!result.ok) return;
    // A count that was requested before the change must not overwrite the answer.
    const countKey = tenantKeys.unreadCount(tenantId);
    await queryClient.cancelQueries({ queryKey: countKey });
    queryClient.setQueryData(countKey, result.data);
    await queryClient.invalidateQueries({ queryKey: listKey });
  };

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title={t("nav.notifications")}
        description={t("notifications.description")}
        action={
          <div className="flex flex-wrap gap-2">
            {newest ? (
              <Button
                variant="outline"
                aria-disabled={markRead.pending || nothingUnread || undefined}
                onClick={() => void markAll()}
              >
                {markRead.pending ? t("common.working") : t("notifications.markAllRead")}
              </Button>
            ) : null}
            {canManage ? (
              <Button asChild variant="outline">
                <Link to="/notifications/channels">{t("notificationChannels.title")}</Link>
              </Button>
            ) : null}
          </div>
        }
      />
      {markRead.error ? (
        <ErrorDetails error={markRead.error} title={t("errors.actionFailed")} />
      ) : null}
      <PagedList query={query} empty={t("notifications.empty")}>
        {(notifications) => (
          <ul
            aria-label={t("nav.notifications")}
            className="flex flex-col divide-y rounded-lg border bg-card"
          >
            {notifications.map((notification) => (
              <NotificationItem key={notification.id} notification={notification} />
            ))}
          </ul>
        )}
      </PagedList>
    </div>
  );
}

const SEVERITY_ICONS = { info: Info, warning: TriangleAlert, critical: CircleAlert };

function NotificationItem({ notification }: { notification: AppNotification }) {
  const { t } = useTranslation();
  const Icon = SEVERITY_ICONS[notification.severity] ?? Info;
  return (
    <li className="flex items-start gap-3 p-4 text-sm">
      <Icon
        aria-hidden="true"
        className={
          notification.severity === "critical"
            ? "mt-0.5 size-4 shrink-0 text-destructive"
            : "mt-0.5 size-4 shrink-0 text-muted-foreground"
        }
      />
      <div className="flex min-w-0 flex-1 flex-col gap-1">
        <p className="flex flex-wrap items-center gap-2">
          <span className={notification.read ? undefined : "font-semibold"}>
            {notificationEventLabel(t, notification.type)}
          </span>
          {notification.severity === "info" ? null : (
            <Badge tone={notification.severity === "critical" ? "danger" : "neutral"}>
              {
                t(`notifications.severities.${notification.severity}` as never, {
                  defaultValue: notification.severity,
                }) as string
              }
            </Badge>
          )}
          {notification.read ? null : <Badge>{t("notifications.unread")}</Badge>}
        </p>
        <p className="break-words">
          <Subject notification={notification} />
        </p>
        {notification.reason ? (
          <p>
            <ReportedErrorText code={notification.reason} />
          </p>
        ) : null}
        <p className="text-xs text-muted-foreground">
          <DateTime value={notification.created_at} />
        </p>
      </div>
    </li>
  );
}

/** Name of the session or webhook, as a link when this person can open it. */
function Subject({ notification }: { notification: AppNotification }) {
  const canOpenWebhook = useCan()("webhook.manage");
  const name = <bdi>{notification.subject}</bdi>;
  const className = "underline underline-offset-2";
  if (notification.session_id) {
    return (
      <Link
        to="/sessions/$sessionId"
        params={{ sessionId: notification.session_id }}
        className={className}
      >
        {name}
      </Link>
    );
  }
  if (notification.webhook_id && canOpenWebhook) {
    return (
      <Link
        to="/webhooks/$webhookId"
        params={{ webhookId: notification.webhook_id }}
        className={className}
      >
        {name}
      </Link>
    );
  }
  return name;
}

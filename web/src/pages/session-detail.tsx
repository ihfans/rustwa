import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate, useParams } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { ConfirmDialog } from "@/components/confirm-dialog";
import { DateTime } from "@/components/date-time";
import { DetailPage } from "@/components/detail-page";
import { ErrorDetails } from "@/components/error-details";
import { Fact } from "@/components/fact";
import { LiveIndicator } from "@/components/live-indicator";
import { PageHeader } from "@/components/page-header";
import { ReportedErrorText } from "@/components/reported-error";
import { RequirePermission } from "@/components/require-permission";
import { ProviderName, SessionStatusBadge } from "@/components/session-status-badge";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { type EventEnvelope, type StreamState, useEventStream } from "@/lib/event-stream";
import { sessionStatusLabel } from "@/lib/labels";
import { useCan } from "@/lib/session";
import {
  connectSession,
  deleteSession,
  disconnectSession,
  fetchSession,
  fetchSessionStatus,
  normalizePhone,
  pollDelay,
  renameSession,
  requestPairingCode,
  restartSession,
  type WaSession,
} from "@/lib/sessions-api";
import { tenantKeys } from "@/lib/tenant-api";
import { useAction } from "@/lib/use-action";
import { PairingPanel } from "./session-pairing";
import { TestMessageCard } from "./session-test-message";

const POLL_MS = 5_000;
/** Also while live: a proxy can hold events back without closing the stream. */
const SAFETY_POLL_MS = 30_000;
const MAX_HISTORY = 50;

export function SessionDetailPage() {
  const { t } = useTranslation();
  const { sessionId } = useParams({ from: "/dashboard/sessions/$sessionId" });
  return (
    <RequirePermission permission="session.read" title={t("nav.sessions")}>
      {(tenantId) => (
        <SessionDetail key={`${tenantId} ${sessionId}`} tenantId={tenantId} sessionId={sessionId} />
      )}
    </RequirePermission>
  );
}

function SessionDetail({ tenantId, sessionId }: { tenantId: string; sessionId: string }) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const [history, setHistory] = useState<EventEnvelope[]>([]);
  const key = tenantKeys.session(tenantId, sessionId);
  const detailKey = [...key, "detail"];
  const refresh = () => queryClient.invalidateQueries({ queryKey: key });

  const stream = useEventStream(`/v1/sessions/${encodeURIComponent(sessionId)}/events`, tenantId, {
    check: () => fetchSessionStatus(sessionId),
    onEvent: (event) => {
      if (event.session_id !== sessionId) return;
      if (event.type.startsWith("session.")) {
        setHistory((current) => [event, ...current].slice(0, MAX_HISTORY));
        void refresh();
      } else if (typeof event.data.message_id === "string") {
        void queryClient.invalidateQueries({
          queryKey: tenantKeys.message(tenantId, event.data.message_id),
        });
      }
    },
    onResync: () => {
      void refresh();
      void queryClient.invalidateQueries({ queryKey: ["tenant", tenantId, "messages"] });
    },
  });
  const detail = useQuery({
    queryKey: detailKey,
    queryFn: ({ signal }) => fetchSession(sessionId, signal),
  });
  const status = useQuery({
    queryKey: [...key, "status"],
    queryFn: ({ signal }) => fetchSessionStatus(sessionId, signal),
    refetchInterval: ({ state }) =>
      pollDelay(state.error, stream === "live" ? SAFETY_POLL_MS : POLL_MS),
  });

  // The status report is what gets polled; use it when it is the newer of the two.
  const report = status.data;
  const reportIsNewer = report !== undefined && status.dataUpdatedAt >= detail.dataUpdatedAt;
  const outdated =
    reportIsNewer && detail.data !== undefined && detail.data.status !== report.status;
  const { refetch } = detail;
  useEffect(() => {
    // The number and name are only in the full session.
    if (outdated) void refetch();
  }, [outdated, refetch]);

  return (
    <DetailPage
      back="/sessions"
      backLabel={t("waSessions.back")}
      failedTitle={t("waSessions.loadFailed")}
      notFound={t("waSessions.notFound")}
      query={detail}
    >
      {(data) => (
        <SessionView
          tenantId={tenantId}
          session={reportIsNewer ? { ...data, ...report } : data}
          capabilities={report?.capabilities}
          stream={stream}
          history={history}
          onChanged={(session) => {
            if (session) queryClient.setQueryData(detailKey, session);
            void queryClient.invalidateQueries({ queryKey: tenantKeys.sessions(tenantId) });
          }}
        />
      )}
    </DetailPage>
  );
}

type OpenDialog = "rename" | "code" | "disconnect" | "delete";

function SessionView({
  tenantId,
  session,
  capabilities,
  stream,
  history,
  onChanged,
}: {
  tenantId: string;
  session: WaSession;
  /** Undefined until known. */
  capabilities: string[] | undefined;
  stream: StreamState;
  history: EventEnvelope[];
  onChanged: (session?: WaSession) => void;
}) {
  const { t } = useTranslation();
  const can = useCan();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const [dialog, setDialog] = useState<OpenDialog | null>(null);
  const close = () => setDialog(null);
  const command = useAction((run: (id: string) => Promise<WaSession>) => run(session.id));
  const wanted = session.desired_state === "running";
  const pairing = ["INITIALIZING", "WAITING_FOR_PAIRING"].includes(session.status);
  const help = t(`waSessions.statusHelp.${session.status}` as never, {
    defaultValue: "",
  }) as string;

  const run = async (action: (id: string) => Promise<WaSession>) => {
    const result = await command.run(action);
    if (result.ok) onChanged(result.data);
  };
  const done = (updated?: WaSession) => {
    close();
    onChanged(updated);
  };

  return (
    <>
      <PageHeader
        title={session.name}
        action={
          <div className="flex flex-wrap gap-2">
            {can("session.connect") && !wanted ? (
              <Button
                aria-disabled={command.pending || undefined}
                onClick={() => void run(connectSession)}
              >
                {t("waSessions.connect")}
              </Button>
            ) : null}
            {can("session.connect") &&
            !session.paired &&
            session.status !== "CONNECTED" &&
            capabilities?.includes("pairing_code") ? (
              <Button variant="outline" onClick={() => setDialog("code")}>
                {t("waSessions.useCode")}
              </Button>
            ) : null}
            {can("session.connect") && wanted ? (
              <>
                <Button
                  variant="outline"
                  aria-disabled={command.pending || undefined}
                  onClick={() => void run(restartSession)}
                >
                  {t("waSessions.restart")}
                </Button>
                <Button variant="outline" onClick={() => setDialog("disconnect")}>
                  {t("waSessions.disconnect")}
                </Button>
              </>
            ) : null}
            {can("session.create") ? (
              <Button variant="outline" onClick={() => setDialog("rename")}>
                {t("waSessions.rename")}
              </Button>
            ) : null}
            {can("session.delete") ? (
              <Button variant="outline" onClick={() => setDialog("delete")}>
                {t("waSessions.delete")}
              </Button>
            ) : null}
          </div>
        }
      />
      {session.simulated ? <Alert>{t("waSessions.sandboxHint")}</Alert> : null}
      {capabilities?.length === 0 ? <Alert>{t("waSessions.providerMissing")}</Alert> : null}
      {command.error ? (
        <ErrorDetails error={command.error} title={t("errors.actionFailed")} />
      ) : null}
      <Card>
        <CardContent className="flex flex-col gap-4 pt-5">
          <div role="status" className="flex flex-col items-start gap-1">
            <SessionStatusBadge status={session.status} />
            {help ? <p className="text-sm">{help}</p> : null}
          </div>
          <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-sm">
            <Fact label={t("waSessions.phone")}>
              {session.phone_number ? (
                <bdi>{session.phone_number}</bdi>
              ) : (
                <span className="text-muted-foreground">{t("waSessions.noPhone")}</span>
              )}
            </Fact>
            <Fact label={t("waSessions.provider")}>
              <ProviderName provider={session.provider_type} simulated={session.simulated} />
            </Fact>
            {session.last_error ? (
              <Fact label={t("waSessions.lastError")}>
                <ReportedErrorText {...session.last_error} />
              </Fact>
            ) : null}
            {session.retry_count > 0 ? (
              <Fact label={t("waSessions.retryCount")}>{session.retry_count}</Fact>
            ) : null}
            {session.next_retry_at ? (
              <Fact label={t("waSessions.nextRetry")}>
                <DateTime value={session.next_retry_at} />
              </Fact>
            ) : null}
            <Fact label={t("waSessions.lastConnected")}>
              <DateTime value={session.last_connected_at} fallback={t("common.never")} />
            </Fact>
            <Fact label={t("waSessions.lastDisconnected")}>
              <DateTime value={session.last_disconnected_at} fallback={t("common.never")} />
            </Fact>
            <Fact label={t("common.created")}>
              <DateTime value={session.created_at} />
            </Fact>
            <Fact label={t("waSessions.id")}>
              <code className="text-xs break-all">{session.id}</code>
            </Fact>
          </dl>
          <LiveIndicator state={stream} />
        </CardContent>
      </Card>
      {pairing && can("session.connect") ? (
        <PairingPanel tenantId={tenantId} sessionId={session.id} />
      ) : null}
      {can("message.send") && capabilities ? (
        <TestMessageCard
          tenantId={tenantId}
          session={session}
          canSendText={capabilities.includes("send_text")}
          canSendMedia={capabilities.includes("send_media")}
          live={stream === "live"}
        />
      ) : null}
      <HistoryCard events={history} />

      {dialog === "rename" ? (
        <RenameDialog session={session} onDone={done} onClose={close} />
      ) : null}
      {dialog === "code" ? (
        <PairingCodeDialog sessionId={session.id} onDone={() => done()} onClose={close} />
      ) : null}
      {dialog === "disconnect" ? (
        <DisconnectDialog session={session} onDone={done} onClose={close} />
      ) : null}
      {dialog === "delete" ? (
        <ConfirmDialog
          title={t("waSessions.deleteNamed", { name: session.name })}
          description={t("waSessions.deleteDescription")}
          confirmLabel={t("waSessions.delete")}
          onConfirm={() => deleteSession(session.id)}
          onSuccess={async () => {
            await navigate({ to: "/sessions" });
            queryClient.removeQueries({ queryKey: tenantKeys.session(tenantId, session.id) });
            await queryClient.invalidateQueries({ queryKey: tenantKeys.sessionList(tenantId) });
          }}
          onClose={close}
        />
      ) : null}
    </>
  );
}

function RenameDialog({
  session,
  onDone,
  onClose,
}: {
  session: WaSession;
  onDone: (session: WaSession) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [name, setName] = useState(session.name);
  const [missing, setMissing] = useState(false);
  return (
    <ConfirmDialog
      title={t("waSessions.renameTitle")}
      confirmLabel={t("common.save")}
      destructive={false}
      validate={() => {
        setMissing(!name.trim());
        return name.trim() !== "";
      }}
      onConfirm={() => renameSession(session.id, name.trim())}
      onSuccess={onDone}
      onClose={onClose}
    >
      <Field
        label={t("waSessions.name")}
        error={missing ? t("waSessions.nameRequired") : undefined}
      >
        {(control) => (
          <Input
            {...control}
            data-autofocus
            autoComplete="off"
            maxLength={120}
            value={name}
            onChange={(event) => setName(event.target.value)}
          />
        )}
      </Field>
    </ConfirmDialog>
  );
}

function PairingCodeDialog({
  sessionId,
  onDone,
  onClose,
}: {
  sessionId: string;
  onDone: () => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [phone, setPhone] = useState("");
  const [invalid, setInvalid] = useState(false);
  return (
    <ConfirmDialog
      title={t("waSessions.useCode")}
      description={t("waSessions.codeDescription")}
      confirmLabel={t("waSessions.getCode")}
      destructive={false}
      validate={() => {
        const valid = normalizePhone(phone) !== null;
        setInvalid(!valid);
        return valid;
      }}
      onConfirm={() => requestPairingCode(sessionId, normalizePhone(phone) ?? "")}
      onSuccess={onDone}
      onClose={onClose}
    >
      <Field
        label={t("waSessions.codePhone")}
        hint={t("testMessage.toHint")}
        error={invalid ? t("testMessage.toInvalid") : undefined}
      >
        {(control) => (
          <Input
            {...control}
            data-autofocus
            type="tel"
            dir="ltr"
            autoComplete="off"
            value={phone}
            onChange={(event) => setPhone(event.target.value)}
          />
        )}
      </Field>
    </ConfirmDialog>
  );
}

function DisconnectDialog({
  session,
  onDone,
  onClose,
}: {
  session: WaSession;
  onDone: (session: WaSession) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [logout, setLogout] = useState(false);
  const canUnlink = session.paired && ["CONNECTED", "DEGRADED"].includes(session.status);
  return (
    <ConfirmDialog
      title={t("waSessions.disconnectNamed", { name: session.name })}
      description={t("waSessions.disconnectDescription")}
      confirmLabel={t("waSessions.disconnect")}
      onConfirm={() => disconnectSession(session.id, logout && canUnlink)}
      onSuccess={onDone}
      onClose={onClose}
    >
      {canUnlink ? (
        <label className="flex items-start gap-2 text-sm">
          <input
            type="checkbox"
            className="mt-0.5 size-4 accent-primary"
            checked={logout}
            onChange={(event) => setLogout(event.target.checked)}
          />
          {t("waSessions.unlink")}
        </label>
      ) : null}
    </ConfirmDialog>
  );
}

const text = (value: unknown) => (typeof value === "string" ? value.slice(0, 100) : null);

function HistoryCard({ events }: { events: EventEnvelope[] }) {
  const { t } = useTranslation();
  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("waSessions.history.title")}</CardTitle>
        <CardDescription>{t("waSessions.history.description")}</CardDescription>
      </CardHeader>
      <CardContent>
        {events.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t("waSessions.history.empty")}</p>
        ) : (
          <ol className="flex flex-col gap-2 text-sm">
            {events.map((event) => {
              const to = text(event.data.to);
              const error = event.data.error as { code?: unknown; reason?: unknown } | undefined;
              const code = text(error?.code);
              return (
                <li key={event.id} className="flex flex-wrap gap-x-3 gap-y-1">
                  <DateTime value={event.occurred_at} />
                  <span>
                    {to
                      ? sessionStatusLabel(t, to)
                      : (t(
                          `waSessions.history.events.${event.type.replaceAll(".", "_")}` as never,
                          {
                            defaultValue: event.type,
                          },
                        ) as string)}
                  </span>
                  {code ? <ReportedErrorText code={code} reason={text(error?.reason)} /> : null}
                </li>
              );
            })}
          </ol>
        )}
      </CardContent>
    </Card>
  );
}

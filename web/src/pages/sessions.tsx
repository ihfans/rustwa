import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Link, useNavigate } from "@tanstack/react-router";
import { Plus } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { ConfirmDialog } from "@/components/confirm-dialog";
import { DateTime } from "@/components/date-time";
import { LiveIndicator } from "@/components/live-indicator";
import { PageHeader } from "@/components/page-header";
import { PagedList } from "@/components/paged-list";
import { RequirePermission } from "@/components/require-permission";
import { ProviderName, SessionStatusBadge } from "@/components/session-status-badge";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Table, Td, Th } from "@/components/ui/table";
import { ApiError } from "@/lib/api";
import { useEventStream } from "@/lib/event-stream";
import { providerLabel } from "@/lib/labels";
import { usePagedQuery } from "@/lib/paging";
import { useCan } from "@/lib/session";
import {
  createSession,
  fetchProviders,
  fetchSessions,
  type ProviderInfo,
  pollDelay,
  type WaSession,
} from "@/lib/sessions-api";
import { tenantKeys } from "@/lib/tenant-api";

const POLL_MS = 5_000;
/** Many sessions can change at once, for example when a worker restarts. */
const REFRESH_DELAY_MS = 300;

export function SessionsPage() {
  const { t } = useTranslation();
  return (
    <RequirePermission permission="session.read" title={t("nav.sessions")}>
      {(tenantId) => <SessionList key={tenantId} tenantId={tenantId} />}
    </RequirePermission>
  );
}

function SessionList({ tenantId }: { tenantId: string }) {
  const { t } = useTranslation();
  const can = useCan();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const [creating, setCreating] = useState(false);
  const providers = useQuery({
    queryKey: tenantKeys.providers(tenantId),
    queryFn: ({ signal }) => fetchProviders(signal),
    enabled: can("session.create"),
  });
  const noProvider = providers.data?.length === 0;
  const refreshTimer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  useEffect(() => () => clearTimeout(refreshTimer.current), []);

  const refresh = () => {
    clearTimeout(refreshTimer.current);
    refreshTimer.current = setTimeout(
      () => void queryClient.invalidateQueries({ queryKey: tenantKeys.sessionList(tenantId) }),
      REFRESH_DELAY_MS,
    );
  };
  const stream = useEventStream("/v1/events", tenantId, {
    check: () => fetchSessions(null),
    onEvent: (event) => {
      if (event.type.startsWith("session.") && event.type !== "session.qr.updated") refresh();
    },
    onResync: refresh,
  });
  const query = usePagedQuery(tenantKeys.sessionList(tenantId), fetchSessions, (_items, error) =>
    pollDelay(error, stream !== "live" && POLL_MS),
  );

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title={t("nav.sessions")}
        description={t("waSessions.description")}
        action={
          can("session.create") ? (
            <Button disabled={!providers.data?.length} onClick={() => setCreating(true)}>
              <Plus aria-hidden="true" />
              {t("waSessions.create")}
            </Button>
          ) : null
        }
      />
      {noProvider ? <Alert>{t("waSessions.noProvider")}</Alert> : null}
      {providers.isError ? <Alert tone="error">{t("waSessions.providersFailed")}</Alert> : null}
      <PagedList query={query} empty={t("waSessions.empty")}>
        {(sessions) => (
          <Table label={t("nav.sessions")}>
            <thead>
              <tr>
                <Th>{t("waSessions.name")}</Th>
                <Th>{t("common.status")}</Th>
                <Th>{t("waSessions.phone")}</Th>
                <Th>{t("waSessions.provider")}</Th>
                <Th>{t("waSessions.lastConnected")}</Th>
              </tr>
            </thead>
            <tbody>
              {sessions.map((session) => (
                <tr key={session.id}>
                  <Td>
                    <Link
                      to="/sessions/$sessionId"
                      params={{ sessionId: session.id }}
                      className="font-medium underline underline-offset-2"
                    >
                      {session.name}
                    </Link>
                  </Td>
                  <Td>
                    <SessionStatusBadge status={session.status} />
                  </Td>
                  <Td>
                    {session.phone_number ? (
                      <bdi className="whitespace-nowrap">{session.phone_number}</bdi>
                    ) : (
                      <span className="text-muted-foreground">{t("waSessions.noPhone")}</span>
                    )}
                  </Td>
                  <Td>
                    <ProviderName provider={session.provider_type} simulated={session.simulated} />
                  </Td>
                  <Td>
                    <DateTime value={session.last_connected_at} fallback={t("common.never")} />
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </PagedList>
      {query.data ? <LiveIndicator state={stream} /> : null}
      {creating && providers.data ? (
        <CreateSessionDialog
          providers={providers.data}
          onNoProvider={() => void providers.refetch()}
          onCreated={(session) => {
            refresh();
            void navigate({ to: "/sessions/$sessionId", params: { sessionId: session.id } });
          }}
          onClose={() => setCreating(false)}
        />
      ) : null}
    </div>
  );
}

/** The server lacks the provider, as opposed to a temporary switch-off. */
function isProviderMissing(error: unknown): boolean {
  if (!(error instanceof ApiError) || error.code !== "PROVIDER_DISABLED") return false;
  return (error.details as { reason?: unknown } | null | undefined)?.reason !== "switched_off";
}

function CreateSessionDialog({
  providers,
  onNoProvider,
  onCreated,
  onClose,
}: {
  providers: ProviderInfo[];
  onNoProvider: () => void;
  onCreated: (session: WaSession) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [name, setName] = useState("");
  const [provider, setProvider] = useState(providers[0]?.provider_type ?? "");
  const [missing, setMissing] = useState(false);
  return (
    <ConfirmDialog
      title={t("waSessions.create")}
      description={t("waSessions.createDescription")}
      confirmLabel={t("waSessions.createSubmit")}
      destructive={false}
      validate={() => {
        setMissing(!name.trim());
        return name.trim() !== "";
      }}
      showsError={isProviderMissing}
      onConfirm={async () => {
        try {
          return await createSession({ name: name.trim(), provider_type: provider });
        } catch (error) {
          if (isProviderMissing(error)) onNoProvider();
          throw error;
        }
      }}
      onSuccess={onCreated}
      onClose={onClose}
    >
      {(error) => (
        <div className="flex flex-col gap-4">
          <Field
            label={t("waSessions.name")}
            hint={t("waSessions.nameHint")}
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
          <Field
            label={t("waSessions.provider")}
            hint={provider === "sandbox" ? t("waSessions.sandboxHint") : undefined}
          >
            {(control) => (
              <Select
                {...control}
                value={provider}
                onChange={(event) => setProvider(event.target.value)}
              >
                {providers.map(({ provider_type: type }) => (
                  <option key={type} value={type}>
                    {providerLabel(t, type)}
                  </option>
                ))}
              </Select>
            )}
          </Field>
          {isProviderMissing(error) ? (
            <Alert tone="error">{t("waSessions.noProvider")}</Alert>
          ) : null}
        </div>
      )}
    </ConfirmDialog>
  );
}

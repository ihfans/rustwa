import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate, useParams } from "@tanstack/react-router";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { ConfirmDialog } from "@/components/confirm-dialog";
import { DateTime } from "@/components/date-time";
import { DetailPage } from "@/components/detail-page";
import { ErrorDetails } from "@/components/error-details";
import { Fact } from "@/components/fact";
import { PageHeader } from "@/components/page-header";
import { RequirePermission } from "@/components/require-permission";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Select } from "@/components/ui/select";
import { EventList, WebhookStateBadge } from "@/components/webhook-state-badge";
import { tenantKeys } from "@/lib/tenant-api";
import { useAction } from "@/lib/use-action";
import {
  deleteWebhook,
  fetchWebhook,
  rotateWebhookSecret,
  testWebhook,
  updateWebhook,
  type Webhook,
  type WebhookInput,
} from "@/lib/webhooks-api";
import { WebhookDeliveries } from "./webhook-deliveries";
import { WebhookFormDialog, WebhookSecretDialog } from "./webhook-form";
import { WebhookSignatureHelp } from "./webhook-signature";

export function WebhookDetailPage() {
  const { t } = useTranslation();
  const { webhookId } = useParams({ from: "/dashboard/webhooks/$webhookId" });
  return (
    <RequirePermission permission="webhook.manage" title={t("nav.webhooks")}>
      {(tenantId) => (
        <WebhookDetail key={`${tenantId} ${webhookId}`} tenantId={tenantId} webhookId={webhookId} />
      )}
    </RequirePermission>
  );
}

function WebhookDetail({ tenantId, webhookId }: { tenantId: string; webhookId: string }) {
  const { t } = useTranslation();
  const query = useQuery({
    queryKey: [...tenantKeys.webhook(tenantId, webhookId), "detail"],
    queryFn: ({ signal }) => fetchWebhook(webhookId, signal),
  });
  return (
    <DetailPage
      back="/webhooks"
      backLabel={t("webhooks.back")}
      failedTitle={t("webhooks.loadFailed")}
      notFound={t("webhooks.notFound")}
      query={query}
    >
      {(webhook) => <WebhookView tenantId={tenantId} webhook={webhook} />}
    </DetailPage>
  );
}

/** Only what changed: a new address needs a fresh identity check, the rest does not. */
function changes(webhook: Webhook, input: WebhookInput): Partial<WebhookInput> {
  const sameEvents =
    input.events.length === webhook.events.length &&
    input.events.every((event) => webhook.events.includes(event));
  return {
    ...(input.url === webhook.url ? {} : { url: input.url }),
    ...(input.description === (webhook.description ?? "")
      ? {}
      : { description: input.description }),
    ...(sameEvents ? {} : { events: input.events }),
  };
}

type OpenDialog =
  { kind: "edit" | "disable" | "rotate" | "delete" } | { kind: "secret"; secret: string };

function WebhookView({ tenantId, webhook }: { tenantId: string; webhook: Webhook }) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const navigate = useNavigate();
  const [dialog, setDialog] = useState<OpenDialog | null>(null);
  const [tested, setTested] = useState(false);
  const close = () => setDialog(null);
  const refresh = () => queryClient.invalidateQueries({ queryKey: tenantKeys.webhooks(tenantId) });
  const enable = useAction(() => updateWebhook(webhook.id, { enabled: true }));
  const test = useAction(() => testWebhook(webhook.id));
  const saved = () => {
    close();
    void refresh();
  };

  return (
    <>
      <PageHeader
        title={t("webhooks.detailTitle")}
        action={
          <div className="flex flex-wrap gap-2">
            {webhook.enabled ? (
              <Button
                variant="outline"
                aria-disabled={test.pending || undefined}
                onClick={async () => {
                  setTested(false);
                  const result = await test.run();
                  setTested(result.ok);
                  if (result.ok) void refresh();
                }}
              >
                {test.pending ? t("common.working") : t("webhooks.test")}
              </Button>
            ) : null}
            <Button variant="outline" onClick={() => setDialog({ kind: "edit" })}>
              {t("webhooks.edit")}
            </Button>
            {webhook.enabled ? (
              <Button variant="outline" onClick={() => setDialog({ kind: "disable" })}>
                {t("webhooks.disable")}
              </Button>
            ) : (
              <Button
                aria-disabled={enable.pending || undefined}
                onClick={async () => {
                  if ((await enable.run()).ok) void refresh();
                }}
              >
                {t("webhooks.enable")}
              </Button>
            )}
            <Button variant="outline" onClick={() => setDialog({ kind: "rotate" })}>
              {t("webhooks.rotate")}
            </Button>
            <Button variant="outline" onClick={() => setDialog({ kind: "delete" })}>
              {t("webhooks.delete")}
            </Button>
          </div>
        }
      />
      {webhook.disabled_reason === "failing" ? (
        <Alert tone="error">{t("webhooks.disabledFailingHelp")}</Alert>
      ) : null}
      {enable.error ? <ErrorDetails error={enable.error} title={t("errors.actionFailed")} /> : null}
      {test.error ? <ErrorDetails error={test.error} title={t("errors.actionFailed")} /> : null}
      <p role="status" className="text-sm empty:hidden">
        {tested ? t("webhooks.testQueued") : ""}
      </p>
      <Card>
        <CardContent className="pt-5">
          <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-sm">
            <Fact label={t("webhooks.url")}>
              <bdi className="break-all">{webhook.url}</bdi>
            </Fact>
            {webhook.description ? (
              <Fact label={t("webhooks.note")}>{webhook.description}</Fact>
            ) : null}
            <Fact label={t("common.status")}>
              <WebhookStateBadge webhook={webhook} />
            </Fact>
            {webhook.failing_since ? (
              <Fact label={t("webhooks.failingSince")}>
                <DateTime value={webhook.failing_since} />
              </Fact>
            ) : null}
            <Fact label={t("webhooks.events")}>
              <EventList events={webhook.events} />
            </Fact>
            <Fact label={t("webhooks.secret")}>
              <code className="text-xs">{`…${webhook.secret_hint.slice(-4)}`}</code>
            </Fact>
            {webhook.previous_secret_expires_at ? (
              <Fact label={t("webhooks.previousSecret")}>
                <DateTime value={webhook.previous_secret_expires_at} />
              </Fact>
            ) : null}
            <Fact label={t("common.created")}>
              <DateTime value={webhook.created_at} />
            </Fact>
          </dl>
        </CardContent>
      </Card>
      <WebhookDeliveries tenantId={tenantId} webhookId={webhook.id} canRetry={webhook.enabled} />
      <WebhookSignatureHelp />

      {dialog?.kind === "edit" ? (
        <WebhookFormDialog
          tenantId={tenantId}
          webhook={webhook}
          onSave={async (input) => {
            const changed = changes(webhook, input);
            if (Object.keys(changed).length > 0) await updateWebhook(webhook.id, changed);
          }}
          onSaved={saved}
          onClose={close}
        />
      ) : null}
      {dialog?.kind === "disable" ? (
        <ConfirmDialog
          title={t("webhooks.disableTitle")}
          description={t("webhooks.disableDescription")}
          confirmLabel={t("webhooks.disable")}
          onConfirm={() => updateWebhook(webhook.id, { enabled: false })}
          onSuccess={saved}
          onClose={close}
        />
      ) : null}
      {dialog?.kind === "rotate" ? (
        <RotateSecretDialog
          webhookId={webhook.id}
          onRotated={(secret) => {
            setDialog({ kind: "secret", secret });
            void refresh();
          }}
          onClose={close}
        />
      ) : null}
      {dialog?.kind === "secret" ? (
        <WebhookSecretDialog secret={dialog.secret} onClose={close} />
      ) : null}
      {dialog?.kind === "delete" ? (
        <ConfirmDialog
          title={t("webhooks.deleteTitle")}
          description={t("webhooks.deleteDescription")}
          confirmLabel={t("webhooks.delete")}
          onConfirm={() => deleteWebhook(webhook.id)}
          onSuccess={async () => {
            await navigate({ to: "/webhooks" });
            queryClient.removeQueries({ queryKey: tenantKeys.webhook(tenantId, webhook.id) });
            await refresh();
          }}
          onClose={close}
        />
      ) : null}
    </>
  );
}

const HOUR = 3_600;
const OVERLAPS = [
  [0, "none"],
  [HOUR, "hour"],
  [24 * HOUR, "day"],
  [7 * 24 * HOUR, "week"],
] as const;

function RotateSecretDialog({
  webhookId,
  onRotated,
  onClose,
}: {
  webhookId: string;
  onRotated: (secret: string) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [overlap, setOverlap] = useState(24 * HOUR);
  return (
    <ConfirmDialog
      title={t("webhooks.rotate")}
      description={t("webhooks.rotateDescription")}
      confirmLabel={t("webhooks.rotate")}
      onConfirm={() => rotateWebhookSecret(webhookId, overlap)}
      onSuccess={({ secret }) => onRotated(secret)}
      onClose={onClose}
    >
      <Field
        label={t("webhooks.overlap")}
        hint={overlap === 0 ? t("webhooks.overlapNoneHint") : undefined}
      >
        {(control) => (
          <Select
            {...control}
            data-autofocus
            value={overlap}
            onChange={(event) => setOverlap(Number(event.target.value))}
          >
            {OVERLAPS.map(([seconds, name]) => (
              <option key={name} value={seconds}>
                {t(`webhooks.overlaps.${name}`)}
              </option>
            ))}
          </Select>
        )}
      </Field>
    </ConfirmDialog>
  );
}

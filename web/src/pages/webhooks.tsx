import { useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { Plus } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { DateTime } from "@/components/date-time";
import { PageHeader } from "@/components/page-header";
import { PagedList } from "@/components/paged-list";
import { RequirePermission } from "@/components/require-permission";
import { Button } from "@/components/ui/button";
import { Table, Td, Th } from "@/components/ui/table";
import { EventList, WebhookStateBadge } from "@/components/webhook-state-badge";
import { usePagedQuery } from "@/lib/paging";
import { tenantKeys } from "@/lib/tenant-api";
import { createWebhook, fetchWebhooks } from "@/lib/webhooks-api";
import { WebhookFormDialog, WebhookSecretDialog } from "./webhook-form";
import { WebhookSignatureHelp } from "./webhook-signature";

export function WebhooksPage() {
  const { t } = useTranslation();
  return (
    <RequirePermission permission="webhook.manage" title={t("nav.webhooks")}>
      {(tenantId) => <WebhookList key={tenantId} tenantId={tenantId} />}
    </RequirePermission>
  );
}

function WebhookList({ tenantId }: { tenantId: string }) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const query = usePagedQuery(tenantKeys.webhookList(tenantId), fetchWebhooks);
  const [dialog, setDialog] = useState<{ kind: "create" } | { kind: "secret"; secret: string }>();
  const close = () => setDialog(undefined);

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title={t("nav.webhooks")}
        description={t("webhooks.description")}
        action={
          <Button onClick={() => setDialog({ kind: "create" })}>
            <Plus aria-hidden="true" />
            {t("webhooks.create")}
          </Button>
        }
      />
      <PagedList query={query} empty={t("webhooks.empty")}>
        {(webhooks) => (
          <Table label={t("nav.webhooks")}>
            <thead>
              <tr>
                <Th>{t("webhooks.url")}</Th>
                <Th>{t("common.status")}</Th>
                <Th>{t("webhooks.events")}</Th>
                <Th>{t("common.created")}</Th>
              </tr>
            </thead>
            <tbody>
              {webhooks.map((webhook) => (
                <tr key={webhook.id}>
                  <Td>
                    <Link
                      to="/webhooks/$webhookId"
                      params={{ webhookId: webhook.id }}
                      className="font-medium break-all underline underline-offset-2"
                    >
                      <bdi>{webhook.url}</bdi>
                    </Link>
                    {webhook.description ? (
                      <span className="block text-muted-foreground">{webhook.description}</span>
                    ) : null}
                  </Td>
                  <Td>
                    <WebhookStateBadge webhook={webhook} />
                  </Td>
                  <Td>
                    <EventList events={webhook.events} />
                  </Td>
                  <Td>
                    <DateTime value={webhook.created_at} />
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </PagedList>
      <WebhookSignatureHelp />
      {dialog?.kind === "create" ? (
        <WebhookFormDialog
          tenantId={tenantId}
          onSave={createWebhook}
          onSaved={({ secret }) => {
            // The secret exists only in this response.
            setDialog({ kind: "secret", secret });
            void queryClient.invalidateQueries({ queryKey: tenantKeys.webhooks(tenantId) });
          }}
          onClose={close}
        />
      ) : null}
      {dialog?.kind === "secret" ? (
        <WebhookSecretDialog secret={dialog.secret} onClose={close} />
      ) : null}
    </div>
  );
}

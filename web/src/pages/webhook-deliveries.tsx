import { useQueryClient } from "@tanstack/react-query";
import { CircleAlert, CircleCheck, Clock } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { DateTime } from "@/components/date-time";
import { ErrorDetails } from "@/components/error-details";
import { PagedList } from "@/components/paged-list";
import { ReportedErrorText } from "@/components/reported-error";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field } from "@/components/ui/field";
import { Select } from "@/components/ui/select";
import { Table, Td, Th } from "@/components/ui/table";
import { usePagedQuery } from "@/lib/paging";
import { pollDelay } from "@/lib/sessions-api";
import { tenantKeys } from "@/lib/tenant-api";
import { useAction } from "@/lib/use-action";
import {
  DELIVERY_STATUSES,
  type Delivery,
  fetchDeliveries,
  retryDelivery,
} from "@/lib/webhooks-api";

const POLL_MS = 5_000;

export function WebhookDeliveries({
  tenantId,
  webhookId,
  canRetry,
}: {
  tenantId: string;
  webhookId: string;
  /** The server sends nothing to a webhook that is turned off. */
  canRetry: boolean;
}) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const [status, setStatus] = useState("");
  const key = tenantKeys.webhook(tenantId, webhookId);
  const query = usePagedQuery(
    [...key, "deliveries", status],
    (cursor, signal) => fetchDeliveries(webhookId, status, cursor, signal),
    // Only while there is something to wait for.
    (deliveries, error) =>
      pollDelay(error, deliveries.some((d) => d.status === "PENDING") && POLL_MS),
  );
  const retry = useAction((deliveryId: string) => retryDelivery(webhookId, deliveryId));

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("webhooks.deliveries.title")}</CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="max-w-xs">
          <Field label={t("common.status")}>
            {(control) => (
              <Select
                {...control}
                value={status}
                onChange={(event) => setStatus(event.target.value)}
              >
                <option value="">{t("webhooks.deliveries.all")}</option>
                {DELIVERY_STATUSES.map((name) => (
                  <option key={name} value={name}>
                    {t(`webhooks.deliveries.statuses.${name}`)}
                  </option>
                ))}
              </Select>
            )}
          </Field>
        </div>
        {retry.error ? <ErrorDetails error={retry.error} title={t("errors.actionFailed")} /> : null}
        <PagedList query={query} empty={t("webhooks.deliveries.empty")}>
          {(deliveries) => (
            <Table label={t("webhooks.deliveries.title")}>
              <thead>
                <tr>
                  <Th>{t("webhooks.deliveries.event")}</Th>
                  <Th>{t("common.status")}</Th>
                  <Th>{t("webhooks.deliveries.result")}</Th>
                  <Th>{t("webhooks.deliveries.attempts")}</Th>
                  <Th>{t("common.created")}</Th>
                  <Th>{t("common.actions")}</Th>
                </tr>
              </thead>
              <tbody>
                {deliveries.map((delivery) => (
                  <tr key={delivery.id}>
                    <Td>
                      <code>{delivery.event_type}</code>
                      <code className="block text-xs text-muted-foreground">
                        {delivery.event_id}
                      </code>
                    </Td>
                    <Td>
                      <DeliveryStatus status={delivery.status} />
                    </Td>
                    <Td>
                      <DeliveryResult delivery={delivery} />
                    </Td>
                    <Td>
                      {delivery.attempt_count}
                      {delivery.status === "PENDING" && delivery.next_attempt_at ? (
                        <span className="block text-xs text-muted-foreground">
                          {t("webhooks.deliveries.next")}{" "}
                          <DateTime value={delivery.next_attempt_at} />
                        </span>
                      ) : null}
                    </Td>
                    <Td>
                      <DateTime value={delivery.created_at} />
                    </Td>
                    <Td>
                      {canRetry && delivery.status !== "PENDING" ? (
                        <Button
                          variant="outline"
                          size="sm"
                          aria-label={t("webhooks.deliveries.retryNamed", {
                            event: delivery.event_type,
                          })}
                          aria-disabled={retry.pending || undefined}
                          onClick={async () => {
                            const result = await retry.run(delivery.id);
                            if (result.ok) await queryClient.invalidateQueries({ queryKey: key });
                          }}
                        >
                          {t("webhooks.deliveries.retry")}
                        </Button>
                      ) : null}
                    </Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
        </PagedList>
      </CardContent>
    </Card>
  );
}

function DeliveryStatus({ status }: { status: string }) {
  const { t } = useTranslation();
  const Icon = status === "DELIVERED" ? CircleCheck : status === "FAILED" ? CircleAlert : Clock;
  return (
    <Badge
      tone={status === "DELIVERED" ? "success" : status === "FAILED" ? "danger" : "neutral"}
      className="gap-1"
    >
      <Icon aria-hidden="true" className="size-3.5" />
      {
        t(`webhooks.deliveries.statuses.${status}` as never, {
          defaultValue: status,
        }) as string
      }
    </Badge>
  );
}

function DeliveryResult({ delivery }: { delivery: Delivery }) {
  const { t } = useTranslation();
  return (
    <>
      {delivery.response_code === null ? null : (
        <span className="block">
          {t("webhooks.deliveries.http", { status: delivery.response_code })}
        </span>
      )}
      {delivery.error ? <ReportedErrorText code={delivery.error} /> : null}
      {delivery.latency_ms === null ? null : (
        <span className="block text-xs text-muted-foreground">
          {t("webhooks.deliveries.latency", { ms: delivery.latency_ms })}
        </span>
      )}
    </>
  );
}

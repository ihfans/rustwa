import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { ErrorDetails } from "@/components/error-details";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Table, Td, Th } from "@/components/ui/table";
import { adminKeys, fetchQuotas, type Quota } from "@/lib/admin-api";
import { quotaLabel } from "@/lib/labels";
import { useCan } from "@/lib/session";
import { useFormatLimit } from "@/lib/use-format-limit";
import { QuotaDialog } from "./quota-dialog";

export function QuotaPanel({ tenantId }: { tenantId: string }) {
  const { t } = useTranslation();
  const formatLimit = useFormatLimit();
  const canManage = useCan()("platform.tenant.manage");
  const queryClient = useQueryClient();
  const query = useQuery({
    queryKey: adminKeys.quotas(tenantId),
    queryFn: ({ signal }) => fetchQuotas(tenantId, signal),
  });
  const [editing, setEditing] = useState<Quota | null>(null);
  const [saved, setSaved] = useState<string | null>(null);

  return (
    <section aria-labelledby="quota-title" className="flex flex-col gap-3">
      <div>
        <h2 id="quota-title" className="text-lg font-semibold">
          {t("quotas.title")}
        </h2>
        {query.data ? (
          <p className="text-sm">{t("quotas.plan", { name: query.data.plan.name })}</p>
        ) : null}
        <p className="text-sm text-muted-foreground">{t("quotas.description")}</p>
      </div>
      {saved ? (
        <Alert tone="success">{t("quotas.saved", { name: quotaLabel(t, saved) })}</Alert>
      ) : null}
      {query.isPending ? (
        <p role="status" className="text-sm text-muted-foreground">
          {t("common.loading")}
        </p>
      ) : null}
      {query.error ? (
        <>
          <ErrorDetails error={query.error} title={t("quotas.loadFailed")} />
          <Button
            variant="outline"
            size="sm"
            className="self-start"
            onClick={() => void query.refetch()}
          >
            {t("common.retry")}
          </Button>
        </>
      ) : null}
      {query.data?.quotas.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t("quotas.empty")}</p>
      ) : null}
      {query.data && query.data.quotas.length > 0 ? (
        <Table label={t("quotas.title")}>
          <thead>
            <tr>
              <Th>{t("quotas.quota")}</Th>
              <Th>{t("quotas.used")}</Th>
              <Th>{t("quotas.effective")}</Th>
              <Th>{t("quotas.planLimit")}</Th>
              <Th>{t("quotas.override")}</Th>
              {canManage ? <Th>{t("common.actions")}</Th> : null}
            </tr>
          </thead>
          <tbody>
            {query.data.quotas.map((quota) => {
              const name = quotaLabel(t, quota.key);
              const over = quota.effective_limit !== null && quota.used > quota.effective_limit;
              return (
                <tr key={quota.key}>
                  <Td>
                    <span className="font-medium">{name}</span>
                    <code className="block text-xs text-muted-foreground">{quota.key}</code>
                  </Td>
                  <Td>
                    <span className="me-2">{formatLimit(quota.used, quota.key)}</span>
                    {over ? <Badge tone="danger">{t("quotas.over")}</Badge> : null}
                  </Td>
                  <Td className="font-medium">{formatLimit(quota.effective_limit, quota.key)}</Td>
                  <Td>{formatLimit(quota.plan_limit, quota.key)}</Td>
                  <Td>
                    {quota.overridden ? (
                      formatLimit(quota.override_limit, quota.key)
                    ) : (
                      <span className="text-muted-foreground">{t("quotas.none")}</span>
                    )}
                  </Td>
                  {canManage ? (
                    <Td>
                      <Button
                        variant="outline"
                        size="sm"
                        aria-label={t("quotas.editNamed", { name })}
                        onClick={() => {
                          setSaved(null);
                          setEditing(quota);
                        }}
                      >
                        {t("quotas.edit")}
                      </Button>
                    </Td>
                  ) : null}
                </tr>
              );
            })}
          </tbody>
        </Table>
      ) : null}
      {editing ? (
        <QuotaDialog
          tenantId={tenantId}
          quota={editing}
          onSaved={async (quotas) => {
            // A load that started before the change must not overwrite its result.
            await queryClient.cancelQueries({ queryKey: adminKeys.quotas(tenantId) });
            queryClient.setQueryData(adminKeys.quotas(tenantId), quotas);
            setSaved(editing.key);
            setEditing(null);
          }}
          onClose={() => {
            setEditing(null);
            // The dialog may have been refused because someone else changed the limit.
            void query.refetch();
          }}
        />
      ) : null}
    </section>
  );
}

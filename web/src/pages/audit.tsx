import { useTranslation } from "react-i18next";
import { DateTime } from "@/components/date-time";
import { PageHeader } from "@/components/page-header";
import { PagedList } from "@/components/paged-list";
import { RequireTenant } from "@/components/require-tenant";
import { Table, Td, Th } from "@/components/ui/table";
import { usePagedQuery } from "@/lib/paging";
import { fetchAuditLogs, tenantKeys } from "@/lib/tenant-api";

export function AuditPage() {
  const { t } = useTranslation();
  return (
    <div className="flex flex-col gap-4">
      <PageHeader title={t("nav.audit")} description={t("audit.description")} />
      <RequireTenant>
        {(_me, tenant) => <AuditList key={tenant.id} tenantId={tenant.id} />}
      </RequireTenant>
    </div>
  );
}

function hasMetadata(metadata: unknown): boolean {
  return typeof metadata === "object" && metadata !== null && Object.keys(metadata).length > 0;
}

function AuditList({ tenantId }: { tenantId: string }) {
  const { t } = useTranslation();
  const query = usePagedQuery(tenantKeys.audit(tenantId), fetchAuditLogs);
  return (
    <PagedList query={query} empty={t("audit.empty")}>
      {(entries) => (
        <Table label={t("nav.audit")}>
          <thead>
            <tr>
              <Th>{t("audit.time")}</Th>
              <Th>{t("audit.action")}</Th>
              <Th>{t("audit.actor")}</Th>
              <Th>{t("audit.resource")}</Th>
              <Th>{t("common.ip")}</Th>
              <Th>{t("audit.details")}</Th>
            </tr>
          </thead>
          <tbody>
            {entries.map((entry) => (
              <tr key={entry.id}>
                <Td>
                  <DateTime value={entry.created_at} />
                </Td>
                <Td className="font-mono text-xs">{entry.action}</Td>
                <Td className="text-xs">
                  {entry.actor_type}
                  {entry.actor_id ? (
                    <span className="block font-mono text-muted-foreground">{entry.actor_id}</span>
                  ) : null}
                </Td>
                <Td className="text-xs">
                  {entry.resource_type ?? "-"}
                  {entry.resource_id ? (
                    <span className="block font-mono text-muted-foreground">
                      {entry.resource_id}
                    </span>
                  ) : null}
                </Td>
                <Td className="font-mono text-xs">{entry.ip ?? "-"}</Td>
                <Td>
                  {hasMetadata(entry.metadata) ? (
                    <details>
                      <summary className="cursor-pointer text-xs">{t("audit.show")}</summary>
                      <pre className="mt-2 max-w-sm overflow-x-auto text-xs">
                        {JSON.stringify(entry.metadata, null, 2)}
                      </pre>
                    </details>
                  ) : (
                    "-"
                  )}
                </Td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
    </PagedList>
  );
}

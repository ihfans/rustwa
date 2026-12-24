import { useTranslation } from "react-i18next";
import { AuditTable } from "@/components/audit-table";
import { PageHeader } from "@/components/page-header";
import { PagedList } from "@/components/paged-list";
import { RequireTenant } from "@/components/require-tenant";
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

function AuditList({ tenantId }: { tenantId: string }) {
  const { t } = useTranslation();
  const query = usePagedQuery(tenantKeys.audit(tenantId), fetchAuditLogs);
  return (
    <PagedList query={query} empty={t("audit.empty")}>
      {(entries) => <AuditTable entries={entries} />}
    </PagedList>
  );
}

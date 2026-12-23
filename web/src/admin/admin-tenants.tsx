import { useQueryClient } from "@tanstack/react-query";
import { useId, useState } from "react";
import { useTranslation } from "react-i18next";
import { ConfirmDialog } from "@/components/confirm-dialog";
import { DateTime } from "@/components/date-time";
import { PageHeader } from "@/components/page-header";
import { PagedList } from "@/components/paged-list";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { Table, Td, Th } from "@/components/ui/table";
import {
  adminKeys,
  fetchTenants,
  reactivateTenant,
  suspendTenant,
  type Tenant,
} from "@/lib/admin-api";
import { statusLabel } from "@/lib/labels";
import { usePagedQuery } from "@/lib/paging";
import { useCan } from "@/lib/session";

const STATUS_FILTERS = ["active", "suspended"] as const;

export function AdminTenantsPage() {
  const { t } = useTranslation();
  const filterId = useId();
  const canManage = useCan()("platform.tenant.manage");
  const queryClient = useQueryClient();
  const [status, setStatus] = useState("");
  const query = usePagedQuery(adminKeys.tenantList(status), (cursor, signal) =>
    fetchTenants(status, cursor, signal),
  );
  const [dialog, setDialog] = useState<{ kind: "suspend" | "reactivate"; tenant: Tenant } | null>(
    null,
  );
  const close = () => setDialog(null);
  const refresh = () => queryClient.invalidateQueries({ queryKey: adminKeys.tenants });

  return (
    <div className="flex flex-col gap-4">
      <PageHeader title={t("admin.nav.tenants")} description={t("adminTenants.description")} />
      <Alert>{t("adminTenants.notAvailable")}</Alert>
      <div className="flex items-center gap-2">
        <Label htmlFor={filterId}>{t("common.status")}</Label>
        <Select
          id={filterId}
          className="w-auto"
          value={status}
          onChange={(e) => setStatus(e.target.value)}
        >
          <option value="">{t("adminTenants.allStatuses")}</option>
          {STATUS_FILTERS.map((value) => (
            <option key={value} value={value}>
              {statusLabel(t, value)}
            </option>
          ))}
        </Select>
      </div>
      <PagedList query={query} empty={t("adminTenants.empty")}>
        {(tenants) => (
          <Table label={t("admin.nav.tenants")}>
            <thead>
              <tr>
                <Th>{t("adminTenants.name")}</Th>
                <Th>{t("common.status")}</Th>
                <Th>{t("adminTenants.members")}</Th>
                <Th>{t("adminTenants.region")}</Th>
                <Th>{t("common.created")}</Th>
                {canManage ? <Th>{t("common.actions")}</Th> : null}
              </tr>
            </thead>
            <tbody>
              {tenants.map((tenant) => (
                <tr key={tenant.id}>
                  <Td>
                    <span className="font-medium">{tenant.name}</span>
                    <code className="block text-xs text-muted-foreground">{tenant.slug}</code>
                  </Td>
                  <Td>
                    <Badge
                      tone={
                        tenant.status === "active"
                          ? "success"
                          : tenant.status === "suspended"
                            ? "danger"
                            : "neutral"
                      }
                    >
                      {statusLabel(t, tenant.status)}
                    </Badge>
                  </Td>
                  <Td>{tenant.member_count}</Td>
                  <Td className="text-xs">
                    {[tenant.country, tenant.default_timezone, tenant.default_locale]
                      .filter(Boolean)
                      .join(", ")}
                  </Td>
                  <Td>
                    <DateTime value={tenant.created_at} />
                  </Td>
                  {canManage ? (
                    <Td>
                      {tenant.status === "suspended" ? (
                        <Button
                          variant="outline"
                          size="sm"
                          aria-label={t("adminTenants.reactivateNamed", { name: tenant.name })}
                          onClick={() => setDialog({ kind: "reactivate", tenant })}
                        >
                          {t("adminTenants.reactivate")}
                        </Button>
                      ) : (
                        <Button
                          variant="outline"
                          size="sm"
                          aria-label={t("adminTenants.suspendNamed", { name: tenant.name })}
                          onClick={() => setDialog({ kind: "suspend", tenant })}
                        >
                          {t("adminTenants.suspend")}
                        </Button>
                      )}
                    </Td>
                  ) : null}
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </PagedList>
      {dialog?.kind === "suspend" ? (
        <SuspendDialog tenant={dialog.tenant} onSuspended={refresh} onClose={close} />
      ) : null}
      {dialog?.kind === "reactivate" ? (
        <ConfirmDialog
          title={t("adminTenants.reactivateNamed", { name: dialog.tenant.name })}
          description={t("adminTenants.reactivateDescription")}
          confirmLabel={t("adminTenants.reactivate")}
          destructive={false}
          onConfirm={async () => {
            await reactivateTenant(dialog.tenant.id);
            await refresh();
          }}
          onClose={close}
        />
      ) : null}
    </div>
  );
}

function SuspendDialog({
  tenant,
  onSuspended,
  onClose,
}: {
  tenant: Tenant;
  onSuspended: () => Promise<void>;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [reason, setReason] = useState("");
  const [missing, setMissing] = useState(false);
  return (
    <ConfirmDialog
      title={t("adminTenants.suspendNamed", { name: tenant.name })}
      description={t("adminTenants.suspendDescription")}
      confirmLabel={t("adminTenants.suspend")}
      validate={() => {
        setMissing(!reason.trim());
        return Boolean(reason.trim());
      }}
      onConfirm={async () => {
        await suspendTenant(tenant.id, reason.trim());
        await onSuspended();
      }}
      onClose={onClose}
    >
      <Field
        label={t("adminTenants.reason")}
        hint={t("adminTenants.reasonHint")}
        error={missing ? t("adminTenants.reasonRequired") : undefined}
      >
        {(control) => (
          <Input
            {...control}
            data-autofocus
            autoComplete="off"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
        )}
      </Field>
    </ConfirmDialog>
  );
}

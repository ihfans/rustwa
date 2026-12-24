import { useQuery } from "@tanstack/react-query";
import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { useId } from "react";
import { useTranslation } from "react-i18next";
import { AuditTable } from "@/components/audit-table";
import { PageHeader } from "@/components/page-header";
import { PagedList } from "@/components/paged-list";
import { Alert } from "@/components/ui/alert";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import {
  AUDIT_ACTION_MAX,
  type AuditFilter,
  adminKeys,
  fetchPlatformAuditLogs,
  fetchTenantSuggestions,
  PLATFORM_SCOPE,
} from "@/lib/admin-api";
import { isTenantId, TENANT_SCOPE_PENDING } from "@/lib/admin-search";
import { usePagedQuery } from "@/lib/paging";
import { useCan } from "@/lib/session";
import { useDebouncedText } from "@/lib/use-debounced-text";
import { AdminNotServedHere } from "./admin-not-served-here";
import { AuditVerify } from "./audit-verify";

export function AdminAuditPage() {
  const { t } = useTranslation();
  const scopeId = useId();
  const can = useCan();
  const filter = useSearch({ from: "/admin/audit" });
  const navigate = useNavigate({ from: "/admin/audit" });
  const apply = (change: AuditFilter) =>
    void navigate({ search: (current) => ({ ...current, ...change }), replace: true });
  const [action, setAction] = useDebouncedText(filter.action ?? "", (value) =>
    apply({ action: value || undefined }),
  );

  const { scope } = filter;
  const pending = scope === TENANT_SCOPE_PENDING;
  const oneTenant = scope !== undefined && scope !== PLATFORM_SCOPE;

  return (
    <div className="flex flex-col gap-4">
      <PageHeader title={t("admin.nav.audit")} description={t("adminAudit.description")} />
      <div className="flex flex-wrap items-start gap-4">
        <div className="flex flex-col gap-2">
          <Label htmlFor={scopeId}>{t("adminAudit.scope")}</Label>
          <Select
            id={scopeId}
            className="w-auto"
            value={oneTenant ? TENANT_SCOPE_PENDING : (scope ?? "")}
            onChange={(e) => apply({ scope: e.target.value || undefined })}
          >
            <option value="">{t("adminAudit.scopeAll")}</option>
            <option value={PLATFORM_SCOPE}>{t("adminAudit.scopePlatform")}</option>
            <option value={TENANT_SCOPE_PENDING}>{t("adminAudit.scopeTenant")}</option>
          </Select>
        </div>
        {oneTenant ? (
          <TenantIdField
            value={pending ? "" : scope}
            onChange={(id) => apply({ scope: id || TENANT_SCOPE_PENDING })}
          />
        ) : null}
        <div className="w-full sm:w-64">
          <Field label={t("adminAudit.action")} hint={t("adminAudit.actionHint")}>
            {(control) => (
              <Input
                {...control}
                type="search"
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                maxLength={AUDIT_ACTION_MAX}
                value={action}
                onChange={(e) => setAction(e.target.value)}
              />
            )}
          </Field>
        </div>
      </div>
      {pending ? (
        <Alert>{t("adminAudit.chooseTenant")}</Alert>
      ) : (
        <>
          {can("platform.security") ? (
            <AuditVerify key={scope ?? PLATFORM_SCOPE} scope={scope ?? PLATFORM_SCOPE} />
          ) : null}
          <AuditList filter={filter} />
        </>
      )}
    </div>
  );
}

function AuditList({ filter }: { filter: AuditFilter }) {
  const { t } = useTranslation();
  const query = usePagedQuery(adminKeys.audit(filter), (cursor, signal) =>
    fetchPlatformAuditLogs(filter, cursor, signal),
  );
  return (
    <PagedList query={query} empty={t("adminAudit.empty")} notFound={<AdminNotServedHere />}>
      {(entries) => (
        <AuditTable
          entries={entries}
          reason={(entry) => entry.reason}
          scope={{
            label: t("adminAudit.scope"),
            render: ({ tenant_id: tenantId }) =>
              tenantId ? (
                <Link
                  to="/admin/tenants/$tenantId"
                  params={{ tenantId }}
                  className="font-mono underline underline-offset-2 focus-visible:outline-2 focus-visible:outline-ring"
                >
                  {tenantId}
                </Link>
              ) : (
                t("adminAudit.scopePlatform")
              ),
          }}
        />
      )}
    </PagedList>
  );
}

/** Reports a complete tenant ID, or "" while there is none. */
function TenantIdField({ value, onChange }: { value: string; onChange: (id: string) => void }) {
  const { t } = useTranslation();
  const listId = useId();
  const canList = useCan()("platform.tenant.read");
  const suggestions = useQuery({
    queryKey: adminKeys.tenantSuggestions,
    queryFn: ({ signal }) => fetchTenantSuggestions(signal),
    enabled: canList,
  });
  const [text, setText] = useDebouncedText(value, onChange, (typed) =>
    isTenantId(typed.trim()) ? typed.trim() : "",
  );
  const typed = text.trim();
  const name = suggestions.data?.find((tenant) => tenant.id === typed)?.name;
  return (
    <div className="w-full sm:w-80">
      <Field
        label={t("adminAudit.tenantId")}
        hint={name ?? t("adminAudit.tenantIdHint")}
        error={typed && !isTenantId(typed) ? t("adminAudit.tenantIdInvalid") : undefined}
      >
        {(control) => (
          <Input
            {...control}
            list={listId}
            className="font-mono"
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            value={text}
            onChange={(e) => setText(e.target.value)}
          />
        )}
      </Field>
      <datalist id={listId}>
        {suggestions.data?.map((tenant) => (
          <option key={tenant.id} value={tenant.id} label={tenant.name} />
        ))}
      </datalist>
    </div>
  );
}

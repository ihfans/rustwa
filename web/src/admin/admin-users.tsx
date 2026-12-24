import { useNavigate, useSearch } from "@tanstack/react-router";
import { useId } from "react";
import { useTranslation } from "react-i18next";
import { DateTime } from "@/components/date-time";
import { PageHeader } from "@/components/page-header";
import { PagedList } from "@/components/paged-list";
import { Badge } from "@/components/ui/badge";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select } from "@/components/ui/select";
import { Table, Td, Th } from "@/components/ui/table";
import {
  adminKeys,
  fetchPlatformUsers,
  USER_QUERY_MAX,
  USER_STATUSES,
  type UserFilter,
} from "@/lib/admin-api";
import { platformRoleLabel, statusLabel } from "@/lib/labels";
import { usePagedQuery } from "@/lib/paging";
import { useDebouncedText } from "@/lib/use-debounced-text";
import { AdminNotServedHere } from "./admin-not-served-here";

export function AdminUsersPage() {
  const { t } = useTranslation();
  const statusId = useId();
  const filter = useSearch({ from: "/admin/users" });
  const navigate = useNavigate({ from: "/admin/users" });
  const apply = (change: UserFilter) =>
    void navigate({ search: (current) => ({ ...current, ...change }), replace: true });
  const [text, setText] = useDebouncedText(filter.query ?? "", (query) =>
    apply({ query: query || undefined }),
  );
  const query = usePagedQuery(adminKeys.users(filter), (cursor, signal) =>
    fetchPlatformUsers(filter, cursor, signal),
  );

  return (
    <div className="flex flex-col gap-4">
      <PageHeader title={t("admin.nav.users")} description={t("adminUsers.description")} />
      <div className="flex flex-wrap items-start gap-4">
        <div className="w-full sm:w-80">
          <Field label={t("adminUsers.search")} hint={t("adminUsers.searchHint")}>
            {(control) => (
              <Input
                {...control}
                type="search"
                autoComplete="off"
                maxLength={USER_QUERY_MAX}
                value={text}
                onChange={(e) => setText(e.target.value)}
              />
            )}
          </Field>
        </div>
        <div className="flex flex-col gap-2">
          <Label htmlFor={statusId}>{t("common.status")}</Label>
          <Select
            id={statusId}
            className="w-auto"
            value={filter.status ?? ""}
            onChange={(e) => apply({ status: e.target.value || undefined })}
          >
            <option value="">{t("adminTenants.allStatuses")}</option>
            {USER_STATUSES.map((value) => (
              <option key={value} value={value}>
                {statusLabel(t, value)}
              </option>
            ))}
          </Select>
        </div>
      </div>
      <PagedList query={query} empty={t("adminUsers.empty")} notFound={<AdminNotServedHere />}>
        {(users) => (
          <Table label={t("admin.nav.users")}>
            <thead>
              <tr>
                <Th>{t("users.name")}</Th>
                <Th>{t("common.status")}</Th>
                <Th>{t("adminUsers.platformRole")}</Th>
                <Th>{t("adminUsers.twoFactor")}</Th>
                <Th>{t("adminUsers.tenants")}</Th>
                <Th>{t("users.lastLogin")}</Th>
                <Th>{t("common.created")}</Th>
              </tr>
            </thead>
            <tbody>
              {users.map((user) => (
                <tr key={user.id}>
                  <Td>
                    <span className="font-medium">{user.name}</span>
                    <span className="block text-xs text-muted-foreground">{user.email}</span>
                  </Td>
                  <Td>
                    <Badge tone={user.status === "active" ? "success" : "neutral"}>
                      {statusLabel(t, user.status)}
                    </Badge>
                  </Td>
                  <Td>
                    {user.platform_role ? (
                      <Badge>{platformRoleLabel(t, user.platform_role)}</Badge>
                    ) : (
                      <span className="text-muted-foreground">{t("adminUsers.noRole")}</span>
                    )}
                  </Td>
                  <Td>
                    <Badge tone={user.two_factor_enabled ? "success" : "neutral"}>
                      {user.two_factor_enabled ? t("adminUsers.on") : t("adminUsers.off")}
                    </Badge>
                  </Td>
                  <Td>{user.tenant_count}</Td>
                  <Td>
                    <DateTime value={user.last_login_at} fallback={t("common.never")} />
                  </Td>
                  <Td>
                    <DateTime value={user.created_at} />
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </PagedList>
    </div>
  );
}

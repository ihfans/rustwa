import { useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { ConfirmDialog } from "@/components/confirm-dialog";
import { DateTime } from "@/components/date-time";
import { PageHeader } from "@/components/page-header";
import { PagedList } from "@/components/paged-list";
import { RequireTenant } from "@/components/require-tenant";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Select } from "@/components/ui/select";
import { Table, Td, Th } from "@/components/ui/table";
import { type Me, TENANT_ROLES } from "@/lib/auth";
import { roleLabel, statusLabel } from "@/lib/labels";
import { usePagedQuery } from "@/lib/paging";
import { authKeys, useCan } from "@/lib/session";
import {
  fetchMembers,
  type Member,
  removeMember,
  tenantKeys,
  updateMemberRole,
} from "@/lib/tenant-api";
import { Invitations } from "@/pages/user-invitations";

export function UsersPage() {
  const { t } = useTranslation();
  return (
    <div className="flex flex-col gap-4">
      <PageHeader title={t("nav.users")} description={t("users.description")} />
      <RequireTenant>
        {(me, tenant) => <MemberList key={tenant.id} me={me} tenant={tenant} />}
      </RequireTenant>
    </div>
  );
}

function MemberList({ me, tenant }: { me: Me; tenant: NonNullable<Me["tenant"]> }) {
  const { t } = useTranslation();
  const can = useCan();
  const queryClient = useQueryClient();
  const query = usePagedQuery(tenantKeys.users(tenant.id), fetchMembers);
  const [dialog, setDialog] = useState<{ kind: "role" | "remove"; member: Member } | null>(null);
  const close = () => setDialog(null);
  /** Kept for every removal, so a later one does not hide an earlier warning. */
  const [leftoverKeys, setLeftoverKeys] = useState<{ member: Member; count: number }[]>([]);

  const canManage = can("user.manage");
  const isOwner = tenant.role === "owner";
  /** Only an owner may touch another owner. */
  const mayChange = (member: Member) => canManage && (isOwner || member.role !== "owner");

  const refresh = async (member: Member) => {
    await queryClient.invalidateQueries({ queryKey: tenantKeys.users(tenant.id) });
    // A change to one's own membership also changes permissions.
    if (member.id === me.user.id) await queryClient.invalidateQueries({ queryKey: authKeys.me });
  };

  return (
    <>
      {leftoverKeys.map(({ member, count }) => (
        <Alert key={member.id}>
          <p>{t("users.keysStillActive", { name: member.name, count })}</p>
          {can("api_key.manage") ? (
            <Link
              to="/api-keys"
              className="font-medium underline underline-offset-2 focus-visible:outline-2 focus-visible:outline-ring"
            >
              {t("users.reviewKeys")}
            </Link>
          ) : null}
        </Alert>
      ))}
      <PagedList query={query} empty={t("users.empty")}>
        {(members) => (
          <Table label={t("nav.users")}>
            <thead>
              <tr>
                <Th>{t("users.name")}</Th>
                <Th>{t("users.role")}</Th>
                <Th>{t("common.status")}</Th>
                <Th>{t("users.lastLogin")}</Th>
                {canManage ? <Th>{t("common.actions")}</Th> : null}
              </tr>
            </thead>
            <tbody>
              {members.map((member) => (
                <tr key={member.id}>
                  <Td>
                    <span className="font-medium">{member.name}</span>
                    {member.id === me.user.id ? (
                      <span className="text-muted-foreground"> {t("users.you")}</span>
                    ) : null}
                    <span className="block text-xs text-muted-foreground">{member.email}</span>
                  </Td>
                  <Td>{roleLabel(t, member.role)}</Td>
                  <Td>
                    <Badge tone={member.status === "active" ? "success" : "neutral"}>
                      {statusLabel(t, member.status)}
                    </Badge>
                  </Td>
                  <Td>
                    <DateTime value={member.last_login_at} fallback={t("common.never")} />
                  </Td>
                  {canManage ? (
                    <Td>
                      {mayChange(member) ? (
                        <div className="flex gap-2">
                          <Button
                            variant="outline"
                            size="sm"
                            aria-label={t("users.changeRoleOf", { name: member.name })}
                            onClick={() => setDialog({ kind: "role", member })}
                          >
                            {t("users.changeRole")}
                          </Button>
                          <Button
                            variant="outline"
                            size="sm"
                            aria-label={t("users.removeNamed", { name: member.name })}
                            onClick={() => setDialog({ kind: "remove", member })}
                          >
                            {t("users.remove")}
                          </Button>
                        </div>
                      ) : (
                        <span className="text-xs text-muted-foreground">
                          {t("users.ownerOnly")}
                        </span>
                      )}
                    </Td>
                  ) : null}
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </PagedList>
      {canManage ? <Invitations tenantId={tenant.id} isOwner={isOwner} /> : null}
      {dialog?.kind === "role" ? (
        <RoleDialog
          member={dialog.member}
          self={dialog.member.id === me.user.id}
          mayGrantOwner={isOwner}
          onSaved={() => refresh(dialog.member)}
          onClose={close}
        />
      ) : null}
      {dialog?.kind === "remove" ? (
        <ConfirmDialog
          title={t("users.removeTitle", { name: dialog.member.name })}
          description={
            <>
              <p>
                {dialog.member.id === me.user.id
                  ? t("users.removeSelfDescription", { tenant: tenant.name })
                  : t("users.removeDescription", {
                      email: dialog.member.email,
                      tenant: tenant.name,
                    })}
              </p>
              <p className="mt-2">{t("users.removeKeysNote")}</p>
            </>
          }
          confirmLabel={t("users.remove")}
          onConfirm={async () => {
            const removal = await removeMember(dialog.member.id);
            await refresh(dialog.member);
            return removal;
          }}
          onSuccess={({ active_api_keys: count }) => {
            const { member } = dialog;
            if (count > 0) {
              setLeftoverKeys((current) => [
                ...current.filter((entry) => entry.member.id !== member.id),
                { member, count },
              ]);
            }
            close();
          }}
          onClose={close}
        />
      ) : null}
    </>
  );
}

function RoleDialog({
  member,
  self,
  mayGrantOwner,
  onSaved,
  onClose,
}: {
  member: Member;
  self: boolean;
  mayGrantOwner: boolean;
  onSaved: () => Promise<void>;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [role, setRole] = useState(member.role);
  const roles: string[] = TENANT_ROLES.filter((r) => mayGrantOwner || r !== "owner");
  if (!roles.includes(member.role)) roles.unshift(member.role);
  return (
    <ConfirmDialog
      title={t("users.changeRoleOf", { name: member.name })}
      description={self ? t("users.changeOwnRoleWarning") : undefined}
      confirmLabel={t("common.save")}
      destructive={false}
      onConfirm={async () => {
        if (role === member.role) return;
        await updateMemberRole(member.id, role);
        await onSaved();
      }}
      onClose={onClose}
    >
      <Field label={t("users.role")}>
        {(control) => (
          <Select
            {...control}
            data-autofocus
            value={role}
            onChange={(e) => setRole(e.target.value)}
          >
            {roles.map((r) => (
              <option key={r} value={r}>
                {roleLabel(t, r)}
              </option>
            ))}
          </Select>
        )}
      </Field>
    </ConfirmDialog>
  );
}

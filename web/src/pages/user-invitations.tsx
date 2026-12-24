import { useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { ConfirmDialog } from "@/components/confirm-dialog";
import { DateTime } from "@/components/date-time";
import { OneTimeValueDialog } from "@/components/one-time-value-dialog";
import { PagedList } from "@/components/paged-list";
import { Alert } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Table, Td, Th } from "@/components/ui/table";
import { TENANT_ROLES } from "@/lib/auth";
import { roleLabel } from "@/lib/labels";
import { usePagedQuery } from "@/lib/paging";
import {
  fetchInvitations,
  type Invitation,
  inviteMember,
  resendInvitation,
  revokeInvitation,
  type SentInvitation,
  tenantKeys,
} from "@/lib/tenant-api";

type Open = { kind: "invite" } | { kind: "resend" | "revoke"; invitation: Invitation };

/** Invite people and look after invitations nobody has accepted yet. */
export function Invitations({ tenantId, isOwner }: { tenantId: string; isOwner: boolean }) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const query = usePagedQuery(tenantKeys.invitations(tenantId), fetchInvitations);
  const [dialog, setDialog] = useState<Open | null>(null);
  const [sent, setSent] = useState<SentInvitation | null>(null);
  const close = () => setDialog(null);
  const refresh = () =>
    queryClient.invalidateQueries({ queryKey: tenantKeys.invitations(tenantId) });
  const onSent = (result: SentInvitation) => {
    close();
    setSent(result);
    void refresh();
  };

  return (
    <section aria-labelledby="invitations-title" className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 id="invitations-title" className="text-lg font-semibold">
          {t("invitations.title")}
        </h2>
        <Button onClick={() => setDialog({ kind: "invite" })}>{t("invitations.invite")}</Button>
      </div>
      <div role="status">
        {sent && !sent.accept_url ? (
          <Alert tone="success">{t("invitations.sent", { email: sent.invitation.email })}</Alert>
        ) : null}
      </div>
      <PagedList query={query} empty={t("invitations.empty")}>
        {(invitations) => (
          <Table label={t("invitations.title")}>
            <thead>
              <tr>
                <Th>{t("login.email")}</Th>
                <Th>{t("users.role")}</Th>
                <Th>{t("invitations.invitedBy")}</Th>
                <Th>{t("invitations.expires")}</Th>
                <Th>{t("common.actions")}</Th>
              </tr>
            </thead>
            <tbody>
              {invitations.map((invitation) => {
                const email = invitation.email;
                return (
                  <tr key={invitation.id}>
                    <Td>{email}</Td>
                    <Td>{roleLabel(t, invitation.role)}</Td>
                    <Td>
                      {invitation.invited_by ?? (
                        <span className="text-muted-foreground">{t("invitations.senderGone")}</span>
                      )}
                    </Td>
                    <Td>
                      {Date.parse(invitation.expires_at) <= Date.now() ? (
                        <Badge tone="neutral">{t("invitations.expired")}</Badge>
                      ) : (
                        <DateTime value={invitation.expires_at} />
                      )}
                    </Td>
                    <Td>
                      {isOwner || invitation.role !== "owner" ? (
                        <div className="flex gap-2">
                          <Button
                            variant="outline"
                            size="sm"
                            aria-label={t("invitations.resendTo", { email })}
                            onClick={() => setDialog({ kind: "resend", invitation })}
                          >
                            {t("invitations.resend")}
                          </Button>
                          <Button
                            variant="outline"
                            size="sm"
                            aria-label={t("invitations.revokeFor", { email })}
                            onClick={() => setDialog({ kind: "revoke", invitation })}
                          >
                            {t("invitations.revoke")}
                          </Button>
                        </div>
                      ) : (
                        <span className="text-xs text-muted-foreground">
                          {t("invitations.ownerOnly")}
                        </span>
                      )}
                    </Td>
                  </tr>
                );
              })}
            </tbody>
          </Table>
        )}
      </PagedList>
      {dialog?.kind === "invite" ? (
        <InviteDialog mayGrantOwner={isOwner} onSent={onSent} onClose={close} />
      ) : dialog?.kind === "resend" ? (
        <ConfirmDialog
          title={t("invitations.resendTo", { email: dialog.invitation.email })}
          description={t("invitations.resendDescription")}
          confirmLabel={t("invitations.resend")}
          destructive={false}
          onConfirm={() => resendInvitation(dialog.invitation.id)}
          onSuccess={onSent}
          onClose={close}
        />
      ) : dialog?.kind === "revoke" ? (
        <ConfirmDialog
          title={t("invitations.revokeFor", { email: dialog.invitation.email })}
          description={t("invitations.revokeDescription")}
          confirmLabel={t("invitations.revoke")}
          onConfirm={async () => {
            await revokeInvitation(dialog.invitation.id);
            await refresh();
          }}
          onSuccess={() => {
            setSent(null);
            close();
          }}
          onClose={close}
        />
      ) : null}
      {sent?.accept_url ? (
        <OneTimeValueDialog
          title={t("invitations.linkTitle", { email: sent.invitation.email })}
          description={t("invitations.linkDescription")}
          label={t("invitations.link")}
          value={sent.accept_url}
          doneLabel={t("invitations.linkDone")}
          onClose={() => setSent(null)}
        />
      ) : null}
    </section>
  );
}

function InviteDialog({
  mayGrantOwner,
  onSent,
  onClose,
}: {
  mayGrantOwner: boolean;
  onSent: (sent: SentInvitation) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [email, setEmail] = useState("");
  const [role, setRole] = useState("viewer");
  const [invalid, setInvalid] = useState(false);
  return (
    <ConfirmDialog
      title={t("invitations.invite")}
      description={t("invitations.inviteDescription")}
      confirmLabel={t("invitations.send")}
      destructive={false}
      validate={() => {
        const valid = /^\S+@\S+$/.test(email.trim());
        setInvalid(!valid);
        return valid;
      }}
      onConfirm={() => inviteMember({ email: email.trim(), role })}
      onSuccess={onSent}
      onClose={onClose}
    >
      <div className="flex flex-col gap-4">
        <Field
          label={t("login.email")}
          error={invalid ? t("login.errors.emailInvalid") : undefined}
        >
          {(control) => (
            <Input
              {...control}
              data-autofocus
              type="email"
              autoComplete="off"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          )}
        </Field>
        <Field label={t("users.role")}>
          {(control) => (
            <Select {...control} value={role} onChange={(e) => setRole(e.target.value)}>
              {TENANT_ROLES.filter((r) => mayGrantOwner || r !== "owner").map((r) => (
                <option key={r} value={r}>
                  {roleLabel(t, r)}
                </option>
              ))}
            </Select>
          )}
        </Field>
      </div>
    </ConfirmDialog>
  );
}

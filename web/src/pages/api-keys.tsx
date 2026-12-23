import { useQueryClient } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { ConfirmDialog } from "@/components/confirm-dialog";
import { DateTime } from "@/components/date-time";
import { PageHeader } from "@/components/page-header";
import { PagedList } from "@/components/paged-list";
import { RequireTenant } from "@/components/require-tenant";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Table, Td, Th } from "@/components/ui/table";
import { usePagedQuery } from "@/lib/paging";
import { useCan } from "@/lib/session";
import {
  type ApiKey,
  type ApiKeyWithSecret,
  fetchApiKeys,
  revokeApiKey,
  rotateApiKey,
  tenantKeys,
} from "@/lib/tenant-api";
import { CreateApiKeyDialog } from "./api-key-create";
import { SecretDialog } from "./api-key-secret";

export function ApiKeysPage() {
  return (
    <RequireTenant>{(_me, tenant) => <ApiKeyList key={tenant.id} {...tenant} />}</RequireTenant>
  );
}

type KeyState = "active" | "expired" | "revoked";

function keyState(key: ApiKey): KeyState {
  if (key.revoked_at) return "revoked";
  if (key.expires_at && Date.parse(key.expires_at) <= Date.now()) return "expired";
  return "active";
}

type OpenDialog =
  | { kind: "create" }
  | { kind: "rotate" | "revoke"; key: ApiKey }
  | { kind: "secret"; issued: ApiKeyWithSecret };

function ApiKeyList({ id: tenantId }: { id: string }) {
  const { t } = useTranslation();
  const canManage = useCan()("api_key.manage");
  const queryClient = useQueryClient();
  const query = usePagedQuery(tenantKeys.apiKeys(tenantId), fetchApiKeys);
  const [dialog, setDialog] = useState<OpenDialog | null>(null);
  const close = () => setDialog(null);
  const refresh = () => queryClient.invalidateQueries({ queryKey: tenantKeys.apiKeys(tenantId) });

  /** Show the secret first: it exists only in this response. */
  const showSecret = (issued: ApiKeyWithSecret) => {
    setDialog({ kind: "secret", issued });
    void refresh();
  };

  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        title={t("nav.apiKeys")}
        description={t("apiKeys.description")}
        action={
          canManage ? (
            <Button onClick={() => setDialog({ kind: "create" })}>
              <Plus aria-hidden="true" />
              {t("apiKeys.create")}
            </Button>
          ) : null
        }
      />
      <PagedList query={query} empty={t("apiKeys.empty")}>
        {(keys) => (
          <Table label={t("nav.apiKeys")}>
            <thead>
              <tr>
                <Th>{t("apiKeys.name")}</Th>
                <Th>{t("common.status")}</Th>
                <Th>{t("apiKeys.permissions")}</Th>
                <Th>{t("apiKeys.allowedIps")}</Th>
                <Th>{t("apiKeys.createdBy")}</Th>
                <Th>{t("apiKeys.expires")}</Th>
                <Th>{t("apiKeys.lastUsed")}</Th>
                {canManage ? <Th>{t("common.actions")}</Th> : null}
              </tr>
            </thead>
            <tbody>
              {keys.map((key) => {
                const state = keyState(key);
                return (
                  <tr key={key.id}>
                    <Td>
                      <span className="font-medium">{key.name}</span>
                      <code className="block text-xs text-muted-foreground">{key.key_prefix}</code>
                    </Td>
                    <Td>
                      <Badge tone={state === "active" ? "success" : "danger"}>
                        {t(`apiKeys.state.${state}`)}
                      </Badge>
                    </Td>
                    <Td>
                      <ul className="flex max-w-xs flex-wrap gap-1">
                        {key.permissions.map((permission) => (
                          <li key={permission}>
                            <Badge className="font-mono">{permission}</Badge>
                          </li>
                        ))}
                      </ul>
                    </Td>
                    <Td className="font-mono text-xs">
                      {key.allowed_ips?.length ? key.allowed_ips.join(", ") : t("apiKeys.anyIp")}
                    </Td>
                    <Td>
                      {key.created_by?.name ?? (
                        <span className="text-muted-foreground">{t("apiKeys.creatorDeleted")}</span>
                      )}
                    </Td>
                    <Td>
                      <DateTime value={key.expires_at} fallback={t("common.never")} />
                    </Td>
                    <Td>
                      <DateTime value={key.last_used_at} fallback={t("common.never")} />
                    </Td>
                    {canManage ? (
                      <Td>
                        {state === "revoked" ? null : (
                          <div className="flex gap-2">
                            <Button
                              variant="outline"
                              size="sm"
                              aria-label={t("apiKeys.rotateNamed", { name: key.name })}
                              onClick={() => setDialog({ kind: "rotate", key })}
                            >
                              {t("apiKeys.rotate")}
                            </Button>
                            <Button
                              variant="outline"
                              size="sm"
                              aria-label={t("apiKeys.revokeNamed", { name: key.name })}
                              onClick={() => setDialog({ kind: "revoke", key })}
                            >
                              {t("apiKeys.revoke")}
                            </Button>
                          </div>
                        )}
                      </Td>
                    ) : null}
                  </tr>
                );
              })}
            </tbody>
          </Table>
        )}
      </PagedList>
      {dialog?.kind === "create" ? (
        <CreateApiKeyDialog onCreated={showSecret} onClose={close} />
      ) : null}
      {dialog?.kind === "rotate" ? (
        <RotateDialog apiKey={dialog.key} onRotated={showSecret} onClose={close} />
      ) : null}
      {dialog?.kind === "revoke" ? (
        <ConfirmDialog
          title={t("apiKeys.revokeNamed", { name: dialog.key.name })}
          description={t("apiKeys.revokeDescription")}
          confirmLabel={t("apiKeys.revoke")}
          onConfirm={async () => {
            await revokeApiKey(dialog.key.id);
            await refresh();
          }}
          onClose={close}
        />
      ) : null}
      {dialog?.kind === "secret" ? <SecretDialog issued={dialog.issued} onClose={close} /> : null}
    </div>
  );
}

function RotateDialog({
  apiKey,
  onRotated,
  onClose,
}: {
  apiKey: ApiKey;
  onRotated: (issued: ApiKeyWithSecret) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  return (
    <ConfirmDialog
      title={t("apiKeys.rotateNamed", { name: apiKey.name })}
      description={t("apiKeys.rotateDescription")}
      confirmLabel={t("apiKeys.rotate")}
      onConfirm={() => rotateApiKey(apiKey.id)}
      onSuccess={onRotated}
      onClose={onClose}
    />
  );
}

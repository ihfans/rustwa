import { useTranslation } from "react-i18next";
import { OneTimeValueDialog } from "@/components/one-time-value-dialog";
import type { ApiKeyWithSecret } from "@/lib/tenant-api";

/** Shows a new key's secret once. */
export function SecretDialog({
  issued,
  onClose,
}: {
  issued: ApiKeyWithSecret;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  return (
    <OneTimeValueDialog
      title={t("apiKeys.secretTitle", { name: issued.api_key.name })}
      description={t("apiKeys.secretDescription")}
      label={t("apiKeys.secret")}
      value={issued.secret}
      doneLabel={t("apiKeys.secretSaved")}
      onClose={onClose}
    />
  );
}

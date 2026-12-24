import { useTranslation } from "react-i18next";
import { Alert } from "@/components/ui/alert";

/**
 * With a separate admin listener, the public address answers 404 for all of
 * `/admin/v1`, even for someone whose session lists platform permissions.
 */
export function AdminNotServedHere() {
  const { t } = useTranslation();
  return (
    <Alert>
      <p className="font-semibold">{t("admin.notServedTitle")}</p>
      <p className="mt-1">{t("admin.notServedDescription")}</p>
    </Alert>
  );
}

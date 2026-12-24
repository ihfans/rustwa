import { useTranslation } from "react-i18next";
import { Badge } from "@/components/ui/badge";
import { statusLabel } from "@/lib/labels";

export function TenantStatusBadge({ status }: { status: string }) {
  const { t } = useTranslation();
  const tone = status === "active" ? "success" : status === "suspended" ? "danger" : "neutral";
  return <Badge tone={tone}>{statusLabel(t, status)}</Badge>;
}

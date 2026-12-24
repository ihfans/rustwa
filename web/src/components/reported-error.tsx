import { useTranslation } from "react-i18next";
import { reportedErrorLabel } from "@/lib/labels";

/** An error stored with a session, message or delivery: words first, stable code after. */
export function ReportedErrorText({ code, reason }: { code: string; reason?: string | null }) {
  const { t } = useTranslation();
  const label = reportedErrorLabel(t, code);
  return (
    <span>
      {label === code ? null : `${label} `}
      <code className="text-xs break-all text-muted-foreground">
        {reason ? `${code}: ${reason}` : code}
      </code>
    </span>
  );
}

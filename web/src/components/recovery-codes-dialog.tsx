import { Copy } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { Dialog, DialogActions } from "@/components/ui/dialog";

/** Shows new recovery codes once. Closing it drops the only copy in the page. */
export function RecoveryCodesDialog({ codes, onClose }: { codes: string[]; onClose: () => void }) {
  const { t } = useTranslation();
  const [copy, setCopy] = useState<"copied" | "manual" | null>(null);
  const copyAll = async () => {
    try {
      await navigator.clipboard.writeText(codes.join("\n"));
      setCopy("copied");
    } catch {
      setCopy("manual");
    }
  };
  return (
    <Dialog
      title={t("mfa.recoveryTitle")}
      description={t("mfa.recoveryDescription")}
      dismissible={false}
      onClose={onClose}
    >
      <ul
        aria-label={t("mfa.recoveryTitle")}
        className="grid gap-1 rounded-md border bg-muted p-3 font-mono text-sm sm:grid-cols-2"
      >
        {codes.map((code) => (
          <li key={code}>{code}</li>
        ))}
      </ul>
      <p role="status" className="mt-2 min-h-5 text-sm text-muted-foreground">
        {copy === "copied" ? t("mfa.copied") : copy === "manual" ? t("mfa.copyManual") : ""}
      </p>
      <DialogActions>
        <Button variant="outline" data-autofocus onClick={() => void copyAll()}>
          <Copy aria-hidden="true" />
          {t("mfa.copyCodes")}
        </Button>
        <Button onClick={onClose}>{t("mfa.codesSaved")}</Button>
      </DialogActions>
    </Dialog>
  );
}

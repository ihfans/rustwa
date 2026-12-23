import { Copy } from "lucide-react";
import { useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { Dialog, DialogActions } from "@/components/ui/dialog";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import type { ApiKeyWithSecret } from "@/lib/tenant-api";

/** Shows a new key's secret once. Closing it drops the only copy in the page. */
export function SecretDialog({
  issued,
  onClose,
}: {
  issued: ApiKeyWithSecret;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const input = useRef<HTMLInputElement>(null);
  const [copy, setCopy] = useState<"copied" | "manual" | null>(null);

  const copySecret = async () => {
    try {
      // The Clipboard API is missing on plain HTTP; fall back to a selection.
      await navigator.clipboard.writeText(issued.secret);
      setCopy("copied");
    } catch {
      input.current?.focus();
      input.current?.select();
      setCopy("manual");
    }
  };

  return (
    <Dialog
      title={t("apiKeys.secretTitle", { name: issued.api_key.name })}
      description={t("apiKeys.secretDescription")}
      dismissible={false}
      onClose={onClose}
    >
      <Field label={t("apiKeys.secret")}>
        {(control) => (
          <Input
            {...control}
            ref={input}
            readOnly
            autoComplete="off"
            className="font-mono"
            value={issued.secret}
            onFocus={(event) => event.target.select()}
          />
        )}
      </Field>
      <p role="status" className="mt-2 min-h-5 text-sm text-muted-foreground">
        {copy === "copied" ? t("apiKeys.copied") : copy === "manual" ? t("apiKeys.copyManual") : ""}
      </p>
      <DialogActions>
        <Button variant="outline" data-autofocus onClick={() => void copySecret()}>
          <Copy aria-hidden="true" />
          {t("apiKeys.copy")}
        </Button>
        <Button onClick={onClose}>{t("apiKeys.secretSaved")}</Button>
      </DialogActions>
    </Dialog>
  );
}

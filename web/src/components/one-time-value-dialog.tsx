import { Copy } from "lucide-react";
import { useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { Dialog, DialogActions } from "@/components/ui/dialog";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";

/** Shows a value that cannot be fetched again. Closing it drops the only copy in the page. */
export function OneTimeValueDialog({
  title,
  description,
  label,
  value,
  doneLabel,
  onClose,
}: {
  title: string;
  description: string;
  label: string;
  value: string;
  doneLabel: string;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const input = useRef<HTMLInputElement>(null);
  const [copy, setCopy] = useState<"copied" | "manual" | null>(null);

  const copyValue = async () => {
    try {
      // The Clipboard API is missing on plain HTTP; fall back to a selection.
      await navigator.clipboard.writeText(value);
      setCopy("copied");
    } catch {
      input.current?.focus();
      input.current?.select();
      setCopy("manual");
    }
  };

  return (
    <Dialog title={title} description={description} dismissible={false} onClose={onClose}>
      <Field label={label}>
        {(control) => (
          <Input
            {...control}
            ref={input}
            readOnly
            autoComplete="off"
            className="font-mono"
            value={value}
            onFocus={(event) => event.target.select()}
          />
        )}
      </Field>
      <p role="status" className="mt-2 min-h-5 text-sm text-muted-foreground">
        {copy === "copied" ? t("apiKeys.copied") : copy === "manual" ? t("apiKeys.copyManual") : ""}
      </p>
      <DialogActions>
        <Button variant="outline" data-autofocus onClick={() => void copyValue()}>
          <Copy aria-hidden="true" />
          {t("apiKeys.copy")}
        </Button>
        <Button onClick={onClose}>{doneLabel}</Button>
      </DialogActions>
    </Dialog>
  );
}

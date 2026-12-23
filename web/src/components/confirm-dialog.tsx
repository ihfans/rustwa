import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { ErrorDetails } from "@/components/error-details";
import { Button } from "@/components/ui/button";
import { Dialog, DialogActions } from "@/components/ui/dialog";
import { useAction } from "@/lib/use-action";

/** Ask before a consequential action; stays open and explains when it fails. */
export function ConfirmDialog<R>({
  title,
  description,
  confirmLabel,
  destructive = true,
  validate,
  onConfirm,
  onClose,
  onSuccess = onClose,
  children,
}: {
  title: string;
  description?: ReactNode;
  confirmLabel: string;
  destructive?: boolean;
  /** Return false to keep the dialog open without sending anything. */
  validate?: () => boolean;
  onConfirm: () => Promise<R>;
  /** Called with the result after success; closes the dialog unless given. */
  onSuccess?: (result: R) => void;
  onClose: () => void;
  children?: ReactNode;
}) {
  const { t } = useTranslation();
  const action = useAction(onConfirm);
  const close = () => {
    if (!action.pending) onClose();
  };
  return (
    <Dialog title={title} description={description} onClose={close}>
      <form
        noValidate
        onSubmit={async (event) => {
          event.preventDefault();
          if (validate && !validate()) return;
          const result = await action.run();
          if (result.ok) onSuccess(result.data);
        }}
      >
        {children}
        {action.error ? (
          <div className="mt-4">
            <ErrorDetails error={action.error} title={t("errors.actionFailed")} />
          </div>
        ) : null}
        <DialogActions>
          <Button
            variant="outline"
            data-autofocus={children ? undefined : true}
            aria-disabled={action.pending || undefined}
            onClick={close}
          >
            {t("common.cancel")}
          </Button>
          <Button
            type="submit"
            variant={destructive ? "destructive" : "default"}
            aria-disabled={action.pending || undefined}
          >
            {action.pending ? t("common.working") : confirmLabel}
          </Button>
        </DialogActions>
      </form>
    </Dialog>
  );
}

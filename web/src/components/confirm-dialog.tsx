import { type ReactNode, useEffect, useRef, useState } from "react";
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
  showsError,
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
  /** True for an error that `children` shows at a field, so it is not repeated below. */
  showsError?: (error: unknown) => boolean;
  onConfirm: () => Promise<R>;
  /** Called with the result after success; closes the dialog unless given. */
  onSuccess?: (result: R) => void;
  onClose: () => void;
  /** A function also receives the error of the last attempt. */
  children?: ReactNode | ((error: unknown) => ReactNode);
}) {
  const { t } = useTranslation();
  const action = useAction(onConfirm);
  const form = useRef<HTMLFormElement>(null);
  const [refusals, setRefusals] = useState(0);
  // Runs after the field errors are on screen, also when the step-up prompt was open.
  useEffect(() => {
    if (refusals > 0) form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [refusals]);
  const refused = () => setRefusals((count) => count + 1);
  const close = () => {
    if (!action.pending) onClose();
  };
  return (
    <Dialog title={title} description={description} onClose={close}>
      <form
        ref={form}
        noValidate
        onSubmit={async (event) => {
          event.preventDefault();
          if (validate && !validate()) return refused();
          const result = await action.run();
          if (result.ok) onSuccess(result.data);
          else refused();
        }}
      >
        {typeof children === "function" ? children(action.error) : children}
        {action.error && !showsError?.(action.error) ? (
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

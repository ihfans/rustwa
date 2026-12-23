import {
  createContext,
  type ReactNode,
  useCallback,
  useContext,
  useEffect,
  useRef,
  useState,
} from "react";
import { useTranslation } from "react-i18next";
import { ErrorDetails } from "@/components/error-details";
import { Button } from "@/components/ui/button";
import { Dialog, DialogActions } from "@/components/ui/dialog";
import { Field } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { ApiError, onSessionLost } from "@/lib/api";
import { stepUp } from "@/lib/auth";

/** The user closed the password prompt, so the action did not run. */
export class StepUpCancelledError extends Error {
  override readonly name = "StepUpCancelledError";
}

type RunWithStepUp = <R>(action: () => Promise<R>) => Promise<R>;

const StepUpContext = createContext<RunWithStepUp>((action) => action());

/** Wraps an action: on STEP_UP_REQUIRED, confirm the password and retry once. */
export function useStepUp(): RunWithStepUp {
  return useContext(StepUpContext);
}

interface Prompt {
  promise: Promise<void>;
  resolve: () => void;
  reject: (error: Error) => void;
}

export function StepUpProvider({ children }: { children: ReactNode }) {
  const prompt = useRef<Prompt | null>(null);
  const [open, setOpen] = useState(false);

  const settle = useCallback((confirmed: boolean) => {
    const current = prompt.current;
    prompt.current = null;
    setOpen(false);
    if (confirmed) current?.resolve();
    else current?.reject(new StepUpCancelledError());
  }, []);
  const cancel = useCallback(() => settle(false), [settle]);

  useEffect(() => onSessionLost(cancel), [cancel]);

  const run = useCallback<RunWithStepUp>(async (action) => {
    try {
      return await action();
    } catch (error) {
      if (!(error instanceof ApiError) || error.code !== "STEP_UP_REQUIRED") throw error;
    }
    if (!prompt.current) {
      let resolve = () => {};
      let reject: Prompt["reject"] = () => {};
      const promise = new Promise<void>((onResolve, onReject) => {
        resolve = onResolve;
        reject = onReject;
      });
      prompt.current = { promise, resolve, reject };
      setOpen(true);
    }
    await prompt.current.promise;
    return action();
  }, []);

  return (
    <StepUpContext value={run}>
      {children}
      {open ? <StepUpDialog onConfirmed={() => settle(true)} onCancel={cancel} /> : null}
    </StepUpContext>
  );
}

function StepUpDialog({
  onConfirmed,
  onCancel,
}: {
  onConfirmed: () => void;
  onCancel: () => void;
}) {
  const { t } = useTranslation();
  const [password, setPassword] = useState("");
  const [missing, setMissing] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const wrongPassword = error instanceof ApiError && error.code === "INVALID_CREDENTIALS";

  const submit = async () => {
    if (pending) return;
    setMissing(password === "");
    if (password === "") return;
    setPending(true);
    setError(null);
    try {
      await stepUp(password);
      onConfirmed();
    } catch (cause) {
      setError(cause);
      setPending(false);
    }
  };

  return (
    <Dialog title={t("stepUp.title")} description={t("stepUp.description")} onClose={onCancel}>
      <form
        noValidate
        className="flex flex-col gap-4"
        onSubmit={(event) => {
          event.preventDefault();
          void submit();
        }}
      >
        <Field
          label={t("stepUp.password")}
          error={
            missing
              ? t("login.errors.passwordRequired")
              : wrongPassword
                ? t("stepUp.wrongPassword")
                : undefined
          }
        >
          {(control) => (
            <Input
              {...control}
              data-autofocus
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
            />
          )}
        </Field>
        {error && !wrongPassword ? <ErrorDetails error={error} /> : null}
        <DialogActions>
          <Button variant="outline" onClick={onCancel}>
            {t("common.cancel")}
          </Button>
          <Button type="submit" aria-disabled={pending || undefined}>
            {pending ? t("common.working") : t("stepUp.confirm")}
          </Button>
        </DialogActions>
      </form>
    </Dialog>
  );
}

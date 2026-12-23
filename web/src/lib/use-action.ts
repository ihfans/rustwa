import { useRef, useState } from "react";
import { StepUpCancelledError, useStepUp } from "@/components/step-up";

export type ActionResult<R> = { ok: true; data: R } | { ok: false; error: unknown };

/**
 * Run a user-triggered request: ignores double submits, asks for the password
 * when the server wants a step-up, and exposes pending and error state.
 * Results and arguments are not cached, so secrets do not outlive the caller.
 */
export function useAction<A extends unknown[], R>(action: (...args: A) => Promise<R>) {
  const withStepUp = useStepUp();
  const busy = useRef(false);
  const [state, setState] = useState<{ pending: boolean; error: unknown }>({
    pending: false,
    error: null,
  });

  const run = async (...args: A): Promise<ActionResult<R>> => {
    if (busy.current) return { ok: false, error: null };
    busy.current = true;
    setState({ pending: true, error: null });
    try {
      const data = await withStepUp(() => action(...args));
      setState({ pending: false, error: null });
      return { ok: true, data };
    } catch (error) {
      const cancelled = error instanceof StepUpCancelledError;
      setState({ pending: false, error: cancelled ? null : error });
      return { ok: false, error };
    } finally {
      busy.current = false;
    }
  };

  return { run, ...state };
}

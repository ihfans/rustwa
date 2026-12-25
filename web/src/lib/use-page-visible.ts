import { useSyncExternalStore } from "react";

function subscribe(onChange: () => void): () => void {
  document.addEventListener("visibilitychange", onChange);
  return () => document.removeEventListener("visibilitychange", onChange);
}

/** Whether this tab is on screen. */
export const usePageVisible = (): boolean =>
  useSyncExternalStore(subscribe, () => !document.hidden);

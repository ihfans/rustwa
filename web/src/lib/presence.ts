/**
 * Whether somebody is using this page. An open page keeps polling and renewing its sign-in; such
 * requests are marked, so that the idle timeout of the workspace still ends the session.
 */
const AWAY_AFTER_MS = 60_000;
const SIGNS = ["pointerdown", "pointermove", "keydown", "wheel", "touchstart"] as const;

let lastSign = Date.now();

export function noteInteraction(): void {
  lastSign = Date.now();
}

for (const sign of SIGNS) {
  window.addEventListener(sign, noteInteraction, { capture: true, passive: true });
}

export const isAway = (): boolean => Date.now() - lastSign > AWAY_AFTER_MS;

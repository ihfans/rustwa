/**
 * Coordinates access-token refresh within a tab and between tabs.
 *
 * The server rotates the refresh token on every use and treats reuse of an old
 * one as theft, revoking the session. Two refreshes must therefore never run
 * with the same token. A shared marker records each completed refresh: a caller
 * that sees the marker changed since its request was sent skips its own refresh.
 */
const MARKER_KEY = "rustwa.auth.refreshed";
const LEASE_KEY = "rustwa.auth.refresh_lease";
const LOCK_NAME = "rustwa.auth.refresh";
const LEASE_MS = 30_000;
const LEASE_SETTLE_MS = 30;
const LEASE_POLL_MS = 50;

let memoryMarker = "";
let inFlight: { observed: string; promise: Promise<void> } | null = null;

function storage(): Storage | null {
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

/** Unique enough for coordination; crypto.randomUUID is missing on plain HTTP. */
export function uniqueMark(): string {
  return `${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`;
}

export function refreshMarker(): string {
  return storage()?.getItem(MARKER_KEY) ?? memoryMarker;
}

/** Record that the session cookies were just renewed (refresh, login or setup). */
export function markSessionRenewed(): void {
  memoryMarker = uniqueMark();
  try {
    storage()?.setItem(MARKER_KEY, memoryMarker);
  } catch {
    // Storage full or blocked: coordination falls back to this tab only.
  }
}

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

function readLease(store: Storage): { id: string; until: number } | null {
  try {
    const lease: unknown = JSON.parse(store.getItem(LEASE_KEY) ?? "null");
    if (typeof lease !== "object" || lease === null) return null;
    const { id, until } = lease as { id?: unknown; until?: unknown };
    return typeof id === "string" && typeof until === "number" ? { id, until } : null;
  } catch {
    return null;
  }
}

/** Best-effort lock for browsers without Web Locks (for example plain HTTP on a LAN). */
async function withLease(task: () => Promise<void>): Promise<void> {
  const store = storage();
  if (!store) return task();
  const id = uniqueMark();
  const deadline = Date.now() + LEASE_MS + 1_000;
  while (Date.now() < deadline) {
    const current = readLease(store);
    if (current && current.until > Date.now()) {
      await sleep(LEASE_POLL_MS);
      continue;
    }
    try {
      store.setItem(LEASE_KEY, JSON.stringify({ id, until: Date.now() + LEASE_MS }));
    } catch {
      return task();
    }
    // Let a tab that wrote at the same moment win or lose before acting.
    await sleep(LEASE_SETTLE_MS);
    if (readLease(store)?.id !== id) continue;
    try {
      return await task();
    } finally {
      if (readLease(store)?.id === id) store.removeItem(LEASE_KEY);
    }
  }
  return task();
}

async function withCrossTabLock(task: () => Promise<void>): Promise<void> {
  if (typeof navigator !== "undefined" && navigator.locks) {
    await navigator.locks.request(LOCK_NAME, task);
    return;
  }
  await withLease(task);
}

/**
 * Run `refresh` at most once for everyone who observed the same marker.
 * `observed` must be read before the request that failed was sent.
 */
export function refreshOnce(observed: string, refresh: () => Promise<void>): Promise<void> {
  if (inFlight?.observed === observed) return inFlight.promise;
  const promise = withCrossTabLock(async () => {
    if (refreshMarker() !== observed) return;
    await refresh();
    markSessionRenewed();
  }).finally(() => {
    if (inFlight?.promise === promise) inFlight = null;
  });
  inFlight = { observed, promise };
  return promise;
}

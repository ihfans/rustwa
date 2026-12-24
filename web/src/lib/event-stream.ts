import { useEffect, useEffectEvent, useState } from "react";
import { z } from "zod";
import { ApiError, withQuery } from "./api";

/** EventSource only delivers named events that have a listener, so every name is listed. */
const EVENT_TYPES = [
  "session.created",
  "session.connected",
  "session.disconnected",
  "session.reconnecting",
  "session.qr.updated",
  "session.logged_out",
  "session.status_changed",
  "session.deleted",
  "message.queued",
  "message.sent",
  "message.delivered",
  "message.read",
  "message.failed",
  "message.unknown",
  "message.received",
  "message.reaction",
] as const;
const GAP_EVENT = "stream.gap";

const envelopeSchema = z.object({
  id: z.string().min(1).max(64),
  type: z.enum(EVENT_TYPES),
  tenant_id: z.string(),
  session_id: z.string().nullable(),
  occurred_at: z.string().refine((value) => !Number.isNaN(Date.parse(value))),
  data: z.record(z.string(), z.unknown()),
});
export type EventEnvelope = z.infer<typeof envelopeSchema>;

/** `live`: changes arrive by themselves. Otherwise the page has to poll. */
export type StreamState = "connecting" | "live" | "offline";

const MAX_SEEN = 500;
const FIRST_DELAY_MS = 1_000;
const MAX_DELAY_MS = 30_000;
/** A connection that lasted this long was fine; the next failure starts a new count. */
const STABLE_MS = 10_000;
/** A hidden page gives its connection back: browsers allow only a few per server. */
const HIDDEN_CLOSE_MS = 10_000;

export interface StreamOptions {
  /**
   * A cheap request to the same resource, sent before reconnecting. EventSource hides why it was
   * refused; this renews an expired sign-in and tells whether access is gone for good.
   */
  check: () => Promise<unknown>;
  onEvent: (event: EventEnvelope) => void;
  /** Changes may have been missed: load the current state again. */
  onResync: () => void;
  onState: (state: StreamState) => void;
}

function parseEnvelope(event: MessageEvent): EventEnvelope | null {
  try {
    const parsed = envelopeSchema.safeParse(JSON.parse(String(event.data)));
    return parsed.success && parsed.data.type === event.type ? parsed.data : null;
  } catch {
    return null;
  }
}

/** Follow an event stream until the returned function is called. */
export function openEventStream(path: string, options: StreamOptions): () => void {
  const seen = new Set<string>();
  let closed = false;
  let source: EventSource | null = null;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let cursor: string | null = null;
  let failures = 0;
  let refusals = 0;
  let hiddenTimer: ReturnType<typeof setTimeout> | undefined;
  let paused = false;
  /** Changes with each pause and resumption; an older check no longer counts. */
  let turn = 0;

  const isNew = (id: string) => {
    if (seen.has(id)) return false;
    seen.add(id);
    if (seen.size > MAX_SEEN) seen.delete(seen.values().next().value as string);
    return true;
  };

  const reconnectLater = (retryAfterSeconds = 0) => {
    const backoff = Math.min(MAX_DELAY_MS, FIRST_DELAY_MS * 2 ** failures);
    failures += 1;
    const delay = Math.max(retryAfterSeconds * 1_000, backoff * (0.5 + Math.random() / 2));
    timer = setTimeout(() => void reconnect(), delay);
  };

  const reconnect = async () => {
    const mine = turn;
    try {
      await options.check();
    } catch (error) {
      if (closed || mine !== turn) return;
      // Signed out, not allowed or deleted: trying again cannot help.
      if (error instanceof ApiError && [401, 403, 404].includes(error.status)) return;
      reconnectLater(error instanceof ApiError ? error.retryAfterSeconds : undefined);
      return;
    }
    if (!closed && mine === turn) connect();
  };

  const onVisibility = () => {
    clearTimeout(hiddenTimer);
    if (document.hidden) {
      hiddenTimer = setTimeout(() => {
        paused = true;
        turn += 1;
        clearTimeout(timer);
        source?.close();
        source = null;
        options.onState("connecting");
      }, HIDDEN_CLOSE_MS);
    } else if (paused) {
      paused = false;
      turn += 1;
      void reconnect();
    }
  };

  const connect = () => {
    let openedAt: number | null = null;
    const current = new EventSource(withQuery(path, { last_event_id: cursor }));
    source = current;

    current.addEventListener("open", () => {
      openedAt = Date.now();
      refusals = 0;
      // Without a cursor the stream starts now, and anything earlier was missed.
      if (cursor === null) options.onResync();
      options.onState("live");
    });
    current.addEventListener("error", () => {
      if (closed || source !== current) return;
      // Reconnecting is done here, because the browser would not renew the sign-in.
      current.close();
      source = null;
      options.onState("offline");
      if (openedAt === null) {
        refusals += 1;
        // The server may no longer accept this cursor.
        if (refusals >= 2) cursor = null;
      } else if (Date.now() - openedAt >= STABLE_MS) {
        failures = 0;
      }
      reconnectLater();
    });

    const remember = (event: MessageEvent) => {
      if (event.lastEventId) cursor = event.lastEventId;
    };
    for (const type of EVENT_TYPES) {
      current.addEventListener(type, (event) => {
        if (closed) return;
        remember(event);
        const envelope = parseEnvelope(event);
        if (envelope && isNew(envelope.id)) options.onEvent(envelope);
      });
    }
    current.addEventListener(GAP_EVENT, (event) => {
      if (closed) return;
      remember(event);
      options.onResync();
    });
  };

  if (typeof EventSource === "undefined") {
    options.onState("offline");
    return () => {};
  }
  connect();
  document.addEventListener("visibilitychange", onVisibility);
  if (document.hidden) onVisibility();
  return () => {
    closed = true;
    document.removeEventListener("visibilitychange", onVisibility);
    clearTimeout(hiddenTimer);
    clearTimeout(timer);
    source?.close();
    source = null;
  };
}

/** Follow the events of one tenant while the component is on screen. */
export function useEventStream(
  path: string,
  tenantId: string,
  handlers: Pick<StreamOptions, "check" | "onEvent" | "onResync">,
): StreamState {
  const [state, setState] = useState<StreamState>("connecting");
  const check = useEffectEvent(() => handlers.check());
  const onResync = useEffectEvent(() => handlers.onResync());
  // Another tab can switch the shared sign-in to a different tenant.
  const onEvent = useEffectEvent((event: EventEnvelope) => {
    if (event.tenant_id === tenantId) handlers.onEvent(event);
  });
  useEffect(() => {
    setState("connecting");
    return openEventStream(path, {
      check: () => check(),
      onEvent: (event) => onEvent(event),
      onResync: () => onResync(),
      onState: setState,
    });
  }, [path]);
  return state;
}

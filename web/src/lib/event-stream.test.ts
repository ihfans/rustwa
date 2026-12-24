import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { stubEventSource } from "@/test/event-source";
import { ApiError } from "./api";
import { openEventStream } from "./event-stream";

const refused = (status: number, retryAfterSeconds?: number) =>
  new ApiError({ code: "X", message: "x", status, retryAfterSeconds });

describe("event stream", () => {
  let sources: ReturnType<typeof stubEventSource>;
  beforeEach(() => {
    vi.useFakeTimers();
    vi.spyOn(Math, "random").mockReturnValue(1);
    sources = stubEventSource();
  });
  const open: (() => void)[] = [];
  afterEach(() => {
    for (const close of open.splice(0)) close();
    vi.useRealTimers();
  });

  function start(check = vi.fn(async (): Promise<unknown> => undefined)) {
    const handlers = { check, onEvent: vi.fn(), onResync: vi.fn(), onState: vi.fn() };
    const close = openEventStream("/v1/events", handlers);
    open.push(close);
    return { ...handlers, close };
  }

  it("delivers each event once and ignores what it cannot trust", () => {
    const { onEvent } = start();
    sources.last.open();
    sources.last.emit("session.connected", "evt_1");
    sources.last.emit("session.connected", "evt_1");
    sources.last.raw("session.connected", "not json");
    sources.last.raw("session.connected", JSON.stringify({ id: "evt_2" }));
    sources.last.emit("session.connected", "evt_3", {}, { type: "session.deleted" });
    sources.last.emit("session.connected", "evt_4", {}, { occurred_at: "yesterday" });
    expect(onEvent.mock.calls.map(([event]) => event.id)).toEqual(["evt_1"]);
  });

  it("checks access, then continues after the last event", async () => {
    const { check, onEvent, onResync, onState } = start();
    sources.last.open();
    expect(onResync).toHaveBeenCalledTimes(1);
    sources.last.emit("session.connected", "evt_1");
    const first = sources.last;
    first.fail();
    expect(first.closed).toBe(true);
    expect(onState).toHaveBeenLastCalledWith("offline");
    expect(check).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1_000);
    expect(check).toHaveBeenCalledTimes(1);
    expect(sources.last.url).toBe("/v1/events?last_event_id=cursor-evt_1");
    sources.last.open();
    // The cursor covers the pause, and repeated events stay hidden.
    expect(onResync).toHaveBeenCalledTimes(1);
    sources.last.emit("session.connected", "evt_1");
    expect(onEvent).toHaveBeenCalledTimes(1);
    expect(onState).toHaveBeenLastCalledWith("live");
  });

  it("reloads when the server reports a gap", () => {
    const { onResync } = start();
    sources.last.open();
    sources.last.raw("stream.gap", '{"reason":"retention"}');
    expect(onResync).toHaveBeenCalledTimes(2);
  });

  it("waits longer after each failure, and as long as the server asks", async () => {
    const check = vi
      .fn(async (): Promise<unknown> => undefined)
      .mockRejectedValueOnce(refused(503))
      .mockRejectedValueOnce(refused(429, 20));
    start(check);
    sources.last.fail();
    await vi.advanceTimersByTimeAsync(1_000);
    expect(check).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(1_999);
    expect(check).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(check).toHaveBeenCalledTimes(2);
    await vi.advanceTimersByTimeAsync(19_999);
    expect(check).toHaveBeenCalledTimes(2);
    await vi.advanceTimersByTimeAsync(1);
    expect(check).toHaveBeenCalledTimes(3);
    expect(sources.all).toHaveLength(2);
  });

  it("gives up a cursor that the server refuses twice", async () => {
    const { onResync } = start();
    sources.last.open();
    sources.last.emit("session.connected", "evt_1");
    sources.last.fail();
    await vi.advanceTimersByTimeAsync(1_000);
    sources.last.fail();
    await vi.advanceTimersByTimeAsync(2_000);
    expect(sources.last.url).toContain("last_event_id");
    sources.last.fail();
    await vi.advanceTimersByTimeAsync(4_000);
    expect(sources.last.url).toBe("/v1/events");
    sources.last.open();
    expect(onResync).toHaveBeenCalledTimes(2);
  });

  it.each([401, 403, 404])("stops when access is gone (%i)", async (status) => {
    start(vi.fn().mockRejectedValue(refused(status)));
    sources.last.fail();
    await vi.advanceTimersByTimeAsync(120_000);
    expect(sources.all).toHaveLength(1);
  });

  it("gives its connection back while the page is hidden", async () => {
    const hidden = vi.spyOn(document, "hidden", "get");
    const show = (visible: boolean) => {
      hidden.mockReturnValue(!visible);
      document.dispatchEvent(new Event("visibilitychange"));
    };
    const { check, close, onResync } = start();
    sources.last.open();
    sources.last.emit("session.connected", "evt_1");
    // A short look at another tab changes nothing.
    show(false);
    await vi.advanceTimersByTimeAsync(5_000);
    show(true);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(sources.last.closed).toBe(false);

    show(false);
    await vi.advanceTimersByTimeAsync(10_000);
    expect(sources.last.closed).toBe(true);
    await vi.advanceTimersByTimeAsync(600_000);
    expect(check).not.toHaveBeenCalled();
    show(true);
    await vi.advanceTimersByTimeAsync(0);
    expect(sources.all).toHaveLength(2);
    expect(sources.last.url).toBe("/v1/events?last_event_id=cursor-evt_1");
    sources.last.open();
    expect(onResync).toHaveBeenCalledTimes(1);
    close();
    hidden.mockRestore();
  });

  it("does nothing more once closed", async () => {
    const { close, check, onEvent } = start();
    sources.last.open();
    close();
    expect(sources.last.closed).toBe(true);
    sources.last.emit("session.connected", "evt_1");
    sources.last.fail();
    await vi.advanceTimersByTimeAsync(60_000);
    expect(onEvent).not.toHaveBeenCalled();
    expect(check).not.toHaveBeenCalled();
    expect(sources.all).toHaveLength(1);
  });
});

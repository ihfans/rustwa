import { act } from "@testing-library/react";
import { vi } from "vitest";

/** Stands in for EventSource, which jsdom does not have. */
export class FakeEventSource extends EventTarget {
  static all: FakeEventSource[] = [];
  static get last(): FakeEventSource {
    const source = FakeEventSource.all.at(-1);
    if (!source) throw new Error("no event stream was opened");
    return source;
  }

  closed = false;

  constructor(readonly url: string) {
    super();
    FakeEventSource.all.push(this);
  }

  close(): void {
    this.closed = true;
  }

  open(): void {
    act(() => void this.dispatchEvent(new Event("open")));
  }

  fail(): void {
    act(() => void this.dispatchEvent(new Event("error")));
  }

  raw(type: string, data: string, lastEventId = ""): void {
    act(() => void this.dispatchEvent(new MessageEvent(type, { data, lastEventId })));
  }

  emit(type: string, id: string, data: object = {}, overrides: object = {}): void {
    const envelope = {
      id,
      type,
      version: 1,
      tenant_id: "ten_1",
      session_id: "ses_1",
      occurred_at: "2026-12-01T10:00:00Z",
      data,
      ...overrides,
    };
    this.raw(type, JSON.stringify(envelope), `cursor-${id}`);
  }
}

export function stubEventSource(): typeof FakeEventSource {
  FakeEventSource.all = [];
  vi.stubGlobal("EventSource", FakeEventSource);
  return FakeEventSource;
}

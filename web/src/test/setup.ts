import "@testing-library/jest-dom/vitest";
import { cleanup } from "@testing-library/react";
import { afterEach, vi } from "vitest";
import i18n from "@/i18n";

void i18n.changeLanguage("en");

// jsdom does not implement scrolling; router scroll restoration calls it.
window.scrollTo = vi.fn() as unknown as typeof window.scrollTo;

afterEach(() => {
  cleanup();
  window.localStorage.clear();
});

// jsdom does not implement modal dialogs; cover the parts the app relies on.
HTMLDialogElement.prototype.showModal = function showModal() {
  if (this.open) throw new DOMException("already open", "InvalidStateError");
  this.open = true;
  this.querySelector<HTMLElement>("button, input, select, a[href]")?.focus();
};
HTMLDialogElement.prototype.close = function close() {
  if (!this.open) return;
  this.open = false;
  queueMicrotask(() => this.dispatchEvent(new Event("close")));
};

afterEach(() => {
  for (const cookie of document.cookie.split(";")) {
    const name = cookie.split("=")[0]?.trim();
    // biome-ignore lint/suspicious/noDocumentCookie: jsdom has no Cookie Store API
    if (name) document.cookie = `${name}=; Max-Age=0; Path=/`;
  }
});

import { screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { mockFetch } from "./fetch";
import { renderAt } from "./render";
import { makeMe } from "./session";

async function expectBadge() {
  const badge = await screen.findByTestId("powered-by");
  expect(badge).toHaveTextContent("by:sumberdev");
  expect(badge).toHaveAttribute("href", "https://sumberdev.com/?ref=rustwa&utm_source=badge");
  // Badge lives in a footer landmark (contentinfo).
  expect(badge.closest("footer")).not.toBeNull();
}

describe("by:sumberdev badge is rendered on every required surface", () => {
  it("tenant dashboard footer", async () => {
    await renderAt("/", { me: makeMe() });
    await screen.findByRole("heading", { name: "Home" });
    await expectBadge();
  });

  it("dashboard placeholder module page", async () => {
    await renderAt("/contacts", { me: makeMe() });
    await screen.findByRole("heading", { name: "Contacts" });
    await expectBadge();
  });

  it("admin panel footer (lazy-loaded)", async () => {
    await renderAt("/admin", { me: makeMe({ platform_roles: ["platform_owner"] }) });
    await screen.findByRole("navigation", { name: "Admin navigation" });
    await expectBadge();
  });

  it("login page", async () => {
    await renderAt("/login");
    await screen.findByRole("heading", { name: "Sign in" });
    await expectBadge();
  });

  it("setup page", async () => {
    await renderAt("/setup");
    await screen.findByRole("heading", { name: "Initial setup" });
    await expectBadge();
  });

  it("system status page", async () => {
    mockFetch({});
    await renderAt("/status");
    await screen.findByRole("heading", { name: "System status" });
    await expectBadge();
    await waitFor(() => expect(screen.getAllByRole("alert").length).toBeGreaterThan(0));
  });
});

import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { mockFetch } from "./fetch";
import { renderAt } from "./render";
import { makeMe, ok } from "./session";

describe("dashboard layout", () => {
  it("exposes landmarks and all sidebar menu items", async () => {
    const permissions = ["session.read", "webhook.manage", "api_key.manage", "audit.read"];
    await renderAt("/", { me: makeMe({ permissions }) });
    await screen.findByRole("heading", { name: "Home" });
    expect(screen.getByRole("banner")).toBeInTheDocument();
    expect(screen.getByRole("main")).toBeInTheDocument();
    expect(screen.getByRole("contentinfo")).toBeInTheDocument();
    const nav = screen.getByRole("navigation", { name: "Main navigation" });
    for (const label of [
      "Home",
      "Sessions",
      "Contacts",
      "Campaigns",
      "Templates",
      "History",
      "Auto-reply",
      "Notifications",
      "Webhooks",
      "API Keys",
      "Users",
      "Audit log",
      "Usage",
      "Settings",
    ]) {
      expect(nav).toHaveTextContent(label);
    }
    expect(screen.getByRole("link", { name: "Skip to main content" })).toHaveAttribute(
      "href",
      "#main-content",
    );
  });

  it("shows a coming-soon placeholder for unbuilt modules", async () => {
    await renderAt("/templates", { me: makeMe() });
    expect(await screen.findByRole("heading", { name: "Templates" })).toBeInTheDocument();
    expect(screen.getByText("Coming soon")).toBeInTheDocument();
  });

  it("toggles dark theme and persists it", async () => {
    const user = userEvent.setup();
    await renderAt("/", { me: makeMe() });
    await user.click(await screen.findByRole("button", { name: "Switch to dark theme" }));
    expect(document.documentElement).toHaveClass("dark");
    expect(window.localStorage.getItem("rustwa.theme")).toBe("dark");
    await user.click(screen.getByRole("button", { name: "Switch to light theme" }));
    expect(document.documentElement).not.toHaveClass("dark");
  });

  it("switches language to Indonesian and updates <html lang>", async () => {
    const user = userEvent.setup();
    await renderAt("/", { me: makeMe() });
    await user.selectOptions(await screen.findByLabelText("Language"), "id");
    expect(await screen.findByRole("heading", { name: "Beranda" })).toBeInTheDocument();
    expect(document.documentElement.lang).toBe("id");
    expect(document.documentElement.dir).toBe("ltr");
    await user.selectOptions(screen.getByLabelText("Bahasa"), "en");
  });

  it("admin panel has its own menu", async () => {
    mockFetch({ "GET /admin/v1/audit-logs": () => ok([]) });
    await renderAt("/admin/audit", {
      me: makeMe({
        platform_roles: ["platform_owner"],
        permissions: ["platform.tenant.read", "platform.user.read", "platform.security"],
      }),
    });
    const nav = await screen.findByRole("navigation", { name: "Admin navigation" });
    for (const label of [
      "Overview",
      "Tenants",
      "Users",
      "Sessions",
      "Campaigns & Abuse",
      "System Health",
      "Security",
      "Audit",
    ]) {
      expect(nav).toHaveTextContent(label);
    }
    expect(await screen.findByRole("heading", { name: "Audit" })).toBeInTheDocument();
  });
});

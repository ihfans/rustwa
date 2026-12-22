import { screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { jsonResponse, mockFetch } from "@/test/fetch";
import { renderAt } from "@/test/render";

describe("system status page", () => {
  it("shows health and version incl. attribution", async () => {
    mockFetch({
      "GET /v1/health": () => jsonResponse({ success: true, data: { status: "ok" } }),
      "GET /v1/version": () =>
        jsonResponse({
          success: true,
          data: { version: "0.1.0", attribution: "by:sumberdev (https://sumberdev.com)" },
        }),
    });
    await renderAt("/status");
    expect(await screen.findByText("Operational")).toBeInTheDocument();
    expect(await screen.findByText("0.1.0")).toBeInTheDocument();
    expect(screen.getByText("by:sumberdev (https://sumberdev.com)")).toBeInTheDocument();
  });

  it("handles connection errors gracefully", async () => {
    mockFetch({});
    await renderAt("/status");
    expect(await screen.findByText("Unavailable")).toBeInTheDocument();
    expect((await screen.findAllByText(/Cannot reach the server/)).length).toBe(2);
    expect(screen.getByRole("button", { name: "Refresh" })).toBeInTheDocument();
  });
});

import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { mockFetch } from "@/test/fetch";
import { renderAt } from "@/test/render";
import { fail, makeMe, ok, setCsrfCookie } from "@/test/session";

describe("login page", () => {
  it("validates required fields and email format", async () => {
    const user = userEvent.setup();
    await renderAt("/login");
    await user.click(await screen.findByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("Email is required.")).toBeInTheDocument();
    expect(screen.getByText("Password is required.")).toBeInTheDocument();
    expect(screen.getByLabelText("Email")).toHaveAttribute("aria-invalid", "true");

    await user.type(screen.getByLabelText("Email"), "not-an-email");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("Enter a valid email address.")).toBeInTheDocument();
  });

  async function signIn(path = "/login") {
    const user = userEvent.setup();
    const app = await renderAt(path);
    await user.type(await screen.findByLabelText("Email"), "owner@example.com");
    await user.type(screen.getByLabelText("Password"), "correct horse battery");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    return { user, app };
  }

  it("signs in and opens the dashboard", async () => {
    const fetchMock = mockFetch({ "POST /v1/auth/login": () => ok(makeMe()) });
    await signIn();
    expect(await screen.findByRole("heading", { name: "Home" })).toBeInTheDocument();
    expect(fetchMock.mock.calls[0]?.[1]?.body).toBe(
      JSON.stringify({ email: "owner@example.com", password: "correct horse battery" }),
    );
  });

  it("returns to the requested page after signing in", async () => {
    mockFetch({ "POST /v1/auth/login": () => ok(makeMe()) });
    const { app } = await signIn("/login?redirect=%2Fwebhooks%3Ftab%3D1");
    expect(await screen.findByRole("heading", { name: "Webhooks" })).toBeInTheDocument();
    expect(app.router.state.location.pathname).toBe("/webhooks");
  });

  it.each(["https://evil.example/x", "//evil.example", "/\\evil.example"])(
    "ignores the unsafe redirect %s",
    async (target) => {
      mockFetch({ "POST /v1/auth/login": () => ok(makeMe()) });
      const { app } = await signIn(`/login?redirect=${encodeURIComponent(target)}`);
      expect(await screen.findByRole("heading", { name: "Home" })).toBeInTheDocument();
      expect(app.router.state.location.href).toBe("/");
    },
  );

  it("shows wrong credentials without trying to refresh a session", async () => {
    const fetchMock = mockFetch({
      "POST /v1/auth/login": () => fail(401, "INVALID_CREDENTIALS"),
    });
    await signIn();
    expect(await screen.findByRole("alert")).toHaveTextContent("Email or password is incorrect.");
    expect(screen.getByLabelText("Password")).toHaveValue("");
    expect(screen.getByLabelText("Password")).toHaveFocus();
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("blocks further attempts while rate limited", async () => {
    const fetchMock = mockFetch({
      "POST /v1/auth/login": () => fail(429, "RATE_LIMITED", { retry_after_seconds: 30 }),
    });
    const { user } = await signIn();
    expect(await screen.findByRole("alert")).toHaveTextContent("Too many attempts");
    expect(screen.getByText(/Try again in (30|29) seconds/)).toBeInTheDocument();
    const submit = screen.getByRole("button", { name: "Sign in" });
    expect(submit).toHaveAttribute("aria-disabled", "true");
    await user.click(submit);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("skips the form when a session is already active", async () => {
    setCsrfCookie("c1");
    mockFetch({ "GET /v1/auth/me": () => ok(makeMe()) });
    await renderAt("/login?redirect=%2Fwebhooks");
    expect(await screen.findByRole("heading", { name: "Webhooks" })).toBeInTheDocument();
  });
});

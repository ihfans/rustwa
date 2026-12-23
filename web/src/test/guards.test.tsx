import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { apiRequest } from "@/lib/api";
import { mockFetch } from "./fetch";
import { renderAt } from "./render";
import { fail, makeMe, ok, setCsrfCookie } from "./session";

describe("route guards", () => {
  it("sends a visitor to sign-in and remembers the page", async () => {
    mockFetch({ "GET /v1/auth/me": () => fail(401, "UNAUTHORIZED") });
    const { router } = await renderAt("/users");
    expect(await screen.findByRole("heading", { name: "Sign in" })).toBeInTheDocument();
    expect(router.state.location.search).toEqual({ redirect: "/users" });
  });

  it("sends a new instance to setup", async () => {
    mockFetch({ "GET /v1/auth/me": () => fail(403, "SETUP_REQUIRED") });
    await renderAt("/");
    expect(await screen.findByRole("heading", { name: "Initial setup" })).toBeInTheDocument();
  });

  it("offers a retry when the server cannot be reached", async () => {
    let up = false;
    mockFetch({
      "GET /v1/auth/me": () => {
        if (!up) throw new TypeError("offline");
        return ok(makeMe());
      },
    });
    const user = userEvent.setup();
    await renderAt("/");
    expect(await screen.findByText(/Cannot reach the server/)).toBeInTheDocument();
    up = true;
    await user.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("heading", { name: "Home" })).toBeInTheDocument();
  });

  it("keeps users without a platform role out of the admin panel", async () => {
    await renderAt("/admin/tenants", { me: makeMe() });
    expect(await screen.findByRole("heading", { name: "No access" })).toBeInTheDocument();
    expect(screen.queryByRole("navigation", { name: "Admin navigation" })).not.toBeInTheDocument();
  });

  it("returns to sign-in when the session ends while working", async () => {
    setCsrfCookie("c");
    mockFetch({
      "GET /v1/x": () => fail(401, "SESSION_EXPIRED"),
      "POST /v1/auth/refresh": () => fail(401, "SESSION_EXPIRED"),
    });
    const { router } = await renderAt("/webhooks", { me: makeMe() });
    await screen.findByRole("heading", { name: "Webhooks" });
    await apiRequest("/v1/x").catch(() => undefined);
    expect(await screen.findByText(/Your session has ended/)).toBeInTheDocument();
    expect(router.state.location.search).toEqual({ redirect: "/webhooks", reason: "expired" });
  });
});

describe("account controls", () => {
  it("signs out on the server, then shows sign-in", async () => {
    setCsrfCookie("c");
    const fetchMock = mockFetch({ "POST /v1/auth/logout": () => ok({}) });
    const user = userEvent.setup();
    const { queryClient } = await renderAt("/", { me: makeMe() });
    await user.click(await screen.findByRole("button", { name: "Sign out" }));
    expect(await screen.findByRole("heading", { name: "Sign in" })).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(1);
    await waitFor(() => expect(queryClient.getQueryData(["auth", "me"])).toBeUndefined());
  });

  it("says so when signing out failed", async () => {
    mockFetch({});
    const user = userEvent.setup();
    await renderAt("/", { me: makeMe() });
    await user.click(await screen.findByRole("button", { name: "Sign out" }));
    expect(await screen.findByText("You are still signed in")).toBeInTheDocument();
  });

  it("switches tenant and shows that tenant's data only", async () => {
    const tenants = [
      { id: "ten_1", name: "Acme", slug: "acme", role: "owner" },
      { id: "ten_2", name: "Globex", slug: "globex", role: "viewer" },
    ];
    let active = "ten_1";
    const member = (name: string) => ({
      id: `usr_${name}`,
      email: `${name}@example.com`,
      name,
      role: "viewer",
      status: "active",
      last_login_at: null,
      created_at: "2026-12-01T00:00:00Z",
    });
    const fetchMock = mockFetch({
      "GET /v1/users": () => ok([member(active === "ten_1" ? "Ann" : "Bob")]),
      "POST /v1/auth/tenant": () => {
        active = "ten_2";
        return ok(
          makeMe({
            tenants,
            tenant: {
              id: "ten_2",
              name: "Globex",
              slug: "globex",
              status: "active",
              role: "viewer",
              require_2fa: false,
            },
            permissions: [],
          }),
        );
      },
    });
    const user = userEvent.setup();
    const { queryClient } = await renderAt("/users", { me: makeMe({ tenants }) });
    expect(await screen.findByText("Ann")).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Workspace"), "ten_2");
    expect(await screen.findByText("Bob")).toBeInTheDocument();
    expect(screen.queryByText("Ann")).not.toBeInTheDocument();
    expect(queryClient.getQueryData(["tenant", "ten_1", "users"])).toBeUndefined();
    const body = fetchMock.mock.calls.find(([url]) => url === "/v1/auth/tenant")?.[1]?.body;
    expect(body).toBe(JSON.stringify({ tenant_id: "ten_2" }));
    const nav = screen.getByRole("navigation", { name: "Main navigation" });
    expect(within(nav).queryByText("API Keys")).not.toBeInTheDocument();
  });
});

import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it } from "vitest";
import type { InvitationInfo } from "@/lib/account-links";
import { dropLinkToken } from "@/lib/link-token";
import { mockFetch } from "./fetch";
import { renderAt } from "./render";
import { fail, makeMe, ok, setCsrfCookie } from "./session";

const TOKEN = "rwlink_secret";
const LOOKUP = "POST /v1/auth/invitations/lookup";

const calls = (fetchMock: ReturnType<typeof mockFetch>, route: string) =>
  fetchMock.mock.calls.filter(([url, init]) => `${init?.method ?? "GET"} ${url}` === route);
const body = (fetchMock: ReturnType<typeof mockFetch>, route: string) =>
  JSON.parse(String(calls(fetchMock, route)[0]?.[1]?.body));

beforeEach(() => {
  dropLinkToken("/invite");
  dropLinkToken("/reset-password");
});

describe("password reset", () => {
  it("asks for a link without saying whether the account exists", async () => {
    const fetchMock = mockFetch({ "POST /v1/auth/password/forgot": () => ok({}) });
    const user = userEvent.setup();
    await renderAt("/login");
    await user.click(await screen.findByRole("link", { name: "Forgot your password?" }));
    await user.click(await screen.findByRole("button", { name: "Send link" }));
    expect(await screen.findByText("Email is required.")).toBeInTheDocument();
    await user.type(screen.getByLabelText("Email"), "ann@example.com{Enter}");
    expect(await screen.findByText(/If ann@example.com has an account/)).toBeInTheDocument();
    expect(body(fetchMock, "POST /v1/auth/password/forgot")).toEqual({ email: "ann@example.com" });
  });

  it("explains an instance that cannot send email", async () => {
    mockFetch({
      "POST /v1/auth/password/forgot": () =>
        fail(422, "CAPABILITY_NOT_SUPPORTED", { reason: "mail_not_configured" }),
    });
    const user = userEvent.setup();
    await renderAt("/forgot-password");
    await user.type(await screen.findByLabelText("Email"), "ann@example.com{Enter}");
    expect(await screen.findByRole("alert")).toHaveTextContent("Ask your administrator");
  });

  it("takes the token out of the address and sets the password", async () => {
    let answer = () => fail(422, "WEAK_PASSWORD", { reason: "common" });
    const fetchMock = mockFetch({ "POST /v1/auth/password/reset": () => answer() });
    const user = userEvent.setup();
    const { router } = await renderAt(`/reset-password#token=${TOKEN}`);
    const password = await screen.findByLabelText("New password");
    expect(router.history.location.href).toBe("/reset-password");
    const submit = screen.getByRole("button", { name: "Save new password" });

    await user.type(password, "a long new phrase");
    await user.click(submit);
    expect(await screen.findByText("The passwords do not match.")).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
    await user.type(screen.getByLabelText("Repeat password"), "a long new phrase");
    await user.click(submit);
    expect(await screen.findByRole("alert")).toBeInTheDocument();
    expect(password).toHaveAttribute("aria-invalid", "true");

    answer = () => ok({});
    await user.click(submit);
    expect(await screen.findByRole("heading", { name: "Password changed" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Go to sign in" })).toHaveAttribute("href", "/login");
    expect(body(fetchMock, "POST /v1/auth/password/reset")).toEqual({
      token: TOKEN,
      new_password: "a long new phrase",
    });
  });

  it("offers a new link when this one is used up", async () => {
    mockFetch({ "POST /v1/auth/password/reset": () => fail(410, "LINK_INVALID") });
    const user = userEvent.setup();
    await renderAt(`/reset-password#token=${TOKEN}`);
    await user.type(await screen.findByLabelText("New password"), "a long new phrase");
    await user.type(screen.getByLabelText("Repeat password"), "a long new phrase{Enter}");
    expect(await screen.findByRole("link", { name: "Request a new link" })).toHaveAttribute(
      "href",
      "/forgot-password",
    );
  });
});

describe("invitation link", () => {
  const info = (overrides: Partial<InvitationInfo> = {}): InvitationInfo => ({
    tenant_name: "Acme",
    invited_by: "Olive",
    email: "nina@example.com",
    role: "agent",
    account_exists: false,
    ...overrides,
  });
  const nina = () => {
    const me = makeMe();
    return { ...me, user: { ...me.user, email: "nina@example.com" } };
  };

  it("creates an account for the invited address and opens the workspace", async () => {
    const register = "POST /v1/auth/invitations/register";
    const fetchMock = mockFetch({ [LOOKUP]: () => ok(info()), [register]: () => ok(nina()) });
    const user = userEvent.setup();
    const { router, queryClient } = await renderAt(`/invite#token=${TOKEN}`);
    expect(await screen.findByText("Olive invited you with the role Agent.")).toBeInTheDocument();
    expect(router.history.location.href).toBe("/invite");
    expect(screen.getByLabelText("Email")).toHaveAttribute("readonly");
    await user.type(screen.getByLabelText("Your name"), "Nina");
    await user.type(screen.getByLabelText("Password"), "a long new phrase");
    await user.type(screen.getByLabelText("Repeat password"), "a long new phrase{Enter}");
    expect(await screen.findByRole("heading", { name: "Home" })).toBeInTheDocument();
    expect(body(fetchMock, register)).toMatchObject({ token: TOKEN, name: "Nina", locale: "en" });
    const cached = queryClient.getQueryCache().getAll();
    expect(JSON.stringify(cached.map((query) => query.queryKey))).not.toContain(TOKEN);
  });

  it("lets someone with an account sign in first and come back", async () => {
    const accept = "POST /v1/auth/invitations/accept";
    const fetchMock = mockFetch({
      [LOOKUP]: () => ok(info({ account_exists: true })),
      "POST /v1/auth/login": () => {
        setCsrfCookie("csrf");
        return ok(nina());
      },
      "GET /v1/auth/me": () => ok(nina()),
      [accept]: () => ok(nina()),
    });
    const user = userEvent.setup();
    await renderAt(`/invite#token=${TOKEN}`);
    await user.click(await screen.findByRole("link", { name: "Sign in" }));
    await user.type(await screen.findByLabelText("Email"), "nina@example.com");
    await user.type(screen.getByLabelText("Password"), "phrase{Enter}");
    await user.click(await screen.findByRole("button", { name: "Join workspace" }));
    expect(await screen.findByRole("heading", { name: "Home" })).toBeInTheDocument();
    expect(body(fetchMock, accept)).toEqual({ token: TOKEN });
  });

  it("does not offer to join with another account", async () => {
    setCsrfCookie("csrf");
    mockFetch({
      [LOOKUP]: () => ok(info()),
      "GET /v1/auth/me": () => ok(makeMe()),
      "POST /v1/auth/logout": () => ok({}),
    });
    const user = userEvent.setup();
    await renderAt(`/invite#token=${TOKEN}`);
    expect(await screen.findByText(/you are signed in as owner@example.com/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Join|Create/ })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Sign out and continue" }));
    expect(await screen.findByRole("button", { name: "Create account and join" })).toBeVisible();
  });

  it("explains a dead link, and can retry when the server is unreachable", async () => {
    let answer = () => fail(500, "INTERNAL_ERROR");
    mockFetch({ [LOOKUP]: () => answer() });
    const user = userEvent.setup();
    await renderAt(`/invite#token=${TOKEN}`);
    answer = () => fail(410, "LINK_INVALID");
    await user.click(await screen.findByRole("button", { name: "Try again" }));
    expect(await screen.findByText(/was withdrawn/)).toBeInTheDocument();
  });
});

describe("invitations on the users page", () => {
  const invitation = (id: string, email: string, role = "agent", overrides = {}) => ({
    id,
    email,
    role,
    invited_by: "Olive",
    created_at: "2026-12-01T00:00:00Z",
    expires_at: "2099-12-08T00:00:00Z",
    ...overrides,
  });

  it("invites someone and hands over the link when there is no mail server", async () => {
    const url = `https://wa.example.com/invite#token=${TOKEN}`;
    const open: unknown[] = [];
    const fetchMock = mockFetch({
      "GET /v1/users": () => ok([]),
      "GET /v1/users/invitations": () => ok(open),
      "POST /v1/users/invite": () => {
        const created = invitation("inv_1", "nina@example.com");
        open.push(created);
        return ok({ invitation: created, accept_url: url }, {}, 201);
      },
    });
    const user = userEvent.setup();
    const { queryClient } = await renderAt("/users", { me: makeMe() });
    expect(await screen.findByText("No open invitations.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Invite someone" }));
    const form = within(screen.getByRole("dialog"));
    await user.click(form.getByRole("button", { name: "Send invitation" }));
    expect(form.getByText("Enter a valid email address.")).toBeInTheDocument();
    await user.type(form.getByLabelText("Email"), "nina@example.com");
    await user.selectOptions(form.getByLabelText("Role"), "agent");
    await user.click(form.getByRole("button", { name: "Send invitation" }));

    const link = within(
      await screen.findByRole("dialog", { name: "Invitation link for nina@example.com" }),
    );
    expect(link.getByLabelText("Invitation link")).toHaveValue(url);
    expect(body(fetchMock, "POST /v1/users/invite")).toEqual({
      email: "nina@example.com",
      role: "agent",
    });
    await user.click(link.getByRole("button", { name: "I have passed it on" }));
    expect(screen.queryByDisplayValue(url)).not.toBeInTheDocument();
    expect(await screen.findByRole("cell", { name: "nina@example.com" })).toBeInTheDocument();
    const cached = queryClient.getQueryCache().getAll();
    expect(JSON.stringify(cached.map((query) => query.state))).not.toContain(TOKEN);
  });

  it("resends and withdraws, but leaves owner invitations to owners", async () => {
    let open = [
      invitation("inv_1", "nina@example.com", "agent", { invited_by: null }),
      invitation("inv_2", "boss@example.com", "owner"),
      invitation("inv_3", "late@example.com", "viewer", { expires_at: "2026-01-01T00:00:00Z" }),
    ];
    const resend = "POST /v1/users/invitations/inv_1/resend";
    const fetchMock = mockFetch({
      "GET /v1/users": () => ok([]),
      "GET /v1/users/invitations": () => ok(open),
      [resend]: () => ok({ invitation: open[0], accept_url: null }),
      "DELETE /v1/users/invitations/inv_1": () => {
        open = open.slice(1);
        return ok({});
      },
    });
    const user = userEvent.setup();
    const me = makeMe();
    await renderAt("/users", {
      me: { ...me, tenant: me.tenant && { ...me.tenant, role: "admin" } },
    });
    const again = "Send the invitation for nina@example.com again";
    await user.click(await screen.findByRole("button", { name: again }));
    expect(screen.queryByRole("button", { name: /boss@example.com/ })).not.toBeInTheDocument();
    expect(screen.getByText("Expired")).toBeInTheDocument();
    expect(screen.getByText(/No longer here/)).toBeInTheDocument();
    await user.click(
      within(screen.getByRole("dialog")).getByRole("button", { name: "Send again" }),
    );
    expect(
      await screen.findByText("The invitation for nina@example.com is on its way."),
    ).toBeInTheDocument();
    expect(calls(fetchMock, resend)).toHaveLength(1);

    await user.click(
      screen.getByRole("button", { name: "Withdraw the invitation for nina@example.com" }),
    );
    await user.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Withdraw" }));
    await waitFor(() => expect(screen.queryByText("nina@example.com")).not.toBeInTheDocument());
  });
});

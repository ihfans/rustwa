import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { mockFetch } from "./fetch";
import { renderAt } from "./render";
import { fail, makeMe, noFactors, ok } from "./session";

const created = "2026-12-01T00:00:00Z";
const member = (id: string, name: string, role: string) => ({
  id,
  name,
  role,
  email: `${name.toLowerCase()}@example.com`,
  status: "active",
  last_login_at: null,
  created_at: created,
});
const apiKey = (overrides = {}) => ({
  id: "key_1",
  name: "Orders",
  key_prefix: "rwk_live_abc",
  permissions: ["message.send"],
  allowed_ips: [],
  expires_at: null,
  last_used_at: null,
  revoked_at: null,
  created_at: created,
  created_by: { id: "usr_2", name: "Adam" },
  ...overrides,
});
const SECRET = "rwk_live_abc_full_secret";

const calls = (fetchMock: ReturnType<typeof mockFetch>, method: string, url: string) =>
  fetchMock.mock.calls.filter(([u, init]) => u === url && (init?.method ?? "GET") === method);

describe("API keys", () => {
  /** Server that wants a step-up before creating or rotating a key. */
  function serverWithStepUp() {
    let steppedUp = false;
    const gated = () =>
      steppedUp
        ? ok({ api_key: apiKey(), secret: SECRET }, {}, 201)
        : fail(403, "STEP_UP_REQUIRED");
    return mockFetch({
      "GET /v1/api-keys": () => ok([apiKey()]),
      "POST /v1/api-keys": gated,
      "POST /v1/api-keys/key_1/rotate": gated,
      "POST /v1/auth/step-up": (_url, init) => {
        if (!String(init?.body).includes("right")) return fail(401, "INVALID_CREDENTIALS");
        steppedUp = true;
        return ok({ step_up_expires_at: "2027-01-01T00:00:00Z" });
      },
    });
  }

  it("creates a key after a step-up and shows the secret exactly once", async () => {
    const fetchMock = serverWithStepUp();
    const user = userEvent.setup();
    const { queryClient } = await renderAt("/api-keys", {
      me: makeMe({ permissions: ["message.send", "api_key.manage", "platform.keys"] }),
    });
    const trigger = await screen.findByRole("button", { name: "Create API key" });
    await user.click(trigger);
    const form = within(screen.getByRole("dialog", { name: "Create API key" }));
    expect(form.getByLabelText("Name")).toHaveFocus();
    expect(form.getAllByRole("checkbox")).toHaveLength(1);

    await user.click(form.getByRole("button", { name: "Create key" }));
    expect(form.getByText("Name is required.")).toBeInTheDocument();
    expect(form.getByText("Choose at least one permission.")).toBeInTheDocument();

    await user.type(form.getByLabelText("Name"), "Orders");
    await user.click(form.getByRole("checkbox", { name: /Send messages/ }));
    await user.type(form.getByLabelText("Allowed IPs (optional)"), "10.0.0.1, 10.0.0.2");
    await user.click(form.getByRole("button", { name: "Create key" }));

    const prompt = within(await screen.findByRole("dialog", { name: "Confirm your password" }));
    await user.type(prompt.getByLabelText("Your password"), "wrong{Enter}");
    expect(await prompt.findByText("That password is not correct.")).toBeInTheDocument();
    await user.clear(prompt.getByLabelText("Your password"));
    await user.type(prompt.getByLabelText("Your password"), "right{Enter}");

    const secret = within(await screen.findByRole("dialog", { name: "Copy the key for Orders" }));
    expect(secret.getByLabelText("API key")).toHaveValue(SECRET);
    const posts = calls(fetchMock, "POST", "/v1/api-keys");
    expect(posts).toHaveLength(2);
    expect(JSON.parse(String(posts[1]?.[1]?.body))).toEqual({
      name: "Orders",
      permissions: ["message.send"],
      allowed_ips: ["10.0.0.1", "10.0.0.2"],
      expires_at: expect.stringMatching(/^\d{4}-.*Z$/),
    });

    await user.click(secret.getByRole("button", { name: "Copy" }));
    expect(await secret.findByText("Copied to the clipboard.")).toBeInTheDocument();
    expect(await navigator.clipboard.readText()).toBe(SECRET);

    // Escape must not discard the only copy.
    screen.getByRole("dialog").dispatchEvent(new Event("cancel", { cancelable: true }));
    expect(screen.getByRole("dialog")).toBeInTheDocument();

    await user.click(secret.getByRole("button", { name: "I have saved the key" }));
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(screen.queryByDisplayValue(SECRET)).not.toBeInTheDocument();
    const cached = [
      queryClient.getQueryCache().getAll(),
      queryClient.getMutationCache().getAll(),
    ].map((entries) => JSON.stringify(entries.map((entry) => entry.state)));
    expect(cached.join()).not.toContain(SECRET);
  });

  it("does nothing when the password prompt is cancelled", async () => {
    const fetchMock = serverWithStepUp();
    const user = userEvent.setup();
    await renderAt("/api-keys", { me: makeMe() });
    await user.click(await screen.findByRole("button", { name: "Rotate Orders" }));
    const confirm = within(screen.getByRole("dialog", { name: "Rotate Orders" }));
    await user.click(confirm.getByRole("button", { name: "Rotate" }));
    const prompt = within(await screen.findByRole("dialog", { name: "Confirm your password" }));
    await user.click(prompt.getByRole("button", { name: "Cancel" }));
    await waitFor(() =>
      expect(screen.queryByRole("dialog", { name: "Confirm your password" })).toBeNull(),
    );
    expect(calls(fetchMock, "POST", "/v1/api-keys/key_1/rotate")).toHaveLength(1);
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("shows who created each key, also when that account is gone", async () => {
    mockFetch({
      "GET /v1/api-keys": () =>
        ok([apiKey(), apiKey({ id: "key_2", name: "Legacy", created_by: null })]),
    });
    await renderAt("/api-keys", { me: makeMe() });
    const orders = (await screen.findByText("Orders")).closest("tr") as HTMLElement;
    expect(within(orders).getByText("Adam")).toBeInTheDocument();
    const legacy = screen.getByText("Legacy").closest("tr") as HTMLElement;
    expect(within(legacy).getByText("Deleted account")).toBeInTheDocument();
  });

  it("asks before revoking and returns focus when cancelled", async () => {
    const confirmSpy = vi.spyOn(window, "confirm");
    let revoked = false;
    const fetchMock = mockFetch({
      "GET /v1/api-keys": () => ok([apiKey(revoked ? { revoked_at: created } : {})]),
      "DELETE /v1/api-keys/key_1": () => {
        revoked = true;
        return ok({});
      },
    });
    const user = userEvent.setup();
    await renderAt("/api-keys", { me: makeMe() });
    const trigger = await screen.findByRole("button", { name: "Revoke Orders" });
    await user.click(trigger);
    expect(screen.getByRole("button", { name: "Cancel" })).toHaveFocus();
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    expect(trigger).toHaveFocus();
    expect(calls(fetchMock, "DELETE", "/v1/api-keys/key_1")).toHaveLength(0);

    await user.click(trigger);
    await user.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Revoke" }));
    expect(await screen.findByText("Revoked")).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    // The trigger is gone, so focus moves to the main region.
    await waitFor(() => expect(screen.getByRole("main")).toHaveFocus());
    expect(confirmSpy).not.toHaveBeenCalled();
  });
});

describe("users", () => {
  const list = [member("usr_1", "Olive", "owner"), member("usr_2", "Adam", "admin")];

  it("hides every action without user.manage", async () => {
    mockFetch({ "GET /v1/users": () => ok(list) });
    await renderAt("/users", { me: makeMe({ permissions: [] }) });
    expect(await screen.findByText("Adam")).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: /Change role|Remove|Invite/ }),
    ).not.toBeInTheDocument();
    expect(screen.queryByRole("heading", { name: "Open invitations" })).not.toBeInTheDocument();
  });

  it("lets a non-owner admin manage others but not owners or the owner role", async () => {
    mockFetch({ "GET /v1/users": () => ok(list) });
    const user = userEvent.setup();
    const me = makeMe();
    await renderAt("/users", {
      me: {
        ...me,
        user: { ...me.user, id: "usr_2" },
        tenant: me.tenant && { ...me.tenant, role: "admin" },
      },
    });
    await user.click(await screen.findByRole("button", { name: "Change role of Adam" }));
    expect(screen.queryByRole("button", { name: "Remove Olive" })).not.toBeInTheDocument();
    const dialog = within(screen.getByRole("dialog"));
    expect(dialog.queryByRole("option", { name: "Owner" })).not.toBeInTheDocument();
    expect(dialog.getByRole("option", { name: "Viewer" })).toBeInTheDocument();
  });

  it("changes a role and reports a refused removal", async () => {
    const fetchMock = mockFetch({
      "GET /v1/users": () => ok(list),
      "PATCH /v1/users/usr_2": () => ok({}),
      "DELETE /v1/users/usr_1": () => fail(409, "CONFLICT", { reason: "last_owner" }),
    });
    const user = userEvent.setup();
    await renderAt("/users", { me: makeMe() });
    await user.click(await screen.findByRole("button", { name: "Change role of Adam" }));
    await user.selectOptions(within(screen.getByRole("dialog")).getByLabelText("Role"), "viewer");
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(calls(fetchMock, "PATCH", "/v1/users/usr_2")[0]?.[1]?.body).toBe('{"role":"viewer"}');

    await user.click(screen.getByRole("button", { name: "Remove Olive" }));
    const dialog = within(screen.getByRole("dialog"));
    await user.click(dialog.getByRole("button", { name: "Remove" }));
    expect(await dialog.findByRole("alert")).toHaveTextContent("This is the last owner.");
  });
});

describe("API keys left behind by a removed user", () => {
  async function removeEveryone(keys: Record<string, number>, permissions?: string[]) {
    let left = Object.keys(keys).map((name) => member(`usr_${name}`, name, "developer"));
    const routes: Parameters<typeof mockFetch>[0] = { "GET /v1/users": () => ok(left) };
    for (const [name, count] of Object.entries(keys)) {
      routes[`DELETE /v1/users/usr_${name}`] = () => {
        left = left.filter((m) => m.name !== name);
        return ok({ active_api_keys: count });
      };
    }
    mockFetch(routes);
    const user = userEvent.setup();
    await renderAt("/users", { me: makeMe(permissions ? { permissions } : {}) });
    for (const name of Object.keys(keys)) {
      await user.click(await screen.findByRole("button", { name: `Remove ${name}` }));
      const dialog = within(screen.getByRole("dialog"));
      expect(dialog.getByText(/keep working until someone revokes them/)).toBeInTheDocument();
      await user.click(dialog.getByRole("button", { name: "Remove" }));
      await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    }
  }

  it("keeps a warning with a link, even after removing someone without keys", async () => {
    await removeEveryone({ Dana: 2, Evan: 1, Finn: 0 });
    expect(
      screen.getByText(/Dana was removed, but 2 API keys .* still work\./),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Evan was removed, but 1 API key .* still works\./),
    ).toBeInTheDocument();
    expect(screen.queryByText(/Finn was removed/)).not.toBeInTheDocument();
    for (const link of screen.getAllByRole("link", { name: "Review API keys" })) {
      expect(link).toHaveAttribute("href", "/api-keys");
    }
  });

  it("omits the link for someone who may not manage keys", async () => {
    await removeEveryone({ Dana: 1 }, ["user.manage"]);
    expect(screen.getByText(/Dana was removed, but 1 API key/)).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Review API keys" })).not.toBeInTheDocument();
  });
});

describe("audit log", () => {
  const entry = (id: string, action: string) => ({
    id,
    action,
    actor_type: "user",
    actor_id: "usr_1",
    resource_type: null,
    resource_id: null,
    ip: null,
    metadata: { note: "<img src=x>" },
    created_at: created,
  });

  it("loads further pages with the cursor and recovers from a failed page", async () => {
    let failing = true;
    mockFetch({
      "GET /v1/audit-logs": () =>
        ok([entry("a1", "auth.login")], { next_cursor: "c/2", has_more: true }),
      "GET /v1/audit-logs?cursor=c%2F2": () =>
        failing ? fail(500, "INTERNAL_ERROR") : ok([entry("a2", "api_key.created")]),
    });
    const user = userEvent.setup();
    await renderAt("/audit", { me: makeMe() });
    await user.click(await screen.findByRole("button", { name: "Load more" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("INTERNAL_ERROR");
    expect(screen.getByText("auth.login")).toBeInTheDocument();
    failing = false;
    await user.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByText("api_key.created")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Load more" })).not.toBeInTheDocument();
    expect(document.querySelector("td img")).toBeNull();
  });

  it("shows empty and no-access states", async () => {
    mockFetch({ "GET /v1/audit-logs": () => ok([]) });
    const first = await renderAt("/audit", { me: makeMe() });
    expect(await screen.findByText("No audit entries yet.")).toBeInTheDocument();
    first.unmount();
    mockFetch({ "GET /v1/audit-logs": () => fail(403, "FORBIDDEN") });
    await renderAt("/audit", { me: makeMe({ permissions: [] }) });
    expect(await screen.findByText(/Your role does not include access/)).toBeInTheDocument();
  });
});

describe("settings", () => {
  const session = (id: string, device: string, current: boolean) => ({
    id,
    device,
    current,
    ip: "10.0.0.1",
    created_at: created,
    last_seen_at: created,
    expires_at: created,
  });
  const sessions = () => ok([session("lgn_1", "Mac", true), session("lgn_2", "Phone", false)]);

  it("changes the password and explains rejections", async () => {
    let answer = () => fail(401, "INVALID_CREDENTIALS");
    mockFetch({
      "GET /v1/auth/sessions": sessions,
      "GET /v1/auth/mfa": () => ok(noFactors),
      "POST /v1/auth/password": () => answer(),
    });
    const user = userEvent.setup();
    await renderAt("/settings", { me: makeMe() });
    await user.type(await screen.findByLabelText("Current password"), "old");
    await user.type(screen.getByLabelText("New password"), "brand new phrase");
    await user.type(screen.getByLabelText("Repeat password"), "brand new phrase");
    const submit = screen.getByRole("button", { name: "Change password" });
    await user.click(submit);
    expect(await screen.findByRole("alert")).toHaveTextContent("current password is not correct");
    answer = () => fail(422, "WEAK_PASSWORD", { reason: "too_short" });
    await user.click(submit);
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("too short"));
    answer = () => ok({});
    await user.click(submit);
    expect(await screen.findByText(/Password changed/)).toBeInTheDocument();
    expect(screen.getByLabelText("New password")).toHaveValue("");
    expect(screen.getByRole("heading", { name: "Two-step sign-in" })).toBeInTheDocument();
  });

  it("revokes one or all other sessions, never the current one from the list", async () => {
    const fetchMock = mockFetch({
      "GET /v1/auth/sessions": sessions,
      "GET /v1/auth/mfa": () => ok(noFactors),
      "DELETE /v1/auth/sessions/lgn_2": () => ok({}),
      "POST /v1/auth/sessions/revoke-all": () => ok({ revoked: 1 }),
    });
    const user = userEvent.setup();
    await renderAt("/settings", { me: makeMe() });
    await user.click(await screen.findByRole("button", { name: "Sign out Phone" }));
    expect(screen.queryByRole("button", { name: "Sign out Mac" })).not.toBeInTheDocument();
    await user.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Sign out" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    expect(calls(fetchMock, "DELETE", "/v1/auth/sessions/lgn_2")).toHaveLength(1);

    await user.click(screen.getByRole("button", { name: "Sign out all other devices" }));
    await user.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Sign out" }));
    expect(await screen.findByText("Signed out 1 other device.")).toBeInTheDocument();
  });
});

describe("admin tenants", () => {
  const tenant = (status: string) => ({
    id: "ten_9",
    name: "Initech",
    slug: "initech",
    status,
    country: null,
    default_timezone: "UTC",
    default_locale: "en",
    created_at: created,
    member_count: 3,
  });
  const staff = (permissions: string[]) =>
    makeMe({ platform_roles: ["platform_admin"], permissions });

  it("filters, requires a reason to suspend, and reactivates", async () => {
    let status = "active";
    const fetchMock = mockFetch({
      "GET /admin/v1/tenants": () => ok([tenant(status)]),
      "GET /admin/v1/tenants?status=suspended": () =>
        ok(status === "suspended" ? [tenant(status)] : []),
      "POST /admin/v1/tenants/ten_9/suspend": () => {
        status = "suspended";
        return ok({});
      },
      "POST /admin/v1/tenants/ten_9/reactivate": () => {
        status = "active";
        return ok({});
      },
    });
    const user = userEvent.setup();
    await renderAt("/admin/tenants", { me: staff(["platform.tenant.manage"]) });
    await user.click(await screen.findByRole("button", { name: "Suspend Initech" }));
    const dialog = within(screen.getByRole("dialog"));
    await user.click(dialog.getByRole("button", { name: "Suspend" }));
    expect(dialog.getByText("Reason is required.")).toBeInTheDocument();
    await user.type(dialog.getByLabelText("Reason"), " Abuse report ");
    await user.click(dialog.getByRole("button", { name: "Suspend" }));
    expect(await screen.findByRole("button", { name: "Reactivate Initech" })).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByRole("dialog")).not.toBeInTheDocument());
    const suspend = calls(fetchMock, "POST", "/admin/v1/tenants/ten_9/suspend");
    expect(suspend.map(([, init]) => init?.body)).toEqual(['{"reason":"Abuse report"}']);

    await user.selectOptions(screen.getByLabelText("Status"), "suspended");
    await user.click(await screen.findByRole("button", { name: "Reactivate Initech" }));
    await user.click(
      within(screen.getByRole("dialog")).getByRole("button", { name: "Reactivate" }),
    );
    expect(await screen.findByText("No tenants match this filter.")).toBeInTheDocument();
  });

  it("hides suspend without platform.tenant.manage", async () => {
    mockFetch({ "GET /admin/v1/tenants": () => ok([tenant("active")]) });
    await renderAt("/admin/tenants", { me: staff([]) });
    expect(await screen.findByText("Initech")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Suspend Initech" })).not.toBeInTheDocument();
  });
});

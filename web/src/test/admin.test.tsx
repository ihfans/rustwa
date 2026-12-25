import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import i18n from "@/i18n";
import { mockFetch } from "./fetch";
import { renderAt } from "./render";
import { fail, makeMe, noFactors, ok } from "./session";

const created = "2026-12-01T00:00:00Z";
const TENANT = "ten_01JFZ8Y3W1N4V9Q2K7T5M6R0AB";
const ALL = [
  "platform.tenant.read",
  "platform.tenant.manage",
  "platform.user.read",
  "platform.security",
];
const staff = (permissions = ALL) => makeMe({ platform_roles: ["platform_admin"], permissions });

const tenant = {
  id: TENANT,
  name: "Initech",
  slug: "initech",
  status: "active",
  country: "ID",
  default_timezone: "UTC",
  default_locale: "en",
  created_at: created,
  member_count: 3,
};
const quota = (overrides = {}) => ({
  key: "max_users",
  plan_limit: 10,
  overridden: false,
  override_limit: null,
  effective_limit: 10,
  used: 4,
  ...overrides,
});
const plan = { code: "starter", name: "Starter" };

type FetchMock = ReturnType<typeof mockFetch>;
const sent = (fetchMock: FetchMock, method: string) =>
  fetchMock.mock.calls
    .filter(([, init]) => init?.method === method)
    .map(([, init]) => JSON.parse(String(init?.body)));
const urls = (fetchMock: FetchMock, path: string) =>
  fetchMock.mock.calls.map(([url]) => String(url)).filter((url) => url.startsWith(path));

describe("tenant quotas", () => {
  const base = `/admin/v1/tenants/${TENANT}`;

  async function open(quotas: object[], patch = () => ok({ plan, quotas }), me = staff()) {
    const fetchMock = mockFetch({
      [`GET ${base}`]: () => ok(tenant),
      [`GET ${base}/quotas`]: () => ok({ plan, quotas }),
      [`PATCH ${base}/quotas`]: patch,
      "POST /v1/auth/step-up": () => ok({ step_up_expires_at: created }),
      "GET /v1/auth/mfa": () => ok({ ...noFactors, methods: ["passkey", "totp"] }),
    });
    const view = await renderAt(`/admin/tenants/${TENANT}`, { me });
    await screen.findByRole("table", { name: "Quotas" });
    return { ...view, fetchMock, user: userEvent.setup() };
  }
  const row = (text: string) => screen.getByText(text).closest("tr") as HTMLElement;

  it("shows limits, use, overuse, and quotas it does not know", async () => {
    await open([
      quota({ overridden: true, override_limit: 3, effective_limit: 3 }),
      quota({ key: "max_api_keys", plan_limit: null, effective_limit: null, used: 900 }),
      quota({ key: "max_paper_planes", used: 10 }),
    ]);
    const cells = (key: string) =>
      within(row(key))
        .getAllByRole("cell")
        .slice(1, 5)
        .map((cell) => cell.textContent);
    expect(cells("max_users")).toEqual(["4Over the limit", "3", "10", "3"]);
    expect(cells("max_api_keys")).toEqual(["900", "Unlimited", "Unlimited", "None"]);
    expect(within(row("max_paper_planes")).getByText("max paper planes")).toBeInTheDocument();
    // Exactly at the limit is not over it.
    expect(cells("max_paper_planes")[0]).toBe("10");
    expect(screen.getByText("Plan: Starter")).toBeInTheDocument();
  });

  it.each([
    ["Set a number", quota(), { set: { max_users: 25 }, reset: [] }],
    ["Unlimited", quota(), { set: { max_users: null }, reset: [] }],
    [
      "Use the plan limit (10)",
      quota({ overridden: true, override_limit: 3, effective_limit: 3 }),
      { set: {}, reset: ["max_users"] },
    ],
  ])("saves the choice %s", async (choice, current, expected) => {
    const updated = quota({ used: 5 });
    const { fetchMock, user } = await open([current], () => ok({ plan, quotas: [updated] }));
    await user.click(screen.getByRole("button", { name: "Change limit: Users" }));
    const dialog = within(screen.getByRole("dialog"));
    await user.click(dialog.getByRole("radio", { name: choice }));
    if (choice === "Set a number") {
      await user.clear(dialog.getByLabelText("Limit"));
      await user.type(dialog.getByLabelText("Limit"), "25");
    }
    await user.type(dialog.getByLabelText("Reason"), " Contract change ");
    await user.click(dialog.getByRole("button", { name: "Save" }));
    expect(await screen.findByText('The limit for "Users" was saved.')).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(sent(fetchMock, "PATCH")).toEqual([{ ...expected, reason: "Contract change" }]);
    // The answer replaces what is shown.
    expect(within(row("max_users")).getByText("5")).toBeInTheDocument();
  });

  it("shows media storage in readable units and takes the limit in bytes", async () => {
    const gib = 1_024 ** 3;
    const { fetchMock, user } = await open([
      quota({
        key: "max_media_bytes",
        plan_limit: 5 * gib,
        effective_limit: 5 * gib,
        used: 1.5 * gib,
      }),
    ]);
    const cells = within(row("max_media_bytes")).getAllByRole("cell");
    expect(cells.slice(0, 4).map((cell) => cell.textContent)).toEqual([
      "Media storagemax_media_bytes",
      "1.5 GiB",
      "5 GiB",
      "5 GiB",
    ]);
    await user.click(screen.getByRole("button", { name: "Change limit: Media storage" }));
    const dialog = within(screen.getByRole("dialog"));
    expect(dialog.getByRole("radio", { name: "Use the plan limit (5 GiB)" })).toBeChecked();
    await user.click(dialog.getByRole("radio", { name: "Set a number" }));
    const limit = dialog.getByLabelText("Limit in bytes");
    expect(limit).toHaveValue(String(5 * gib));
    await user.clear(limit);
    await user.type(limit, "1048576");
    expect(limit).toHaveAccessibleDescription(/This is 1 MiB\..*below what is in use/);
    await user.type(dialog.getByLabelText("Reason"), "Why");
    await user.click(dialog.getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(sent(fetchMock, "PATCH")).toEqual([
        { set: { max_media_bytes: 1_048_576 }, reset: [], reason: "Why" },
      ]),
    );
  });

  it("checks the input before sending and focuses the first problem", async () => {
    const { fetchMock, user } = await open([quota()]);
    await user.click(screen.getByRole("button", { name: "Change limit: Users" }));
    const dialog = within(screen.getByRole("dialog"));
    const save = dialog.getByRole("button", { name: "Save" });
    await user.click(save);
    expect(dialog.getByText(/already the current setting/)).toBeInTheDocument();
    expect(dialog.getByText("Reason is required.")).toBeInTheDocument();

    await user.click(dialog.getByRole("radio", { name: "Set a number" }));
    const limit = dialog.getByLabelText("Limit");
    for (const wrong of ["-1", "2.5", "1e3", "99999999999999999999"]) {
      await user.clear(limit);
      await user.type(limit, wrong);
      await user.click(save);
      expect(limit).toHaveAccessibleDescription(/Enter a whole number, 0 or higher\./);
      expect(limit).toHaveFocus();
    }
    await user.clear(limit);
    await user.type(limit, "2");
    expect(limit).toHaveAccessibleDescription(/below what is in use/);
    expect(sent(fetchMock, "PATCH")).toEqual([]);
  });

  it("confirms identity, retries the same change, and shows server errors at the field", async () => {
    const answers = [
      () => fail(403, "STEP_UP_REQUIRED"),
      () => fail(422, "VALIDATION_ERROR", { max_users: "invalid", reason: "too_long" }),
      () => fail(422, "VALIDATION_ERROR", { something: "else" }),
    ];
    const { fetchMock, user } = await open([quota()], () => (answers.shift() as () => Response)());
    await user.click(screen.getByRole("button", { name: "Change limit: Users" }));
    const dialog = within(screen.getByRole("dialog", { name: "Change limit: Users" }));
    await user.click(dialog.getByRole("radio", { name: "Set a number" }));
    await user.clear(dialog.getByLabelText("Limit"));
    await user.type(dialog.getByLabelText("Limit"), "25");
    await user.type(dialog.getByLabelText("Reason"), "Why");
    await user.click(dialog.getByRole("button", { name: "Save" }));

    const prompt = within(await screen.findByRole("dialog", { name: "Confirm it is you" }));
    await user.type(await prompt.findByLabelText("Your password"), "secret");
    await user.type(prompt.getByLabelText("Authentication code"), "123456");
    await user.click(prompt.getByRole("button", { name: "Confirm" }));

    await waitFor(() =>
      expect(dialog.getByLabelText("Limit")).toHaveAccessibleDescription(
        /did not accept this limit/,
      ),
    );
    expect(dialog.getByLabelText("Reason")).toHaveAccessibleDescription(/at most 500 characters/);
    expect(dialog.getByLabelText("Limit")).toHaveFocus();
    expect(dialog.queryByText("VALIDATION_ERROR")).not.toBeInTheDocument();
    const [first, second] = sent(fetchMock, "PATCH");
    expect(second).toEqual(first);

    // An error without a matching field is shown in full instead of being dropped.
    await user.click(dialog.getByRole("button", { name: "Save" }));
    expect(await dialog.findByRole("alert")).toHaveTextContent("VALIDATION_ERROR");
    expect(dialog.getByRole("alert")).toHaveTextContent("something");
  });

  it.each([
    ["unchanged", /already the current setting/],
    ["unknown", /does not know this quota/],
    ["invalid", /did not accept this limit/],
  ])("explains the server answer %s at the limit", async (code, message) => {
    const { user } = await open([quota()], () =>
      fail(422, "VALIDATION_ERROR", { max_users: code }),
    );
    await user.click(screen.getByRole("button", { name: "Change limit: Users" }));
    const dialog = within(screen.getByRole("dialog"));
    await user.click(dialog.getByRole("radio", { name: "Unlimited" }));
    await user.type(dialog.getByLabelText("Reason"), "Why");
    await user.click(dialog.getByRole("button", { name: "Save" }));
    expect(await dialog.findByRole("alert")).toHaveTextContent(message);
    expect(dialog.queryByText("VALIDATION_ERROR")).not.toBeInTheDocument();
    // Another choice is a new question, so the old answer goes away.
    await user.click(dialog.getByRole("radio", { name: "Set a number" }));
    expect(dialog.getByLabelText("Limit")).not.toHaveAccessibleDescription(message);
    expect(dialog.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("is read-only without platform.tenant.manage", async () => {
    await open([quota()], undefined, staff(["platform.tenant.read"]));
    expect(screen.queryByRole("button", { name: /Change limit/ })).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "View audit log" })).not.toBeInTheDocument();
  });

  it("explains a tenant that does not exist", async () => {
    mockFetch({ [`GET ${base}`]: () => fail(404, "NOT_FOUND") });
    await renderAt(`/admin/tenants/${TENANT}`, { me: staff() });
    expect(await screen.findByText("Could not load this tenant")).toBeInTheDocument();
    expect(screen.queryByText(/admin console is not available/)).not.toBeInTheDocument();
    expect(screen.getByRole("link", { name: "All tenants" })).toHaveAttribute(
      "href",
      "/admin/tenants",
    );
  });
});

describe("platform users", () => {
  const person = (name: string, overrides = {}) => ({
    id: `usr_${name}`,
    email: `${name.toLowerCase()}@example.com`,
    name,
    status: "active",
    platform_role: null,
    two_factor_enabled: false,
    tenant_count: 2,
    last_login_at: null,
    created_at: created,
    ...overrides,
  });

  it("searches after a pause, filters, and keeps both in the URL", async () => {
    const fetchMock = mockFetch({
      "GET /admin/v1/users": () =>
        ok([person("Ann", { platform_role: "platform_support", two_factor_enabled: true })]),
      "GET /admin/v1/users?query=50%25_b": () => ok([person("Bob")]),
      "GET /admin/v1/users?query=50%25_b&status=disabled": () => ok([]),
      "GET /admin/v1/users?status=disabled": () => ok([person("Dee", { status: "disabled" })]),
    });
    const user = userEvent.setup();
    const { router } = await renderAt("/admin/users", { me: staff() });
    const ann = (await screen.findByText("Ann")).closest("tr") as HTMLElement;
    expect(within(ann).getByText("Support")).toBeInTheDocument();
    expect(within(ann).getByText("On")).toBeInTheDocument();
    expect(within(ann).getByText("Never")).toBeInTheDocument();

    await user.type(screen.getByLabelText("Search"), " 50%_b");
    expect(await screen.findByText("Bob")).toBeInTheDocument();
    expect(router.state.location.search).toEqual({ query: "50%_b" });
    await user.selectOptions(screen.getByLabelText("Status"), "disabled");
    expect(await screen.findByText("No users match these filters.")).toBeInTheDocument();
    expect(router.state.location.search).toEqual({ query: "50%_b", status: "disabled" });
    await user.clear(screen.getByLabelText("Search"));
    expect(await screen.findByText("Dee")).toBeInTheDocument();
    expect(router.state.location.search).toEqual({ status: "disabled" });
    // One request per settled filter, none per keystroke.
    expect(urls(fetchMock, "/admin/v1/users")).toHaveLength(4);
  });

  it("starts from the URL and keeps the filter while paging", async () => {
    mockFetch({
      "GET /admin/v1/users?query=123&status=active": () =>
        ok([person("Ann")], { next_cursor: "n2", has_more: true }),
      "GET /admin/v1/users?query=123&status=active&cursor=n2": () => ok([person("Bob")]),
    });
    const user = userEvent.setup();
    await renderAt("/admin/users?query=123&status=active", { me: staff() });
    await user.click(await screen.findByRole("button", { name: "Load more" }));
    expect(await screen.findByText("Bob")).toBeInTheDocument();
    expect(screen.getByText("Ann")).toBeInTheDocument();
    expect(screen.getByLabelText("Search")).toHaveValue("123");
    expect(screen.getByLabelText("Status")).toHaveValue("active");
  });

  it("follows a change of the URL from outside", async () => {
    mockFetch({
      "GET /admin/v1/users?query=ann": () => ok([person("Ann")]),
      "GET /admin/v1/users?query=bob": () => ok([person("Bob")]),
    });
    const { router } = await renderAt("/admin/users?query=ann", { me: staff() });
    await screen.findByText("Ann");
    await router.navigate({ to: "/admin/users", search: { query: "bob" } });
    expect(await screen.findByText("Bob")).toBeInTheDocument();
    expect(screen.getByLabelText("Search")).toHaveValue("bob");
  });
});

describe("platform audit log", () => {
  const entry = (id: string, action: string, tenantId: string | null, reason?: string) => ({
    reason: reason ?? null,
    id,
    action,
    tenant_id: tenantId,
    actor_type: "user",
    actor_id: "usr_1",
    resource_type: null,
    resource_id: null,
    ip: null,
    metadata: {},
    created_at: created,
  });
  const report = (overrides = {}) => ({
    scope: "platform",
    valid: true,
    entries_checked: 1200,
    unchained_entries: 0,
    checkpoints_checked: 3,
    checkpoints_unchecked: 0,
    problem: null,
    verified_at: created,
    ...overrides,
  });

  it("filters by log and action, and never widens an incomplete tenant to everything", async () => {
    const list = "/admin/v1/audit-logs";
    const fetchMock = mockFetch({
      "GET /admin/v1/tenants?limit=100": () => ok([tenant]),
      [`GET ${list}`]: () =>
        ok([entry("a1", "auth.login", TENANT), entry("a2", "tenant.suspended", null)]),
      [`GET ${list}?scope=platform`]: () => ok([entry("a2", "tenant.suspended", null)]),
      [`GET ${list}?scope=${TENANT}`]: () =>
        ok([entry("a1", "auth.login", TENANT)], { next_cursor: "n2", has_more: true }),
      [`GET ${list}?scope=${TENANT}&cursor=n2`]: () => ok([entry("a3", "auth.logout", TENANT)]),
      [`GET ${list}?scope=${TENANT}&action=auth.login`]: () => ok([]),
    });
    const user = userEvent.setup();
    const { router } = await renderAt("/admin/audit", { me: staff() });
    expect(await screen.findByRole("link", { name: TENANT })).toHaveAttribute(
      "href",
      `/admin/tenants/${TENANT}`,
    );
    await user.selectOptions(screen.getByLabelText("Log"), "Platform");
    await waitFor(() => expect(screen.queryByText("auth.login")).not.toBeInTheDocument());

    await user.selectOptions(screen.getByLabelText("Log"), "One tenant");
    expect(await screen.findByText(/Enter a tenant ID to see/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Verify/ })).not.toBeInTheDocument();
    const id = screen.getByLabelText("Tenant ID");
    await user.type(id, TENANT.slice(0, 12));
    expect(id).toHaveAccessibleDescription(/not a complete tenant ID/);
    const before = urls(fetchMock, list).length;
    await new Promise((resolve) => setTimeout(resolve, 400));
    expect(urls(fetchMock, list)).toHaveLength(before);
    expect(id).toHaveValue(TENANT.slice(0, 12));

    await user.type(id, TENANT.slice(12));
    expect(id).toHaveAccessibleDescription("Initech");
    await user.click(await screen.findByRole("button", { name: "Load more" }));
    expect(await screen.findByText("auth.logout")).toBeInTheDocument();
    await user.type(screen.getByLabelText("Action"), "auth.login");
    expect(await screen.findByText("No audit entries match these filters.")).toBeInTheDocument();
    expect(router.state.location.search).toEqual({ scope: TENANT, action: "auth.login" });
  });

  async function verify(answer: () => Response, path = "/admin/audit") {
    const fetchMock = mockFetch({
      "GET /admin/v1/tenants?limit=100": () => ok([]),
      "GET /admin/v1/audit-logs": () => ok([]),
      [`GET /admin/v1/audit-logs?scope=${TENANT}`]: () => ok([]),
      "POST /admin/v1/audit-logs/verify": answer,
    });
    const user = userEvent.setup();
    await renderAt(path, { me: staff() });
    await user.click(await screen.findByRole("button", { name: /^Verify/ }));
    return { fetchMock, user };
  }

  it("reports a valid log with its checkpoints", async () => {
    const { fetchMock } = await verify(() => ok(report()));
    const result = (await screen.findByText("No changes found")).closest(
      '[role="status"]',
    ) as HTMLElement;
    expect(result).toHaveTextContent("Entries checked1,200");
    expect(result).toHaveTextContent("Checkpoints checked3");
    expect(sent(fetchMock, "POST")).toEqual([{ scope: "platform" }]);
  });

  it("does not call a log unchanged when no checkpoint was checked", async () => {
    await verify(() => ok(report({ checkpoints_checked: 0, unchained_entries: 7 })));
    expect(await screen.findByText(/no checkpoint was checked/)).toBeInTheDocument();
    expect(screen.getByText(/cannot rule out that the whole log/)).toBeInTheDocument();
    expect(screen.getByText("Entries without a hash were not checked.")).toBeInTheDocument();
    expect(screen.queryByText("No changes found")).not.toBeInTheDocument();
  });

  it.each([
    [2, /some checkpoints could not be checked/],
    [0, /no checkpoint was checked/],
  ])(
    "is not a full verification when checkpoints were skipped (%i checked)",
    async (checked, title) => {
      await verify(() => ok(report({ checkpoints_checked: checked, checkpoints_unchecked: 5 })));
      const result = (await screen.findByText(title)).closest('[role="status"]') as HTMLElement;
      expect(result).toHaveTextContent("Checkpoints not checked5");
      expect(result).toHaveTextContent("key they were signed with is not available");
      expect(screen.queryByText("No changes found")).not.toBeInTheDocument();
    },
  );

  it("shows the reason as plain text, only in the platform log", async () => {
    const reason = "<img src=x> **abuse**";
    mockFetch({
      "GET /admin/v1/audit-logs": () => ok([entry("a1", "tenant.suspended", null, reason)]),
      "GET /v1/audit-logs": () => ok([entry("a1", "auth.login", TENANT)]),
    });
    const { unmount } = await renderAt("/admin/audit", { me: staff() });
    expect(await screen.findByText(reason)).toBeInTheDocument();
    expect(document.querySelector("td img")).toBeNull();
    expect(screen.getByLabelText("Action")).toHaveAccessibleDescription(/Exact name/);
    expect(screen.getByLabelText("Action")).toHaveAttribute("maxlength", "128");
    unmount();
    await renderAt("/audit", { me: makeMe() });
    await screen.findByText("auth.login");
    expect(screen.queryByRole("columnheader", { name: "Reason" })).not.toBeInTheDocument();
  });

  it("does not call an empty log unchanged", async () => {
    await verify(() => ok(report({ entries_checked: 0 })));
    expect(await screen.findByText("There were no entries to check")).toBeInTheDocument();
    expect(screen.queryByText("No changes found")).not.toBeInTheDocument();
  });

  it.each([
    [{ kind: "modified_entry", seq: 42 }, "The content of an entry was changed", "Entry number 42"],
    [{ kind: "future_kind", seq: null }, "future_kind", "Not tied to one entry"],
    [null, "Not specified by the server", "Not tied to one entry"],
  ])("raises an alert for a broken tenant log: %o", async (problem, kind, position) => {
    const { fetchMock } = await verify(
      () => ok(report({ scope: TENANT, valid: false, problem })),
      `/admin/audit?scope=${TENANT}`,
    );
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Integrity check failed");
    expect(alert).toHaveTextContent(kind);
    expect(alert).toHaveTextContent(position);
    expect(alert).toHaveTextContent(TENANT);
    expect(screen.queryByText("No changes found")).not.toBeInTheDocument();
    expect(sent(fetchMock, "POST")).toEqual([{ scope: TENANT }]);
  });

  it("explains a check that is already running and drops the older result", async () => {
    let answer = () => ok(report());
    const { user } = await verify(() => answer());
    await screen.findByText("No changes found");
    answer = () => fail(409, "CONFLICT", { reason: "verification_running" });
    await user.click(screen.getByRole("button", { name: /^Verify/ }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Another check is already running");
    expect(screen.queryByText("No changes found")).not.toBeInTheDocument();
  });
});

describe("admin API on another address", () => {
  it.each(["tenants", "users", "audit"])("is explained on the %s page", async (page) => {
    const path = page === "audit" ? "audit-logs" : page;
    mockFetch({
      [`GET /admin/v1/${path}`]: () => fail(404, "NOT_FOUND"),
      "POST /admin/v1/audit-logs/verify": () => fail(404, "NOT_FOUND"),
    });
    await renderAt(`/admin/${page}`, { me: staff() });
    expect(await screen.findByText(/may be served at a different address/)).toBeInTheDocument();
    expect(screen.queryByText("NOT_FOUND")).not.toBeInTheDocument();
    if (page !== "audit") return;
    await userEvent.setup().click(screen.getByRole("button", { name: "Verify the platform log" }));
    await waitFor(() =>
      expect(screen.getAllByText(/may be served at a different address/)).toHaveLength(2),
    );
  });

  it("still reports other failures as errors", async () => {
    mockFetch({ "GET /admin/v1/users": () => fail(500, "INTERNAL_ERROR") });
    await renderAt("/admin/users", { me: staff() });
    expect(await screen.findByRole("alert")).toHaveTextContent("INTERNAL_ERROR");
    expect(screen.queryByText(/different address/)).not.toBeInTheDocument();
  });
});

describe("admin navigation", () => {
  const always = ["Overview", "System Health"];
  it.each([
    ["none", [], always],
    [
      "viewer",
      ["platform.tenant.read"],
      ["Overview", "Tenants", "Sessions", "Campaigns & Abuse", "System Health"],
    ],
    ["user reader", ["platform.user.read"], ["Overview", "Users", "System Health"]],
    ["security", ["platform.security"], [...always, "Security", "Audit"]],
  ])("shows only what the permissions allow: %s", async (_name, permissions, expected) => {
    await renderAt("/admin", { me: staff(permissions) });
    const nav = await screen.findByRole("navigation", { name: "Admin navigation" });
    const labels = within(nav)
      .getAllByRole("link")
      .map((link) => link.textContent);
    expect(labels).toEqual(expected);
  });

  it("shows the new pages in Indonesian, with the badge", async () => {
    mockFetch({ "GET /admin/v1/users": () => ok([]) });
    await i18n.changeLanguage("id");
    try {
      await renderAt("/admin/users", { me: staff() });
      expect(await screen.findByRole("heading", { name: "Pengguna" })).toBeInTheDocument();
      expect(screen.getByLabelText("Cari")).toBeInTheDocument();
      expect(screen.getByTestId("powered-by")).toHaveTextContent("by:sumberdev");
    } finally {
      await i18n.changeLanguage("en");
    }
  });
});

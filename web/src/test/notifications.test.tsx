import { act, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { mockFetch } from "./fetch";
import { renderAt } from "./render";
import { fail, makeMe, ok, sentHeader } from "./session";

const created = "2026-12-01T00:00:00Z";
const TOKEN = "123456:very-secret-token";
const COUNT = "GET /v1/notifications?limit=1";
const LIST = "GET /v1/notifications";
const CHANNELS = "/v1/notification-channels";

const notification = (overrides = {}) => ({
  id: "ntf_2",
  type: "session.action_required",
  severity: "critical",
  session_id: "ses_1",
  webhook_id: null,
  subject: "Shop",
  reason: "SESSION_LOGGED_OUT",
  created_at: created,
  read: false,
  ...overrides,
});
const channel = (overrides = {}) => ({
  id: "nch_1",
  name: "Night shift",
  type: "telegram",
  enabled: true,
  events: ["session.disconnected"],
  destination: "chat ...1234",
  last_error: null,
  last_success_at: null,
  last_failure_at: null,
  created_at: created,
  updated_at: created,
  ...overrides,
});
const me = (...permissions: string[]) => ({ me: makeMe({ permissions }) });
type FetchMock = ReturnType<typeof mockFetch>;
const calls = (fetchMock: FetchMock, method: string, url: string) =>
  fetchMock.mock.calls.filter(([u, init]) => u === url && (init?.method ?? "GET") === method);
const bodies = (fetchMock: FetchMock, method: string, url: string) =>
  calls(fetchMock, method, url).map(([, init]) =>
    init?.body ? JSON.parse(String(init.body)) : undefined,
  );

let hidden = false;
function setHidden(value: boolean) {
  hidden = value;
  vi.spyOn(document, "hidden", "get").mockImplementation(() => hidden);
  vi.spyOn(document, "visibilityState", "get").mockImplementation(() =>
    hidden ? "hidden" : "visible",
  );
  act(() => void document.dispatchEvent(new Event("visibilitychange", { bubbles: true })));
}
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("notification bell", () => {
  it("shows the unread count from a background request", async () => {
    const fetchMock = mockFetch({ [COUNT]: () => ok([notification()], { unread_count: 3 }) });
    await renderAt("/", me("session.read"));
    const bell = await screen.findByRole("link", { name: "Notifications, 3 unread" });
    expect(within(screen.getByRole("banner")).getByText("3")).toBeInTheDocument();
    expect(bell).toHaveAttribute("href", "/notifications");
    const [, init] = calls(fetchMock, "GET", "/v1/notifications?limit=1")[0] ?? [];
    expect(sentHeader(init, "X-RustWa-Background")).toBe("1");
  });

  it("asks again every minute, but not while the tab is hidden", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const fetchMock = mockFetch({ [COUNT]: () => ok([], { unread_count: 1 }) });
    const count = () => calls(fetchMock, "GET", "/v1/notifications?limit=1").length;
    await renderAt("/", me("session.read"));
    await screen.findByRole("link", { name: "Notifications, 1 unread" });
    expect(count()).toBe(1);
    await act(() => vi.advanceTimersByTimeAsync(60_500));
    expect(count()).toBe(2);
    setHidden(true);
    await act(() => vi.advanceTimersByTimeAsync(300_000));
    expect(count()).toBe(2);
    setHidden(false);
    await waitFor(() => expect(count()).toBe(3));
  });

  it("is absent without permission", async () => {
    const fetchMock = mockFetch({});
    await renderAt("/", me());
    await screen.findByRole("heading", { name: "Home" });
    expect(screen.queryByRole("link", { name: /Notifications/ })).toBeNull();
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("notification list", () => {
  it("renders, pages and marks everything up to the newest as read", async () => {
    let read = false;
    const fetchMock = mockFetch({
      [COUNT]: () => ok([], { unread_count: read ? 0 : 2 }),
      [LIST]: () => ok([notification({ read })], { has_more: true, next_cursor: "c1" }),
      "GET /v1/notifications?cursor=c1": () =>
        ok([
          notification({
            id: "ntf_1",
            type: "webhook.disabled",
            severity: "warning",
            session_id: null,
            webhook_id: "whk_1",
            subject: "example.com",
            reason: "HTTP_STATUS",
            read,
          }),
          notification({
            id: "ntf_0",
            type: "session.future_thing",
            severity: "info",
            session_id: null,
            subject: "Old shop",
            reason: null,
            read: true,
          }),
        ]),
      "POST /v1/notifications/read": () => {
        read = true;
        return ok({ unread_count: 0 });
      },
    });
    const user = userEvent.setup();
    await renderAt("/notifications", me("session.read", "webhook.manage"));
    const list = within(await screen.findByRole("list", { name: "Notifications" }));
    expect(list.getByText("Session needs attention")).toBeInTheDocument();
    expect(list.getByText("Urgent")).toBeInTheDocument();
    expect(list.getByText("The session was logged out.")).toBeInTheDocument();
    expect(list.getByRole("link", { name: "Shop" })).toHaveAttribute("href", "/sessions/ses_1");
    await user.click(screen.getByRole("button", { name: "Load more" }));
    expect(await list.findByRole("link", { name: "example.com" })).toHaveAttribute(
      "href",
      "/webhooks/whk_1",
    );
    // An unknown type still shows, and without an ID there is nothing to open.
    expect(list.getByText("session.future_thing")).toBeInTheDocument();
    expect(list.queryByRole("link", { name: "Old shop" })).toBeNull();
    expect(list.getAllByText("New")).toHaveLength(2);

    const markAll = screen.getByRole("button", { name: "Mark all as read" });
    await user.click(markAll);
    await waitFor(() => expect(list.queryByText("New")).toBeNull());
    expect(bodies(fetchMock, "POST", "/v1/notifications/read")).toEqual([{ up_to: "ntf_2" }]);
    expect(
      within(screen.getByRole("banner")).getByRole("link", { name: "Notifications" }),
    ).toBeInTheDocument();
    // Nothing is left to mark.
    expect(markAll).toHaveAttribute("aria-disabled", "true");
    await user.click(markAll);
    expect(calls(fetchMock, "POST", "/v1/notifications/read")).toHaveLength(1);
  });

  it("does not link a webhook this person cannot open, nor offer channels", async () => {
    mockFetch({
      [COUNT]: () => ok([], { unread_count: 1 }),
      [LIST]: () =>
        ok([notification({ session_id: null, webhook_id: "whk_1", subject: "example.com" })]),
    });
    await renderAt("/notifications", me("session.read"));
    expect(await screen.findByText("example.com")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "example.com" })).toBeNull();
    expect(screen.queryByRole("link", { name: "Notification channels" })).toBeNull();
  });
});

describe("notification channels", () => {
  const open = (routes: Parameters<typeof mockFetch>[0]) => {
    const fetchMock = mockFetch({ [`GET ${CHANNELS}`]: () => ok([channel()]), ...routes });
    return { fetchMock, user: userEvent.setup() };
  };

  it("asks nothing without permission", async () => {
    const { fetchMock } = open({});
    await renderAt("/notifications/channels", me());
    expect(await screen.findByText(/does not include access/)).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("creates a Telegram channel after a step-up and forgets the token", async () => {
    let steppedUp = false;
    const { fetchMock, user } = open({
      [`GET ${CHANNELS}`]: () => ok(steppedUp ? [channel()] : []),
      [`POST ${CHANNELS}`]: () =>
        steppedUp ? ok(channel(), {}, 201) : fail(403, "STEP_UP_REQUIRED"),
      "POST /v1/auth/step-up": () => {
        steppedUp = true;
        return ok({});
      },
    });
    const { queryClient } = await renderAt("/notifications/channels", me("notification.manage"));
    expect(await screen.findByText("No notification channels yet.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Create channel" }));
    const form = within(screen.getByRole("dialog"));
    await user.selectOptions(form.getByLabelText("Type"), "Telegram");
    await user.click(form.getByRole("button", { name: "Create" }));
    expect(form.getByText("Enter the bot token.")).toBeInTheDocument();
    expect(form.getByText("Enter the chat ID.")).toBeInTheDocument();
    expect(form.getByText(/@BotFather/)).toBeInTheDocument();
    await user.type(form.getByLabelText("Name"), "Night shift");
    expect(form.getByLabelText("Bot token")).toHaveAttribute("type", "password");
    await user.type(form.getByLabelText("Bot token"), TOKEN);
    await user.type(form.getByLabelText("Chat ID"), "-1001234");
    await user.click(form.getByRole("checkbox", { name: "Session connected again" }));
    await user.click(form.getByRole("button", { name: "Create" }));
    await user.type(await screen.findByLabelText("Your password"), "right{Enter}");
    expect(await screen.findByText("chat ...1234")).toBeInTheDocument();
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(bodies(fetchMock, "POST", CHANNELS).at(-1)).toEqual({
      name: "Night shift",
      type: "telegram",
      config: { bot_token: TOKEN, chat_id: "-1001234" },
      events: ["session.disconnected", "session.action_required", "webhook.disabled"],
    });
    const cached = [
      ...queryClient.getQueryCache().getAll(),
      ...queryClient.getMutationCache().getAll(),
    ];
    expect(JSON.stringify(cached.map((entry) => entry.state))).not.toContain(TOKEN);
  });

  it("empties the token after a refusal and explains a missing server key", async () => {
    const { fetchMock, user } = open({
      [`PATCH ${CHANNELS}/nch_1`]: () => fail(503, "SERVICE_UNAVAILABLE"),
    });
    await renderAt("/notifications/channels", me("notification.manage"));
    await user.click(
      await screen.findByRole("button", { name: "Replace destination: Night shift" }),
    );
    const form = within(screen.getByRole("dialog"));
    await user.type(form.getByLabelText("Bot token"), TOKEN);
    await user.type(form.getByLabelText("Chat ID"), "42");
    await user.click(form.getByRole("button", { name: "Save" }));
    expect(await form.findByText(/cannot store a bot token right now/)).toBeInTheDocument();
    expect(form.getByLabelText("Bot token")).toHaveValue("");
    expect(form.getByLabelText("Chat ID")).toHaveValue("42");
    expect(bodies(fetchMock, "PATCH", `${CHANNELS}/nch_1`)).toEqual([
      { config: { bot_token: TOKEN, chat_id: "42" } },
    ]);
  });

  it("explains that email needs a mail server", async () => {
    const { user } = open({
      [`POST ${CHANNELS}`]: () =>
        fail(422, "CAPABILITY_NOT_SUPPORTED", { reason: "mail_not_configured" }),
    });
    await renderAt("/notifications/channels", me("notification.manage"));
    await user.click(await screen.findByRole("button", { name: "Create channel" }));
    const form = within(screen.getByRole("dialog"));
    await user.type(form.getByLabelText("Name"), "Owner");
    await user.type(form.getByLabelText("Email address"), "owner{Enter}");
    expect(form.getByText("Enter an email address.")).toBeInTheDocument();
    await user.type(form.getByLabelText("Email address"), "@example.com{Enter}");
    expect(await form.findByRole("alert")).toHaveTextContent("This server cannot send email.");
  });

  it("sends only what changed, turns off and on, and deletes", async () => {
    let current: object[] = [channel()];
    const { fetchMock, user } = open({
      [`GET ${CHANNELS}`]: () => ok(current),
      [`PATCH ${CHANNELS}/nch_1`]: (_url, init) => {
        current = [channel(JSON.parse(String(init?.body)))];
        return ok(current[0]);
      },
      [`DELETE ${CHANNELS}/nch_1`]: () => {
        current = [];
        return ok({});
      },
    });
    await renderAt("/notifications/channels", me("notification.manage"));
    await user.click(await screen.findByRole("button", { name: "Edit: Night shift" }));
    await user.click(screen.getByRole("checkbox", { name: "Webhook turned off after failures" }));
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    await user.click(screen.getByRole("button", { name: "Turn off: Night shift" }));
    await user.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Turn off" }));
    await user.click(await screen.findByRole("button", { name: "Turn on: Night shift" }));
    await screen.findByText("Active");
    expect(bodies(fetchMock, "PATCH", `${CHANNELS}/nch_1`)).toEqual([
      { events: ["session.disconnected", "webhook.disabled"] },
      { enabled: false },
      { enabled: true },
    ]);
    await user.click(screen.getByRole("button", { name: "Delete: Night shift" }));
    await user.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Delete" }));
    expect(await screen.findByText("No notification channels yet.")).toBeInTheDocument();
  });

  it.each([
    ["telegram", { delivered: true, error: null }, "The test message was delivered."],
    ["email", { delivered: true, error: null }, /handed to the mail server/],
    ["telegram", { delivered: false, error: "TIMEOUT" }, /was not delivered.*in time.*TIMEOUT/],
  ])("reports the test of a channel by %s: %o", async (type, answer, message) => {
    const { user } = open({
      [`GET ${CHANNELS}`]: () => ok([channel({ type })]),
      [`POST ${CHANNELS}/nch_1/test`]: () => ok(answer),
    });
    await renderAt("/notifications/channels", me("notification.manage"));
    await user.click(await screen.findByRole("button", { name: "Send test: Night shift" }));
    await waitFor(() => expect(screen.getByRole("status")).toHaveTextContent(message));
  });

  it("does not offer more channels than the server allows", async () => {
    open({
      [`GET ${CHANNELS}`]: () =>
        ok(Array.from({ length: 20 }, (_, i) => channel({ id: `nch_${i}`, name: `C${i}` }))),
    });
    await renderAt("/notifications/channels", me("notification.manage"));
    expect(await screen.findByText(/at most 20 channels/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Create channel" })).toBeDisabled();
  });
});

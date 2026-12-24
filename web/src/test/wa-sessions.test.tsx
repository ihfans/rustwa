import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { stubEventSource } from "./event-source";
import { mockFetch } from "./fetch";
import { renderAt } from "./render";
import { fail, makeMe, ok, sentHeader, setCsrfCookie } from "./session";

const created = "2026-12-01T00:00:00Z";
const ALL = [
  "session.read",
  "session.create",
  "session.connect",
  "session.delete",
  "message.send",
  "message.read",
];
const state = (status: string, overrides = {}) => ({
  status,
  desired_state: ["CREATED", "STOPPED"].includes(status) ? "stopped" : "running",
  paired: status === "CONNECTED",
  last_error: null,
  retry_count: 0,
  next_retry_at: null,
  last_connected_at: null,
  last_disconnected_at: null,
  ...overrides,
});
const session = (status: string, overrides = {}) => ({
  id: "ses_1",
  name: "Shop",
  provider_type: "sandbox",
  simulated: true,
  phone_number: status === "CONNECTED" ? "+628111" : null,
  created_at: created,
  updated_at: created,
  ...state(status, overrides),
});
const message = (status: string, overrides = {}) => ({
  id: "msg_1",
  session_id: "ses_1",
  to: "+6281234567890",
  status,
  error: null,
  attempt_count: 1,
  next_attempt_at: null,
  updated_at: created,
  ...overrides,
});
const sandbox = { provider_type: "sandbox", simulated: true, capabilities: ["send_text"] };
const QR = "2@very-secret-pairing-data";

type Handler = Parameters<typeof mockFetch>[0][string];

/** Server with one session whose status can be changed. */
function server(status: string, routes: Record<string, Handler> = {}) {
  const now = { status, extra: {}, pairing: null as null | object };
  const fetchMock = mockFetch({
    "GET /v1/providers": () => ok([sandbox]),
    "GET /v1/sessions": () => ok([session(now.status, now.extra)]),
    "GET /v1/sessions/ses_1": () => ok(session(now.status, now.extra)),
    "GET /v1/sessions/ses_1/status": () =>
      ok({
        ...state(now.status, now.extra),
        capabilities: ["send_text", "pairing_qr", "pairing_code"],
      }),
    "GET /v1/sessions/ses_1/qr": () => ok({ status: now.status, pairing: now.pairing }),
    ...routes,
  });
  const count = (method: string, url: string) =>
    fetchMock.mock.calls.filter(([u, init]) => u === url && (init?.method ?? "GET") === method)
      .length;
  return { now, fetchMock, count };
}

const me = (permissions = ALL) => ({ me: makeMe({ permissions }) });
const inSeconds = (seconds: number) => new Date(Date.now() + seconds * 1_000).toISOString();

let sources: ReturnType<typeof stubEventSource>;
beforeEach(() => {
  sources = stubEventSource();
});

describe("session list", () => {
  it("marks simulated sessions and follows status changes", async () => {
    const { now } = server("CONNECTING");
    await renderAt("/sessions", me());
    const table = await screen.findByRole("table", { name: "Sessions" });
    expect(within(table).getByText("Connecting")).toBeInTheDocument();
    expect(within(table).getByText("Simulation")).toBeInTheDocument();
    expect(sources.last.url).toBe("/v1/events");
    sources.last.open();
    now.status = "CONNECTED";
    sources.last.emit("session.connected", "evt_1", { from: "CONNECTING", to: "CONNECTED" });
    expect(await screen.findByText("Connected")).toBeInTheDocument();
    expect(screen.getByText("Updates live")).toBeInTheDocument();
  });

  it("offers nothing to create when the server has no provider", async () => {
    mockFetch({ "GET /v1/providers": () => ok([]), "GET /v1/sessions": () => ok([]) });
    await renderAt("/sessions", me());
    expect(await screen.findByText(/This server has no provider/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Create session" })).toBeDisabled();
  });

  it("explains that the provider is gone meanwhile", async () => {
    let installed = [sandbox];
    mockFetch({
      "GET /v1/providers": () => ok(installed),
      "GET /v1/sessions": () => ok([]),
      "POST /v1/sessions": () => {
        installed = [];
        return fail(403, "PROVIDER_DISABLED", { reason: "provider_not_installed" });
      },
    });
    const user = userEvent.setup();
    await renderAt("/sessions", me());
    expect(await screen.findByText(/No sessions yet/)).toBeInTheDocument();
    const create = screen.getByRole("button", { name: "Create session" });
    await waitFor(() => expect(create).toBeEnabled());
    await user.click(create);
    const dialog = within(screen.getByRole("dialog"));
    await user.type(dialog.getByLabelText("Name"), "Shop{Enter}");
    expect(await dialog.findByRole("alert")).toHaveTextContent("no provider");
    await user.click(dialog.getByRole("button", { name: "Cancel" }));
    expect(await screen.findByText(/This server has no provider/)).toBeInTheDocument();
  });

  it("asks nothing without permission", async () => {
    const fetchMock = mockFetch({});
    await renderAt("/sessions", me([]));
    expect(await screen.findByText(/does not include access/)).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
    expect(sources.all).toHaveLength(0);
  });
});

describe("session details", () => {
  it("shows the newest QR code only while the phone is awaited, and keeps no copy", async () => {
    const { now, count } = server("WAITING_FOR_PAIRING");
    now.pairing = { kind: "qr", payload: QR, expires_at: inSeconds(20) };
    const log = vi.spyOn(console, "log");
    const { queryClient } = await renderAt("/sessions/ses_1", me());
    const qr = await screen.findByRole("img", { name: /QR code/ });
    const before = qr.innerHTML;
    sources.last.open();
    now.pairing = { kind: "qr", payload: `${QR}-2`, expires_at: inSeconds(20) };
    sources.last.emit("session.qr.updated", "evt_1", { kind: "qr" });
    await waitFor(() =>
      expect(screen.getByRole("img", { name: /QR code/ }).innerHTML).not.toBe(before),
    );
    now.status = "CONNECTED";
    now.pairing = null;
    sources.last.emit("session.connected", "evt_2", { to: "CONNECTED" });
    await waitFor(() => expect(screen.queryByRole("img", { name: /QR code/ })).toBeNull());
    expect(await screen.findByText("+628111")).toBeInTheDocument();
    await waitFor(() =>
      expect(
        JSON.stringify(
          queryClient
            .getQueryCache()
            .getAll()
            .map((query) => query.state.data),
        ),
      ).not.toContain(QR),
    );
    expect(JSON.stringify({ ...window.localStorage })).not.toContain(QR);
    expect(log).not.toHaveBeenCalled();
    expect(count("GET", "/v1/sessions/ses_1/qr")).toBeGreaterThan(1);
    // Newest first, and not presented as everything that ever happened.
    expect(screen.getByText(/This is not the full history/)).toBeInTheDocument();
    expect(screen.getByText("New code for linking")).toBeInTheDocument();
  });

  it("hides a code that expired while the server cannot be asked", async () => {
    let reachable = true;
    server("WAITING_FOR_PAIRING", {
      "GET /v1/sessions/ses_1/qr": () => {
        if (!reachable) return fail(503, "SERVICE_UNAVAILABLE");
        reachable = false;
        const pairing = { kind: "code", payload: "ABCD-1234", expires_at: inSeconds(0.6) };
        return ok({ status: "WAITING_FOR_PAIRING", pairing });
      },
    });
    await renderAt("/sessions/ses_1", me());
    expect(await screen.findByText("ABCD-1234")).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByText("ABCD-1234")).toBeNull(), { timeout: 2_000 });
  });

  it("shows a code even when this computer's clock is ahead", async () => {
    const { now } = server("WAITING_FOR_PAIRING");
    now.pairing = { kind: "code", payload: "ABCD-1234", expires_at: inSeconds(-300) };
    await renderAt("/sessions/ses_1", me());
    expect(await screen.findByText("ABCD-1234")).toBeInTheDocument();
  });

  it("requests a pairing code for a number", async () => {
    const { now, fetchMock } = server("CREATED", {
      "POST /v1/sessions/ses_1/pairing-code": () => {
        now.status = "WAITING_FOR_PAIRING";
        now.pairing = { kind: "code", payload: "ABCD-1234", expires_at: inSeconds(60) };
        return ok({ status: now.status, pairing: now.pairing }, {}, 202);
      },
    });
    const user = userEvent.setup();
    await renderAt("/sessions/ses_1", me());
    await user.click(await screen.findByRole("button", { name: "Link with a code" }));
    const dialog = within(screen.getByRole("dialog"));
    await user.type(dialog.getByLabelText("Number of the phone to link"), "0812{Enter}");
    expect(dialog.getByText(/starts with \+/)).toBeInTheDocument();
    await user.clear(dialog.getByLabelText("Number of the phone to link"));
    await user.type(
      dialog.getByLabelText("Number of the phone to link"),
      "+62 812-3456-7890{Enter}",
    );
    expect(await screen.findByText("ABCD-1234")).toBeInTheDocument();
    const post = fetchMock.mock.calls.find(([, init]) => init?.method === "POST");
    expect(JSON.parse(String(post?.[1]?.body))).toEqual({ phone_number: "+6281234567890" });
  });

  it("renews the sign-in when the stream ends, and polls meanwhile", async () => {
    setCsrfCookie("one");
    let expired = false;
    const { now, count } = server("CONNECTED", {
      "GET /v1/sessions/ses_1/status": () =>
        expired
          ? fail(401, "SESSION_EXPIRED")
          : ok({ ...state(now.status), capabilities: ["send_text"] }),
      "POST /v1/auth/refresh": () => {
        expired = false;
        return ok({});
      },
    });
    await renderAt("/sessions/ses_1", me());
    await screen.findByText("Connected");
    sources.last.open();
    sources.last.emit("message.sent", "evt_1", { message_id: "msg_9" });
    expired = true;
    sources.last.fail();
    expect(screen.getByText(/Live updates are not connected/)).toBeInTheDocument();
    await waitFor(() => expect(sources.all).toHaveLength(2), { timeout: 3_000 });
    expect(count("POST", "/v1/auth/refresh")).toBe(1);
    expect(sources.last.url).toBe("/v1/sessions/ses_1/events?last_event_id=cursor-evt_1");
  });

  it("falls back to polling the status", async () => {
    const { now } = server("CONNECTING");
    vi.stubGlobal("EventSource", undefined);
    await renderAt("/sessions/ses_1", me());
    await screen.findByText("Connecting");
    now.status = "FAILED";
    now.extra = {
      last_error: { code: "PROVIDER_UNAVAILABLE", reason: "connection_lost" },
      retry_count: 3,
      next_retry_at: inSeconds(60),
    };
    expect(await screen.findByText("Failed", {}, { timeout: 7_000 })).toBeInTheDocument();
    expect(screen.getByText("PROVIDER_UNAVAILABLE: connection_lost")).toBeInTheDocument();
    expect(screen.getByText("Next attempt")).toBeInTheDocument();
  }, 10_000);

  it("ignores events of another tenant or session", async () => {
    server("CONNECTED");
    await renderAt("/sessions/ses_1", me());
    await screen.findByText("Connected");
    sources.last.open();
    sources.last.emit("session.disconnected", "evt_1", {}, { tenant_id: "ten_2" });
    sources.last.emit("session.disconnected", "evt_2", {}, { session_id: "ses_2" });
    expect(screen.getByText(/Nothing has happened/)).toBeInTheDocument();
  });

  it("closes the stream when leaving the page", async () => {
    server("CONNECTED");
    const { router } = await renderAt("/sessions/ses_1", me());
    await screen.findByText("Connected");
    const stream = sources.last;
    await router.navigate({ to: "/templates" });
    await waitFor(() => expect(stream.closed).toBe(true));
  });

  it("offers a viewer no actions", async () => {
    server("WAITING_FOR_PAIRING");
    await renderAt("/sessions/ses_1", me(["session.read"]));
    await screen.findByText("Waiting for the phone");
    for (const name of ["Connect", "Disconnect", "Restart", "Rename", "Delete"]) {
      expect(screen.queryByRole("button", { name })).toBeNull();
    }
    expect(screen.queryByText("Link a phone")).toBeNull();
    expect(screen.queryByText("Send a test message")).toBeNull();
  });

  it("connects, disconnects with unlinking, and renames", async () => {
    const { now, fetchMock } = server("STOPPED", {
      "POST /v1/sessions/ses_1/connect": () => {
        now.status = "CONNECTED";
        return ok(session("CONNECTED"), {}, 202);
      },
      "POST /v1/sessions/ses_1/disconnect": () => {
        now.status = "STOPPED";
        return ok(session("STOPPED"), {}, 202);
      },
      "PATCH /v1/sessions/ses_1": () => ok(session("STOPPED")),
    });
    const body = (method: string, url: string) =>
      JSON.parse(
        String(
          fetchMock.mock.calls.find(([u, init]) => u === url && init?.method === method)?.[1]?.body,
        ),
      );
    const user = userEvent.setup();
    await renderAt("/sessions/ses_1", me());
    await user.click(await screen.findByRole("button", { name: "Connect" }));
    await user.click(await screen.findByRole("button", { name: "Disconnect" }));
    const dialog = within(screen.getByRole("dialog"));
    await user.click(dialog.getByRole("checkbox", { name: /unlink the phone/ }));
    await user.click(dialog.getByRole("button", { name: "Disconnect" }));
    await screen.findByText("Stopped");
    expect(body("POST", "/v1/sessions/ses_1/disconnect")).toEqual({ logout: true });
    await user.click(screen.getByRole("button", { name: "Rename" }));
    const name = within(screen.getByRole("dialog")).getByLabelText("Name");
    await user.clear(name);
    await user.type(name, "Store{Enter}");
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(body("PATCH", "/v1/sessions/ses_1")).toEqual({ name: "Store" });
  });

  it("deletes after a step-up, and explains a session that is still in use", async () => {
    let answer = () => fail(403, "STEP_UP_REQUIRED");
    const { count } = server("STOPPED", {
      "DELETE /v1/sessions/ses_1": () => answer(),
      "POST /v1/auth/step-up": () => {
        answer = () => fail(409, "CONFLICT", { reason: "session_in_use" });
        return ok({});
      },
    });
    const user = userEvent.setup();
    const { router } = await renderAt("/sessions/ses_1", me());
    await user.click(await screen.findByRole("button", { name: "Delete" }));
    const dialog = within(screen.getByRole("dialog", { name: "Delete Shop" }));
    await user.click(dialog.getByRole("button", { name: "Delete" }));
    await user.type(await screen.findByLabelText("Your password"), "right{Enter}");
    expect(await dialog.findByRole("alert")).toHaveTextContent("Disconnect the session first");
    answer = () => ok({});
    await user.click(dialog.getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/sessions"));
    expect(count("DELETE", "/v1/sessions/ses_1")).toBe(3);
  });
});

describe("test message", () => {
  async function write(user: ReturnType<typeof userEvent.setup>) {
    await user.type(await screen.findByLabelText("To"), "+6281234567890");
    await user.type(screen.getByLabelText("Message"), "Hello");
  }

  it("needs a connected session", async () => {
    server("CONNECTING");
    await renderAt("/sessions/ses_1", me());
    expect(await screen.findByText(/Connect the session to send/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Send" })).toBeNull();
  });

  it("repeats a lost request with the same key and a new message with another", async () => {
    let lost = true;
    const { fetchMock } = server("CONNECTED", {
      "POST /v1/sessions/ses_1/messages": () => {
        if (lost) throw new TypeError("connection reset");
        return ok(message("QUEUED"), { idempotent_replay: true }, 202);
      },
      "GET /v1/messages/msg_1": () => ok(message("ACCEPTED")),
    });
    const user = userEvent.setup();
    await renderAt("/sessions/ses_1", me());
    await write(user);
    await user.click(screen.getByRole("button", { name: "Send" }));
    expect(await screen.findByText(/it will not go out twice/)).toBeInTheDocument();
    lost = false;
    await user.click(screen.getByRole("button", { name: "Send" }));
    expect(await screen.findByText("Accepted by the provider")).toBeInTheDocument();
    expect(screen.getByText(/does not mean yet that it was sent/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Send" }));
    const posts = () => fetchMock.mock.calls.filter(([, init]) => init?.method === "POST");
    await waitFor(() => expect(posts()).toHaveLength(3));
    const keys = posts().map(([, init]) => sentHeader(init, "Idempotency-Key"));
    expect(keys[0]).toMatch(/^[!-~]{8,255}$/);
    expect(keys[1]).toBe(keys[0]);
    expect(keys[2]).not.toBe(keys[0]);
    expect(JSON.parse(String(posts()[0]?.[1]?.body))).toEqual({
      to: "+6281234567890",
      content: { type: "text", body: "Hello" },
    });
  });

  it("follows the message by events and is honest about an unknown result", async () => {
    let current = message("PROCESSING");
    server("CONNECTED", {
      "POST /v1/sessions/ses_1/messages": () => ok(message("QUEUED"), {}, 202),
      "GET /v1/messages/msg_1": () => ok(current),
    });
    const user = userEvent.setup();
    await renderAt("/sessions/ses_1", me());
    await write(user);
    sources.last.open();
    await user.click(screen.getByRole("button", { name: "Send" }));
    await screen.findByText("Being handed over");
    current = message("UNKNOWN", { error: { code: "RESULT_UNKNOWN", reason: null } });
    sources.last.emit("message.unknown", "evt_1", { message_id: "msg_1" });
    expect(await screen.findByText("Possibly sent")).toBeInTheDocument();
    expect(screen.getByText(/they may get it twice/)).toBeInTheDocument();
  });

  it("says so when the sender may not read messages", async () => {
    const { count } = server("CONNECTED", {
      "POST /v1/sessions/ses_1/messages": () => ok(message("QUEUED"), {}, 202),
    });
    const user = userEvent.setup();
    await renderAt("/sessions/ses_1", me(["session.read", "message.send"]));
    await write(user);
    await user.click(screen.getByRole("button", { name: "Send" }));
    expect(await screen.findByText(/this status does not update/)).toBeInTheDocument();
    expect(count("GET", "/v1/messages/msg_1")).toBe(0);
  });
});

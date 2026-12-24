import { createHmac, timingSafeEqual } from "node:crypto";
import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { SIGNATURE_EXAMPLE } from "@/pages/webhook-signature";
import { mockFetch } from "./fetch";
import { renderAt } from "./render";
import { fail, makeMe, ok } from "./session";

const created = "2026-12-01T00:00:00Z";
const SECRET = "whsec_full_secret";
const webhook = (overrides = {}) => ({
  id: "whk_1",
  url: "https://example.com/hook",
  description: "Orders",
  events: ["session.connected"],
  enabled: true,
  disabled_reason: null,
  failing_since: null,
  secret_hint: "cret",
  previous_secret_expires_at: null,
  created_at: created,
  updated_at: created,
  ...overrides,
});
const delivery = (overrides = {}) => ({
  id: "dlv_1",
  webhook_id: "whk_1",
  event_id: "evt_1",
  event_type: "session.connected",
  status: "FAILED",
  attempt_count: 8,
  response_code: 500,
  latency_ms: 42,
  error: "HTTP_STATUS",
  next_attempt_at: null,
  created_at: created,
  updated_at: created,
  ...overrides,
});
const TYPES = {
  "GET /v1/webhooks/event-types": () =>
    ok({ event_types: ["session.connected", "message.received"] }),
};
const DETAIL = {
  ...TYPES,
  "GET /v1/webhooks/whk_1": () => ok(webhook()),
  "GET /v1/webhooks/whk_1/deliveries": () => ok([]),
};
const me = (...more: string[]) => ({ me: makeMe({ permissions: ["webhook.manage", ...more] }) });
const bodies = (fetchMock: ReturnType<typeof mockFetch>, method: string, url: string) =>
  fetchMock.mock.calls
    .filter(([u, init]) => u === url && init?.method === method)
    .map(([, init]) => (init?.body ? JSON.parse(String(init.body)) : undefined));

describe("webhook list", () => {
  it("creates a webhook after a step-up and shows the secret once", async () => {
    let steppedUp = false;
    const fetchMock = mockFetch({
      ...TYPES,
      "GET /v1/webhooks": () => ok([]),
      "POST /v1/webhooks": () =>
        steppedUp
          ? ok({ webhook: webhook(), secret: SECRET }, {}, 201)
          : fail(403, "STEP_UP_REQUIRED"),
      "POST /v1/auth/step-up": () => {
        steppedUp = true;
        return ok({});
      },
    });
    const user = userEvent.setup();
    const { queryClient } = await renderAt("/webhooks", me("message.read"));
    expect(await screen.findByText("No webhooks yet.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Create webhook" }));
    const form = within(screen.getByRole("dialog"));
    await user.type(form.getByLabelText("Address"), "example.com");
    await user.click(form.getByRole("button", { name: "Create" }));
    expect(form.getByText(/Enter a complete address/)).toBeInTheDocument();
    expect(form.getByText("Choose at least one event.")).toBeInTheDocument();
    await user.clear(form.getByLabelText("Address"));
    await user.type(form.getByLabelText("Address"), "https://example.com/hook");
    await user.click(await form.findByRole("checkbox", { name: "message.received" }));
    await user.click(form.getByRole("button", { name: "Create" }));
    await user.type(await screen.findByLabelText("Your password"), "right{Enter}");

    expect(await screen.findByLabelText("Signing secret")).toHaveValue(SECRET);
    expect(bodies(fetchMock, "POST", "/v1/webhooks").at(-1)).toEqual({
      url: "https://example.com/hook",
      events: ["message.received"],
    });
    await user.click(screen.getByRole("button", { name: "I have saved the secret" }));
    expect(screen.queryByDisplayValue(SECRET)).toBeNull();
    const cached = [
      ...queryClient.getQueryCache().getAll(),
      ...queryClient.getMutationCache().getAll(),
    ];
    expect(JSON.stringify(cached.map((entry) => entry.state))).not.toContain(SECRET);
  });

  it("does not offer message events to someone who may not read messages", async () => {
    mockFetch({ ...TYPES, "GET /v1/webhooks": () => ok([]) });
    const user = userEvent.setup();
    await renderAt("/webhooks", me());
    await user.click(await screen.findByRole("button", { name: "Create webhook" }));
    expect(await screen.findByRole("checkbox", { name: "message.received" })).toBeDisabled();
    expect(screen.getByRole("checkbox", { name: /All events/ })).toBeDisabled();
    expect(screen.getByRole("checkbox", { name: "session.connected" })).toBeEnabled();
  });

  it("explains at the field why the server refuses an address", async () => {
    mockFetch({
      ...TYPES,
      "GET /v1/webhooks": () => ok([]),
      "POST /v1/webhooks": () => fail(422, "VALIDATION_ERROR", { url: "https_required" }),
    });
    const user = userEvent.setup();
    await renderAt("/webhooks", me());
    await user.click(await screen.findByRole("button", { name: "Create webhook" }));
    await user.type(screen.getByLabelText("Address"), "http://example.com");
    await user.click(await screen.findByRole("checkbox", { name: "session.connected" }));
    await user.click(screen.getByRole("button", { name: "Create" }));
    expect(await screen.findByText("The address must start with https://.")).toBeInTheDocument();
    expect(screen.getByLabelText("Address")).toBeInvalid();
    expect(screen.queryByText("VALIDATION_ERROR")).toBeNull();
  });

  it("asks nothing without permission", async () => {
    const fetchMock = mockFetch({});
    await renderAt("/webhooks", { me: makeMe({ permissions: [] }) });
    expect(await screen.findByText(/does not include access/)).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
    expect(screen.queryByRole("link", { name: "Webhooks" })).toBeNull();
  });
});

describe("webhook details", () => {
  it("sends only what changed", async () => {
    const fetchMock = mockFetch({
      ...DETAIL,
      "PATCH /v1/webhooks/whk_1": () => ok(webhook()),
    });
    const user = userEvent.setup();
    await renderAt("/webhooks/whk_1", me());
    await user.click(await screen.findByRole("button", { name: "Edit webhook" }));
    const note = screen.getByLabelText("Description (optional)");
    await user.clear(note);
    await user.type(note, "Billing{Enter}");
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(bodies(fetchMock, "PATCH", "/v1/webhooks/whk_1")).toEqual([{ description: "Billing" }]);
  });

  it("explains a webhook that was turned off after failures and turns it on", async () => {
    let current = webhook({ enabled: false, disabled_reason: "failing", failing_since: created });
    const fetchMock = mockFetch({
      ...DETAIL,
      "GET /v1/webhooks/whk_1": () => ok(current),
      "PATCH /v1/webhooks/whk_1": () => {
        current = webhook();
        return ok(current);
      },
    });
    const user = userEvent.setup();
    await renderAt("/webhooks/whk_1", me());
    expect(await screen.findByText("Turned off after failures")).toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent("deliveries kept failing");
    // The server refuses both while the webhook is off.
    expect(screen.queryByRole("button", { name: "Send test" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Turn on" }));
    expect(await screen.findByText("Active")).toBeInTheDocument();
    expect(bodies(fetchMock, "PATCH", "/v1/webhooks/whk_1")).toEqual([{ enabled: true }]);
  });

  it("replaces the secret with a chosen overlap", async () => {
    const fetchMock = mockFetch({
      ...DETAIL,
      "POST /v1/webhooks/whk_1/rotate-secret": () => ok({ webhook: webhook(), secret: SECRET }),
    });
    const user = userEvent.setup();
    await renderAt("/webhooks/whk_1", me());
    await user.click(await screen.findByRole("button", { name: "Replace secret" }));
    const dialog = within(screen.getByRole("dialog"));
    await user.selectOptions(dialog.getByRole("combobox"), "1 hour");
    await user.click(dialog.getByRole("button", { name: "Replace secret" }));
    expect(await screen.findByLabelText("Signing secret")).toHaveValue(SECRET);
    expect(bodies(fetchMock, "POST", "/v1/webhooks/whk_1/rotate-secret")).toEqual([
      { overlap_seconds: 3600 },
    ]);
  });

  it("sends a test, filters deliveries and repeats a failed one", async () => {
    let deliveries = [delivery()];
    const fetchMock = mockFetch({
      ...DETAIL,
      "GET /v1/webhooks/whk_1/deliveries": () => ok(deliveries),
      "GET /v1/webhooks/whk_1/deliveries?status=DELIVERED": () => ok([]),
      "POST /v1/webhooks/whk_1/test": () => {
        const test = delivery({
          id: "dlv_2",
          event_id: "evt_2",
          event_type: "webhook.test",
          status: "DELIVERED",
          error: null,
          response_code: 204,
        });
        deliveries = [test, ...deliveries];
        return ok(test, {}, 202);
      },
      "POST /v1/webhooks/whk_1/deliveries/dlv_1/retry": () =>
        ok(delivery({ status: "PENDING" }), {}, 202),
    });
    const user = userEvent.setup();
    await renderAt("/webhooks/whk_1", me());
    const table = await screen.findByRole("table", { name: "Deliveries" });
    expect(within(table).getByText("HTTP 500")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Send test" }));
    expect(await screen.findByText("webhook.test")).toBeInTheDocument();
    expect(screen.getByText(/A test event is on its way/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Send session.connected again" }));
    await waitFor(() =>
      expect(bodies(fetchMock, "POST", "/v1/webhooks/whk_1/deliveries/dlv_1/retry")).toHaveLength(
        1,
      ),
    );
    // A delivered one can be repeated too, for example after the receiver lost it.
    expect(screen.getByRole("button", { name: "Send webhook.test again" })).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Status"), "Delivered");
    expect(await screen.findByText("No deliveries here.")).toBeInTheDocument();
  });
});

describe("signature example", () => {
  type Check = (headers: Record<string, string>, body: string, secret: string) => boolean;
  const source = SIGNATURE_EXAMPLE.replace(/^import.*\n/, "").replace("export ", "return ");
  const check = new Function("createHmac", "timingSafeEqual", source)(
    createHmac,
    timingSafeEqual,
  ) as Check;
  const headers = (timestamp: number, ...secrets: string[]) => ({
    "x-rustwa-timestamp": String(timestamp),
    "x-rustwa-event-id": "evt_1",
    "x-rustwa-signature": secrets
      .map((s) => `v1=${createHmac("sha256", s).update(`${timestamp}.evt_1.{}`).digest("hex")}`)
      .join(","),
  });

  it("agrees with the server about a fixed delivery", () => {
    vi.spyOn(Date, "now").mockReturnValue(1_766_534_400_000);
    const delivered = {
      "x-rustwa-timestamp": "1766534400",
      "x-rustwa-event-id": "evt_01JFZ8Y3W1N4V9Q2K7T5M6R0AB",
      "x-rustwa-signature": "v1=c131532faec90c946596186a01e30ed095774dc2c874a753e4260143cc56fc1f",
    };
    const body = '{"id":"evt_01JFZ8Y3W1N4V9Q2K7T5M6R0AB","type":"webhook.test"}';
    const secret = "whsec_000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    expect(check(delivered, body, secret)).toBe(true);
  });

  it("accepts either signature and rejects everything else", () => {
    const now = Math.floor(Date.now() / 1_000);
    expect(check(headers(now, "new", "old"), "{}", "old")).toBe(true);
    expect(check(headers(now, "new", "old"), "{}", "new")).toBe(true);
    expect(check(headers(now, "new"), "{}", "old")).toBe(false);
    expect(check(headers(now, "new"), "{ }", "new")).toBe(false);
    expect(check(headers(now - 900, "new"), "{}", "new")).toBe(false);
    expect(check({}, "{}", "new")).toBe(false);
  });
});

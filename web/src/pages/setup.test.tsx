import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { jsonResponse, mockFetch } from "@/test/fetch";
import { renderAt } from "@/test/render";
import { fail, makeMe, ok } from "@/test/session";

describe("setup page", () => {
  it("requires a token", async () => {
    const user = userEvent.setup();
    await renderAt("/setup");
    await user.click(await screen.findByRole("button", { name: "Verify token" }));
    expect(await screen.findByText("Setup token is required.")).toBeInTheDocument();
  });

  async function reachAdminStep(routes: Parameters<typeof mockFetch>[0] = {}) {
    const fetchMock = mockFetch({
      "GET /v1/setup/status": () => ok({ status: "pending", setup_required: true }),
      "POST /v1/setup/verify": () =>
        ok({ status: "token_verified", setup_session_token: "sss_secret" }),
      ...routes,
    });
    const user = userEvent.setup();
    const app = await renderAt("/setup");
    await user.type(await screen.findByLabelText("Setup token"), "  stp_abc123  ");
    await user.click(screen.getByRole("button", { name: "Verify token" }));
    expect(await screen.findByText(/Setup token accepted/)).toBeInTheDocument();
    return { fetchMock, user, app };
  }

  async function fillAdmin(
    user: ReturnType<typeof userEvent.setup>,
    confirm = "long enough phrase",
  ) {
    await user.type(screen.getByLabelText("Your name"), "Olive Owner");
    await user.type(screen.getByLabelText("Email"), "owner@example.com");
    await user.type(screen.getByLabelText("Workspace name"), "Acme");
    await user.type(screen.getByLabelText("Password"), "long enough phrase");
    await user.type(screen.getByLabelText("Repeat password"), confirm);
    await user.click(screen.getByRole("button", { name: "Create administrator" }));
  }

  it("verifies the token, creates the first admin and lands on the dashboard", async () => {
    const { fetchMock, user, app } = await reachAdminStep({
      "POST /v1/setup/admin": () => ok(makeMe(), {}, 201),
    });
    expect(fetchMock.mock.calls[1]?.[1]?.body).toBe(JSON.stringify({ token: "stp_abc123" }));
    expect(screen.getByLabelText("Your name")).toHaveFocus();
    // The setup session token stays in memory.
    expect(JSON.stringify({ ...window.localStorage, ...window.sessionStorage })).not.toContain(
      "sss_secret",
    );
    expect(app.router.state.location.href).not.toContain("sss_secret");

    await fillAdmin(user);
    expect(await screen.findByRole("heading", { name: "Home" })).toBeInTheDocument();
    expect(JSON.parse(String(fetchMock.mock.calls[2]?.[1]?.body))).toEqual({
      setup_session_token: "sss_secret",
      name: "Olive Owner",
      email: "owner@example.com",
      tenant_name: "Acme",
      password: "long enough phrase",
      locale: "en",
      timezone: expect.any(String),
    });
  });

  it("does not send mismatched passwords and explains a weak one", async () => {
    const { fetchMock, user } = await reachAdminStep({
      "POST /v1/setup/admin": () => fail(422, "WEAK_PASSWORD", { reason: "common" }),
    });
    await fillAdmin(user, "something else");
    expect(await screen.findByText("The passwords do not match.")).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(2);
    await user.clear(screen.getByLabelText("Repeat password"));
    await user.type(screen.getByLabelText("Repeat password"), "long enough phrase");
    await user.click(screen.getByRole("button", { name: "Create administrator" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("too common");
  });

  it("returns to the token step when the setup session has expired", async () => {
    const { user } = await reachAdminStep({
      "POST /v1/setup/admin": () => fail(401, "SETUP_TOKEN_EXPIRED"),
    });
    await fillAdmin(user);
    expect(await screen.findByText(/setup session is no longer valid/)).toBeInTheDocument();
    expect(screen.getByLabelText("Setup token")).toBeInTheDocument();
  });

  async function expectCompleted() {
    expect(await screen.findByText("Setup is already done")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Go to sign in" })).toHaveAttribute("href", "/login");
    expect(screen.queryByLabelText("Setup token")).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Your name")).not.toBeInTheDocument();
  }

  it("points to sign-in instead of the token form once setup is done", async () => {
    mockFetch({
      "GET /v1/setup/status": () => ok({ status: "completed", setup_required: false }),
    });
    await renderAt("/setup");
    await expectCompleted();
  });

  it("does the same when only the token check reveals it", async () => {
    mockFetch({ "POST /v1/setup/verify": () => fail(409, "SETUP_ALREADY_COMPLETED") });
    const user = userEvent.setup();
    await renderAt("/setup");
    await user.type(await screen.findByLabelText("Setup token"), "abc");
    await user.click(screen.getByRole("button", { name: "Verify token" }));
    await expectCompleted();
  });

  it("does the same when someone else finishes setup during step two", async () => {
    const { user } = await reachAdminStep({
      "POST /v1/setup/admin": () => fail(409, "SETUP_ALREADY_COMPLETED"),
    });
    await fillAdmin(user);
    await expectCompleted();
  });

  it("shows the backend error code and request id", async () => {
    mockFetch({
      "POST /v1/setup/verify": () =>
        jsonResponse(
          {
            success: false,
            error: {
              code: "SETUP_TOKEN_INVALID",
              message: "Setup token is invalid or expired",
              request_id: "req_01TEST",
            },
          },
          401,
        ),
    });
    const user = userEvent.setup();
    await renderAt("/setup");
    await user.type(await screen.findByLabelText("Setup token"), "wrong");
    await user.click(screen.getByRole("button", { name: "Verify token" }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("Verification failed");
    expect(alert).toHaveTextContent("Setup token is invalid or expired");
    expect(alert).toHaveTextContent("SETUP_TOKEN_INVALID");
    expect(alert).toHaveTextContent("req_01TEST");
  });

  it("explains when the server is unreachable", async () => {
    mockFetch({});
    const user = userEvent.setup();
    await renderAt("/setup");
    await user.type(await screen.findByLabelText("Setup token"), "abc");
    await user.click(screen.getByRole("button", { name: "Verify token" }));
    expect(await screen.findByText(/Cannot reach the server/)).toBeInTheDocument();
  });
});

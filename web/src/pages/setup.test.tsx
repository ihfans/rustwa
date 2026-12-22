import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { jsonResponse, mockFetch } from "@/test/fetch";
import { renderAt } from "@/test/render";

describe("setup page", () => {
  it("requires a token", async () => {
    const user = userEvent.setup();
    await renderAt("/setup");
    await user.click(await screen.findByRole("button", { name: "Verify token" }));
    expect(await screen.findByText("Setup token is required.")).toBeInTheDocument();
  });

  it("POSTs the token to /v1/setup/verify and shows success", async () => {
    const fetchMock = mockFetch({
      "POST /v1/setup/verify": () => jsonResponse({ success: true, data: { valid: true } }),
    });
    const user = userEvent.setup();
    await renderAt("/setup");
    await user.type(await screen.findByLabelText("Setup token"), "  stp_abc123  ");
    await user.click(screen.getByRole("button", { name: "Verify token" }));
    expect(await screen.findByText("Setup token is valid.")).toBeInTheDocument();
    expect(fetchMock.mock.calls[0]?.[1]?.body).toBe(JSON.stringify({ token: "stp_abc123" }));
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

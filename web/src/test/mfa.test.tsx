import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { Me } from "@/lib/auth";
import type { MfaMethod } from "@/lib/mfa-api";
import { fromBase64Url, toBase64Url } from "@/lib/webauthn";
import { parseLimit } from "@/pages/settings-security";
import { mockFetch } from "./fetch";
import { renderAt } from "./render";
import { fail, makeMe, noFactors, ok, setCsrfCookie } from "./session";

const bytes = (...values: number[]) => new Uint8Array(values).buffer;
const sentBody = (init?: RequestInit) => JSON.parse(String(init?.body));
const withMethod = (mfa_method: MfaMethod | null, overrides: Partial<Me> = {}) => {
  const me = makeMe(overrides);
  return { ...me, session: { ...me.session, mfa_method } };
};

function stubPasskeys(credentials: Partial<CredentialsContainer>) {
  vi.stubGlobal("PublicKeyCredential", class {});
  Object.defineProperty(navigator, "credentials", { configurable: true, value: credentials });
}

afterEach(() => {
  Reflect.deleteProperty(navigator, "credentials");
});

describe("base64url", () => {
  it("round-trips bytes without padding", () => {
    const data = bytes(251, 255, 254, 0, 1);
    const text = toBase64Url(data);
    expect(text).toBe("-__-AAE");
    expect([...fromBase64Url(text)]).toEqual([251, 255, 254, 0, 1]);
  });
});

describe("sign-in with a second factor", () => {
  const pending = (methods: MfaMethod[]) =>
    ok({
      mfa_required: true,
      mfa_token: "rwmfa_1",
      methods,
      expires_at: "2027-01-01T00:00:00Z",
    });
  async function passwordStep() {
    const user = userEvent.setup();
    const view = await renderAt("/login?redirect=/webhooks");
    await user.type(await screen.findByLabelText("Email"), "owner@example.com");
    await user.type(screen.getByLabelText("Password"), "correct horse");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    await screen.findByRole("heading", { name: "Confirm it is you" });
    return { user, ...view };
  }

  it("asks for the code, explains a wrong one, then opens the requested page", async () => {
    let answer = () => fail(401, "MFA_INVALID");
    const sent: unknown[] = [];
    mockFetch({
      "GET /v1/auth/me": () => fail(401, "UNAUTHORIZED"),
      "POST /v1/auth/login": () => pending(["totp", "recovery_code"]),
      "POST /v1/auth/login/mfa": (_url, init) => {
        sent.push(sentBody(init));
        return answer();
      },
    });
    const { user, router, queryClient } = await passwordStep();
    expect(queryClient.getQueryData(["auth", "me"])).toBeUndefined();
    await user.type(screen.getByLabelText("Authentication code"), "000000");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText(/That code is wrong/)).toBeInTheDocument();

    answer = () => ok(withMethod("recovery_code"));
    await user.click(screen.getByRole("button", { name: "Use a recovery code" }));
    await user.type(screen.getByLabelText("Recovery code"), "AAAA-BBBB");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/webhooks"));
    expect(sent).toEqual([
      { mfa_token: "rwmfa_1", code: "000000" },
      { mfa_token: "rwmfa_1", recovery_code: "AAAA-BBBB" },
    ]);
  });

  it("starts over when the pending sign-in expired", async () => {
    mockFetch({
      "GET /v1/auth/me": () => fail(401, "UNAUTHORIZED"),
      "POST /v1/auth/login": () => pending(["totp"]),
      "POST /v1/auth/login/mfa": () => fail(401, "MFA_EXPIRED"),
    });
    const { user } = await passwordStep();
    await user.type(screen.getByLabelText("Authentication code"), "123456");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText(/The sign-in took too long/)).toBeInTheDocument();
    expect(screen.getByLabelText("Password")).toHaveValue("");
  });

  it("signs in with a passkey after the prompt was closed once", async () => {
    const get = vi
      .fn()
      .mockRejectedValueOnce(new DOMException("closed", "NotAllowedError"))
      .mockResolvedValueOnce({
        id: "AQI",
        rawId: bytes(1, 2),
        type: "public-key",
        response: {
          authenticatorData: bytes(3),
          clientDataJSON: bytes(4),
          signature: bytes(5),
          userHandle: null,
        },
      });
    stubPasskeys({ get });
    let proof: Record<string, unknown> = {};
    mockFetch({
      "GET /v1/auth/me": () => fail(401, "UNAUTHORIZED"),
      "POST /v1/auth/login": () => pending(["passkey", "recovery_code"]),
      "POST /v1/auth/login/options": () =>
        ok({
          publicKey: { challenge: "CQk", allowCredentials: [{ id: "AQI", type: "public-key" }] },
        }),
      "POST /v1/auth/login/mfa": (_url, init) => {
        proof = sentBody(init);
        return ok(withMethod("passkey"));
      },
    });
    const { user, router } = await passwordStep();
    expect(screen.queryByLabelText("Authentication code")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Use your passkey" }));
    expect(await screen.findByText(/closed or timed out/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Use your passkey" }));
    await waitFor(() => expect(router.state.location.pathname).toBe("/webhooks"));
    const asked = get.mock.calls[1]?.[0].publicKey;
    expect([...asked.challenge]).toEqual([9, 9]);
    expect([...asked.allowCredentials[0].id]).toEqual([1, 2]);
    expect(proof).toMatchObject({
      mfa_token: "rwmfa_1",
      passkey: { rawId: "AQI", response: { signature: "BQ" } },
    });
  });
});

describe("second factors in settings", () => {
  const passkey = {
    id: "psk_1",
    name: "Work laptop",
    created_at: "2026-12-01T00:00:00Z",
    last_used_at: null,
  };

  it("turns on an authenticator app and shows the recovery codes once", async () => {
    setCsrfCookie("c");
    let status = noFactors;
    mockFetch({
      "GET /v1/auth/me": () => ok(withMethod("totp")),
      "GET /v1/auth/sessions": () => ok([]),
      "GET /v1/auth/mfa": () => ok(status),
      "POST /v1/auth/totp": () =>
        ok({ secret: "JBSWY3DP", otpauth_url: "otpauth://totp/RustWa:o?secret=JBSWY3DP" }),
      "POST /v1/auth/totp/confirm": () => {
        status = {
          ...noFactors,
          totp_enabled: true,
          recovery_codes_left: 2,
          methods: ["totp", "recovery_code"],
        };
        return ok({ recovery_codes: ["AAAA-1111", "BBBB-2222"] });
      },
    });
    const user = userEvent.setup();
    await renderAt("/settings", { me: makeMe() });
    await user.click(await screen.findByRole("button", { name: "Set up an authenticator app" }));
    expect(await screen.findByRole("img", { name: /QR code/ })).toBeInTheDocument();
    expect(screen.getByText("JBSWY3DP")).toBeInTheDocument();
    await user.type(screen.getByLabelText("Authentication code"), "123456");
    await user.click(screen.getByRole("button", { name: "Turn on" }));
    const dialog = await screen.findByRole("dialog", { name: "Save your recovery codes" });
    expect(within(dialog).getByText("BBBB-2222")).toBeInTheDocument();
    await user.click(within(dialog).getByRole("button", { name: "I have saved the codes" }));
    expect(screen.queryByText("BBBB-2222")).not.toBeInTheDocument();
    expect(screen.queryByText("JBSWY3DP")).not.toBeInTheDocument();
    expect(await screen.findByText(/2 unused codes left/)).toBeInTheDocument();
  });

  it("confirms with password and code before removing a passkey", async () => {
    setCsrfCookie("c");
    let confirmed: unknown = null;
    let passkeys = [passkey];
    mockFetch({
      "GET /v1/auth/me": () => ok(withMethod("totp")),
      "GET /v1/auth/sessions": () => ok([]),
      "GET /v1/auth/mfa": () =>
        ok({ ...noFactors, passkeys, totp_enabled: true, methods: ["totp", "recovery_code"] }),
      "POST /v1/auth/step-up": (_url, init) => {
        confirmed = sentBody(init);
        return ok({});
      },
      "DELETE /v1/auth/passkeys/psk_1": () => {
        if (!confirmed) return fail(403, "STEP_UP_REQUIRED");
        passkeys = [];
        return ok({});
      },
    });
    const user = userEvent.setup();
    await renderAt("/settings", { me: withMethod("totp") });
    await user.click(await screen.findByRole("button", { name: "Remove Work laptop" }));
    await user.click(within(screen.getByRole("dialog")).getByRole("button", { name: "Remove" }));
    const prompt = within(await screen.findByRole("dialog", { name: "Confirm it is you" }));
    await user.type(await prompt.findByLabelText("Your password"), "correct horse");
    await user.type(prompt.getByLabelText("Authentication code"), "123456");
    await user.click(prompt.getByRole("button", { name: "Confirm" }));
    await waitFor(() => expect(screen.queryByText("Work laptop")).not.toBeInTheDocument());
    expect(confirmed).toEqual({ password: "correct horse", code: "123456" });
  });

  it("says why passkeys are unavailable", async () => {
    mockFetch({
      "GET /v1/auth/sessions": () => ok([]),
      "GET /v1/auth/mfa": () => ok({ ...noFactors, passkey_available: false }),
    });
    await renderAt("/settings", { me: makeMe() });
    expect(await screen.findByText(/Passkeys need this instance/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Add a passkey" })).not.toBeInTheDocument();
  });
});

describe("access rules", () => {
  it("keeps the admin panel closed without a passkey", async () => {
    await renderAt("/admin/tenants", {
      me: withMethod(null, { platform_roles: ["platform_owner"] }),
    });
    expect(await screen.findByRole("heading", { name: "Passkey needed" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open settings" })).toHaveAttribute(
      "href",
      "/settings",
    );
    expect(screen.queryByRole("navigation", { name: "Admin navigation" })).toBeNull();
  });

  it("points to settings when the workspace requires a second factor", async () => {
    const tenant = {
      id: "ten_1",
      name: "Acme",
      slug: "acme",
      status: "active",
      role: "viewer",
      require_2fa: true,
    };
    const first = await renderAt("/webhooks", { me: makeMe({ tenant }) });
    expect(await screen.findByText(/requires two-step sign-in/)).toBeInTheDocument();
    first.unmount();
    await renderAt("/webhooks", { me: withMethod("totp", { tenant }) });
    await screen.findByRole("heading", { name: "Webhooks" });
    expect(screen.queryByText(/requires two-step sign-in/)).not.toBeInTheDocument();
  });
});

describe("workspace security", () => {
  const settings = {
    require_2fa: false,
    idle_timeout_minutes: null,
    max_session_hours: 24,
    ip_allowlist: [],
  };

  it("parses limits", () => {
    expect(parseLimit(" ", 5, 10)).toBeNull();
    expect(parseLimit("5", 5, 10)).toBe(5);
    for (const text of ["4", "11", "5.5", "-5", "x"]) {
      expect(parseLimit(text, 5, 10)).toBeUndefined();
    }
  });

  it("validates, saves, and explains a refused lockout", async () => {
    setCsrfCookie("c");
    const sent: unknown[] = [];
    let answer = () => fail(409, "CONFLICT", { reason: "own_second_factor_missing" });
    mockFetch({
      "GET /v1/auth/me": () => ok(makeMe({ permissions: ["security.manage"] })),
      "GET /v1/auth/sessions": () => ok([]),
      "GET /v1/auth/mfa": () => ok(noFactors),
      "GET /v1/security/settings": () => ok(settings),
      "PATCH /v1/security/settings": (_url, init) => {
        sent.push(sentBody(init));
        return answer();
      },
    });
    const user = userEvent.setup();
    await renderAt("/settings", { me: makeMe({ permissions: ["security.manage"] }) });
    const idle = await screen.findByLabelText("Sign out after inactivity (minutes)");
    await user.click(screen.getByRole("checkbox", { name: /Require two-step sign-in/ }));
    await user.type(idle, "2");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText(/whole number from 5 to 10080/)).toBeInTheDocument();
    expect(sent).toHaveLength(0);
    await user.type(idle, "0");
    await user.type(screen.getByLabelText("Allowed networks"), "10.0.0.0/8, 203.0.113.7");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText(/for yourself before requiring it/)).toBeInTheDocument();
    answer = () => ok({ ...settings, require_2fa: true });
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText("Security settings saved.")).toBeInTheDocument();
    expect(sent[1]).toEqual({
      require_2fa: true,
      idle_timeout_minutes: 20,
      max_session_hours: 24,
      ip_allowlist: ["10.0.0.0/8", "203.0.113.7"],
    });
  });

  it("is hidden without the permission", async () => {
    mockFetch({
      "GET /v1/auth/sessions": () => ok([]),
      "GET /v1/auth/mfa": () => ok(noFactors),
    });
    await renderAt("/settings", { me: makeMe({ permissions: [] }) });
    await screen.findByRole("heading", { name: "Two-step sign-in" });
    expect(screen.queryByText("Security of Acme")).not.toBeInTheDocument();
  });
});

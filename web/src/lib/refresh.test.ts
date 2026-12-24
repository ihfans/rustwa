import { describe, expect, it, vi } from "vitest";
import { mockFetch } from "@/test/fetch";
import { fail, ok, sentHeader, setCsrfCookie } from "@/test/session";
import { type ApiError, apiRequest, onSessionLost } from "./api";
import { csrfToken } from "./cookies";
import { noteInteraction } from "./presence";
import { markSessionRenewed } from "./refresh";

const count = (fetchMock: ReturnType<typeof mockFetch>, url: string) =>
  fetchMock.mock.calls.filter(([input]) => input === url).length;

function watchSessionLost() {
  const listener = vi.fn();
  const stop = onSessionLost(listener);
  return { listener, stop };
}

describe("CSRF header", () => {
  it("is sent on unsafe requests only", async () => {
    setCsrfCookie("token%2B1");
    const fetchMock = mockFetch({
      "GET /v1/x": () => ok(null),
      "POST /v1/x": () => ok(null),
      "PATCH /v1/x": () => ok(null),
      "DELETE /v1/x": () => ok(null),
    });
    for (const method of ["GET", "POST", "PATCH", "DELETE"] as const) {
      await apiRequest("/v1/x", { method });
    }
    const sent = fetchMock.mock.calls.map(([, init]) => sentHeader(init, "X-CSRF-Token"));
    expect(sent).toEqual([undefined, "token+1", "token+1", "token+1"]);
  });
});

describe("background requests", () => {
  it("are marked once nobody has used the page for a minute", async () => {
    const fetchMock = mockFetch({ "GET /v1/x": () => ok(null) });
    const now = vi.spyOn(Date, "now");
    const start = Date.now();
    noteInteraction();
    await apiRequest("/v1/x");
    now.mockReturnValue(start + 120_000);
    await apiRequest("/v1/x");
    window.dispatchEvent(new Event("keydown"));
    await apiRequest("/v1/x");
    const sent = fetchMock.mock.calls.map(([, init]) => sentHeader(init, "X-RustWa-Background"));
    expect(sent).toEqual([undefined, "1", undefined]);
    now.mockRestore();
    noteInteraction();
  });
});

describe("session refresh", () => {
  it("refreshes once for parallel requests, then retries each with the new CSRF token", async () => {
    setCsrfCookie("old");
    let fresh = false;
    const guarded = () => (fresh ? ok("data") : fail(401, "SESSION_EXPIRED"));
    const fetchMock = mockFetch({
      "GET /v1/a": guarded,
      "GET /v1/b": guarded,
      "POST /v1/c": guarded,
      "POST /v1/auth/refresh": async () => {
        await new Promise((resolve) => setTimeout(resolve, 20));
        fresh = true;
        setCsrfCookie("new");
        return ok({});
      },
    });
    const results = await Promise.all([
      apiRequest("/v1/a"),
      apiRequest("/v1/b"),
      apiRequest("/v1/c", { method: "POST" }),
    ]);
    expect(results.map((r) => r.data)).toEqual(["data", "data", "data"]);
    expect(count(fetchMock, "/v1/auth/refresh")).toBe(1);
    const refresh = fetchMock.mock.calls.find(([url]) => url === "/v1/auth/refresh");
    expect(sentHeader(refresh?.[1], "X-CSRF-Token")).toBe("old");
    const posts = fetchMock.mock.calls.filter(([url]) => url === "/v1/c");
    expect(posts.map(([, init]) => sentHeader(init, "X-CSRF-Token"))).toEqual(["old", "new"]);
  });

  it("does not refresh again when a slow request fails after a completed refresh", async () => {
    setCsrfCookie("c");
    let calls = 0;
    const fetchMock = mockFetch({
      "GET /v1/slow": () => {
        calls += 1;
        // Another request or tab renewed the session while this one was in flight.
        if (calls === 1) markSessionRenewed();
        return calls === 1 ? fail(401, "SESSION_EXPIRED") : ok("late");
      },
    });
    expect((await apiRequest("/v1/slow")).data).toBe("late");
    expect(count(fetchMock, "/v1/auth/refresh")).toBe(0);
  });

  it("does not loop when the session is still expired after a refresh", async () => {
    setCsrfCookie("c");
    const { listener, stop } = watchSessionLost();
    const fetchMock = mockFetch({
      "GET /v1/x": () => fail(401, "SESSION_EXPIRED"),
      "POST /v1/auth/refresh": () => ok({}),
    });
    const error = (await apiRequest("/v1/x").catch((e: unknown) => e)) as ApiError;
    stop();
    expect(error.code).toBe("SESSION_EXPIRED");
    expect(count(fetchMock, "/v1/x")).toBe(2);
    expect(count(fetchMock, "/v1/auth/refresh")).toBe(1);
    expect(listener).toHaveBeenCalledTimes(1);
  });

  it("gives up once when the refresh is rejected and forgets the dead session", async () => {
    setCsrfCookie("c");
    const { listener, stop } = watchSessionLost();
    const fetchMock = mockFetch({
      "GET /v1/x": () => fail(401, "UNAUTHORIZED"),
      "POST /v1/auth/refresh": () => fail(401, "SESSION_EXPIRED"),
    });
    await expect(apiRequest("/v1/x")).rejects.toMatchObject({ code: "UNAUTHORIZED" });
    expect(csrfToken()).toBeNull();
    // Without a session cookie, a later 401 no longer triggers a refresh.
    await expect(apiRequest("/v1/x")).rejects.toMatchObject({ code: "UNAUTHORIZED" });
    stop();
    expect(count(fetchMock, "/v1/auth/refresh")).toBe(1);
    expect(count(fetchMock, "/v1/x")).toBe(2);
    expect(listener).toHaveBeenCalledTimes(2);
  });

  it("keeps the session when the refresh fails for another reason", async () => {
    setCsrfCookie("c");
    const { listener, stop } = watchSessionLost();
    mockFetch({
      "GET /v1/x": () => fail(401, "SESSION_EXPIRED"),
      "POST /v1/auth/refresh": () => fail(503, "SERVICE_UNAVAILABLE"),
    });
    await expect(apiRequest("/v1/x")).rejects.toMatchObject({ code: "SERVICE_UNAVAILABLE" });
    stop();
    expect(listener).not.toHaveBeenCalled();
    expect(csrfToken()).toBe("c");
  });

  it("holds a Web Lock while refreshing, where available", async () => {
    setCsrfCookie("c");
    const request = vi.fn((_name: string, task: () => Promise<void>) => task());
    vi.stubGlobal("navigator", { ...navigator, locks: { request } });
    let fresh = false;
    mockFetch({
      "GET /v1/x": () => (fresh ? ok(1) : fail(401, "SESSION_EXPIRED")),
      "POST /v1/auth/refresh": () => {
        fresh = true;
        return ok({});
      },
    });
    await apiRequest("/v1/x");
    expect(request).toHaveBeenCalledTimes(1);
  });

  it("without Web Locks, waits for another tab's refresh instead of reusing the token", async () => {
    setCsrfCookie("c");
    const leaseKey = "rustwa.auth.refresh_lease";
    window.localStorage.setItem(
      leaseKey,
      JSON.stringify({ id: "other-tab", until: Date.now() + 5_000 }),
    );
    let fresh = false;
    const fetchMock = mockFetch({
      "GET /v1/x": () => (fresh ? ok("shared") : fail(401, "SESSION_EXPIRED")),
    });
    setTimeout(() => {
      fresh = true;
      window.localStorage.setItem("rustwa.auth.refreshed", "by-other-tab");
      window.localStorage.removeItem(leaseKey);
    }, 60);
    expect((await apiRequest("/v1/x")).data).toBe("shared");
    expect(count(fetchMock, "/v1/auth/refresh")).toBe(0);
  });
});

import { afterEach, describe, expect, it, vi } from "vitest";
import i18n from "@/i18n";
import { jsonResponse, mockFetch } from "@/test/fetch";
import { ApiError, apiRequest } from "./api";

afterEach(async () => {
  await i18n.changeLanguage("en");
});

describe("apiRequest", () => {
  it("unwraps a success envelope", async () => {
    mockFetch({
      "GET /v1/x": () => jsonResponse({ success: true, data: { a: 1 }, meta: { m: 2 } }),
    });
    const res = await apiRequest<{ a: number }>("/v1/x");
    expect(res.data).toEqual({ a: 1 });
    expect(res.meta).toEqual({ m: 2 });
  });

  it("throws ApiError with code/message/request_id from an error envelope", async () => {
    mockFetch({
      "GET /v1/x": () =>
        jsonResponse(
          {
            success: false,
            error: { code: "NOT_FOUND", message: "Nope", details: { f: 1 }, request_id: "req_1" },
          },
          404,
        ),
    });
    const err = await apiRequest("/v1/x").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    const apiErr = err as ApiError;
    expect(apiErr.code).toBe("NOT_FOUND");
    expect(apiErr.message).toBe("Nope");
    expect(apiErr.status).toBe(404);
    expect(apiErr.requestId).toBe("req_1");
    expect(apiErr.details).toEqual({ f: 1 });
  });

  it("maps fetch failures to NETWORK_ERROR", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        throw new TypeError("Failed to fetch");
      }),
    );
    const err = (await apiRequest("/v1/x").catch((e: unknown) => e)) as ApiError;
    expect(err.code).toBe("NETWORK_ERROR");
    expect(err.isNetworkError).toBe(true);
    expect(err.status).toBe(0);
  });

  it("rejects non-JSON bodies", async () => {
    mockFetch({ "GET /v1/x": () => new Response("<html>", { status: 200 }) });
    const err = (await apiRequest("/v1/x").catch((e: unknown) => e)) as ApiError;
    expect(err.code).toBe("INVALID_RESPONSE");
  });

  it("maps non-envelope HTTP errors to HTTP_<status>", async () => {
    mockFetch({ "GET /v1/x": () => new Response("", { status: 502 }) });
    const err = (await apiRequest("/v1/x").catch((e: unknown) => e)) as ApiError;
    expect(err.code).toBe("HTTP_502");
  });

  it("sends Accept-Language for the active language and JSON bodies", async () => {
    await i18n.changeLanguage("id");
    const fetchMock = mockFetch({
      "POST /v1/y": () => jsonResponse({ success: true, data: null }),
    });
    await apiRequest("/v1/y", { method: "POST", body: { token: "t" } });
    const init = fetchMock.mock.calls[0]?.[1];
    const headers = init?.headers as Record<string, string>;
    expect(headers["Accept-Language"]).toBe("id");
    expect(headers["Content-Type"]).toBe("application/json");
    expect(init?.body).toBe(JSON.stringify({ token: "t" }));
  });
});

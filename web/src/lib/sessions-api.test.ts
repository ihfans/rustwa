import { describe, expect, it } from "vitest";
import { ApiError } from "./api";
import { pollDelay } from "./sessions-api";

const failed = (status: number, retryAfterSeconds?: number) =>
  new ApiError({ code: "X", message: "x", status, retryAfterSeconds });

describe("pollDelay", () => {
  it.each([
    [null, 5_000, 5_000],
    [null, false, false],
    [failed(503), 5_000, 5_000],
    [failed(429, 30), 5_000, 30_000],
    [failed(429, 1), 5_000, 5_000],
    [failed(429, 30), false, false],
    [failed(404), 5_000, false],
  ] as const)("after %o every %o ms: %o", (error, interval, expected) => {
    expect(pollDelay(error, interval)).toBe(expected);
  });
});

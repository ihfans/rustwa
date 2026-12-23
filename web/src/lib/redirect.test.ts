import { describe, expect, it } from "vitest";
import { loginSearchFor, safeRedirectPath, validateLoginSearch } from "./redirect";

describe("safeRedirectPath", () => {
  it.each(["/", "/users", "/audit?x=1#top", "/admin/tenants"])("accepts %s", (path) => {
    expect(safeRedirectPath(path)).toBe(path);
  });

  it.each([
    "https://evil.example",
    "//evil.example",
    "///evil.example",
    "/\\evil.example",
    "\\\\evil.example",
    "/.//evil.example",
    "/x/..//evil.example",
    "/\t/evil.example",
    "\n//evil.example",
    "javascript:alert(1)",
    "users",
    "",
    "/login",
    "/login?redirect=/login",
    "/setup",
    undefined,
    null,
    42,
    ["/users"],
  ])("rejects %j", (value) => {
    expect(safeRedirectPath(value)).toBeNull();
  });

  it("drops an unsafe redirect from the login URL", () => {
    expect(validateLoginSearch({ redirect: "//evil.example", reason: "x" })).toEqual({});
    expect(loginSearchFor("/users?a=b", "expired")).toEqual({
      redirect: "/users?a=b",
      reason: "expired",
    });
    expect(loginSearchFor("/")).toEqual({});
  });
});

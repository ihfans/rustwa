import { describe, expect, it } from "vitest";
import en from "./locales/en.json";
import id from "./locales/id.json";

function keys(obj: unknown, prefix = ""): string[] {
  if (typeof obj !== "object" || obj === null) return [prefix];
  return Object.entries(obj).flatMap(([k, v]) => keys(v, prefix ? `${prefix}.${k}` : k));
}

describe("translations", () => {
  it("en and id have exactly the same keys", () => {
    expect(keys(id).sort()).toEqual(keys(en).sort());
  });

  it("has no empty strings", () => {
    for (const dict of [en, id]) {
      const walk = (o: unknown): void => {
        if (typeof o === "string") expect(o.trim().length).toBeGreaterThan(0);
        else if (o && typeof o === "object") Object.values(o).forEach(walk);
      };
      walk(dict);
    }
  });
});

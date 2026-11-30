// @vitest-environment jsdom
import { describe, expect, it } from "vitest";
import { AliasZeroClient, AliasZeroError } from "../src/index.js";
import { SECRET } from "./helpers.js";

describe("in a browser", () => {
  it("the server client refuses to run, so the secret never ships to a page", () => {
    expect(typeof window).toBe("object");
    expect(() => new AliasZeroClient({ endpoint: "http://x/inbound", secret: SECRET })).toThrow(AliasZeroError);
  });
});

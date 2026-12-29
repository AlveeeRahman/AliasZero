import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { AliasZeroClient, AliasZeroValidationError, normalizeContact, startAddress, validateContact, verifySignature } from "../src/index.js";
import { SECRET, fakeFetch, repoRoot, vector } from "./helpers.js";

// The cases every client answers the same (internal/server/testdata/client-vectors.json).
const v = JSON.parse(readFileSync(resolve(repoRoot, "internal/server/testdata/client-vectors.json"), "utf8"));

describe("shared client vectors", () => {
  it("start addresses", () => {
    for (const c of v.start) expect([c.customer, c.as, startAddress(v.prefix, v.support_domain, c.customer, c.as)]).toEqual([c.customer, c.as, c.want]);
    for (const c of v.case) expect(startAddress(c.prefix, c.support_domain, c.customer)).toBe(c.want);
  });
  it("email addresses", () => {
    for (const c of v.email) {
      const e = validateContact(normalizeContact({ name: "n", email: c.email, message: "m" }));
      expect([c.email, !e.email]).toEqual([c.email, c.valid]);
    }
  });
  it("the sender's own domain", async () => {
    const client = new AliasZeroClient({ endpoint: "https://relay.example/inbound", secret: SECRET, supportAddress: v.support, fetch: fakeFetch(200, { status: "forwarded" }) });
    for (const c of v.own) {
      const err = await client.submitContact({ name: "n", email: c.email, message: "m" }).then(() => null, (e: unknown) => e);
      const own = err instanceof AliasZeroValidationError && err.errors.email === "Please enter your own email address.";
      expect([c.email, own]).toEqual([c.email, c.own]);
    }
  });
  it("signatures", async () => {
    for (const c of v.verify) {
      const got = await verifySignature(vector.secret, { timestamp: c.ts, from: vector.from, to: vector.to, signature: c.signature }, vector.body, { now: () => v.now * 1000 });
      expect([c.name, got]).toEqual([c.name, c.want]);
    }
  });
});

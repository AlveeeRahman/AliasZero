import { describe, expect, it } from "vitest";
import {
  AliasZeroAuthError,
  AliasZeroBadRequest,
  AliasZeroClient,
  AliasZeroError,
  AliasZeroRejected,
  AliasZeroTemporaryError,
  AliasZeroValidationError,
  plainHttpWarning,
  verifySignature,
} from "../src/index.js";
import { SECRET, fakeFetch } from "./helpers.js";

const endpoint = "http://127.0.0.1:1/inbound";

describe("AliasZeroClient", () => {
  it("signs what it sends so the server would accept it", async () => {
    const seen: Request[] = [];
    const c = new AliasZeroClient({ endpoint, secret: SECRET, fetch: fakeFetch(200, { status: "forwarded" }, seen) });
    const raw = "From: a@b.example\r\nSubject: s\r\n\r\nbody\r\n";
    expect(await c.send(raw, { to: "support@example.com", from: "a@b.example" })).toEqual({ status: "forwarded" });
    const req = seen[0]!;
    expect(req.headers.get("content-type")).toBe("message/rfc822");
    const ok = await verifySignature(
      SECRET,
      {
        timestamp: req.headers.get("x-aliaszero-timestamp")!,
        from: req.headers.get("x-aliaszero-from")!,
        to: req.headers.get("x-aliaszero-to")!,
        signature: req.headers.get("x-aliaszero-signature")!,
      },
      new Uint8Array(await req.arrayBuffer()),
    );
    expect(ok).toBe(true);
  });

  it.each([
    [422, { reject: "unknown recipient" }, AliasZeroRejected],
    [413, { reject: "message too large" }, AliasZeroRejected],
    [401, { error: "bad signature" }, AliasZeroAuthError],
    [400, { error: "missing headers" }, AliasZeroBadRequest],
    [502, { error: "temporary failure" }, AliasZeroTemporaryError],
    [503, "<html>busy</html>", AliasZeroTemporaryError],
    [200, { status: "something-new" }, AliasZeroTemporaryError],
  ])("maps HTTP %i to the right error", async (code, body, cls) => {
    const c = new AliasZeroClient({ endpoint, secret: SECRET, fetch: fakeFetch(code, body) });
    const err = await c.send("x", { to: "support@example.com" }).catch((e) => e);
    expect(err).toBeInstanceOf(cls);
    expect(err.httpStatus).toBe(code);
  });

  it("turns a network failure into a temporary error", async () => {
    const c = new AliasZeroClient({
      endpoint,
      secret: SECRET,
      fetch: (async () => {
        throw new TypeError("fetch failed");
      }) as typeof fetch,
    });
    await expect(c.send("x", { to: "support@example.com" })).rejects.toBeInstanceOf(AliasZeroTemporaryError);
  });

  it("refuses a short secret and a missing endpoint", () => {
    expect(() => new AliasZeroClient({ endpoint, secret: "short" })).toThrow(AliasZeroError);
    expect(() => new AliasZeroClient({ endpoint: "", secret: SECRET })).toThrow(AliasZeroError);
  });

  it("validates contact input before sending anything", async () => {
    const seen: Request[] = [];
    const c = new AliasZeroClient({ endpoint, secret: SECRET, supportAddress: "support@example.com", fetch: fakeFetch(200, { status: "forwarded" }, seen) });
    const err = await c.submitContact({ name: "", email: "x", message: "" }).catch((e) => e);
    expect(err).toBeInstanceOf(AliasZeroValidationError);
    expect(Object.keys(err.errors).sort()).toEqual(["email", "message", "name"]);
    expect(seen).toHaveLength(0);
  });

  it("ignores a filled honeypot without sending", async () => {
    const seen: Request[] = [];
    const c = new AliasZeroClient({ endpoint, secret: SECRET, supportAddress: "support@example.com", fetch: fakeFetch(200, { status: "forwarded" }, seen) });
    expect(await c.submitContact({ name: "Bot", email: "b@x.example", message: "spam", website: "http://spam.example" })).toEqual({ status: "ignored" });
    expect(seen).toHaveLength(0);
  });

  it("derives the health URL from the endpoint", async () => {
    const seen: Request[] = [];
    const f = (async (i: RequestInfo | URL, init?: RequestInit) => {
      seen.push(new Request(i, init));
      return new Response("ok\n");
    }) as typeof fetch;
    const c = new AliasZeroClient({ endpoint, secret: SECRET, fetch: f });
    expect(await c.health()).toBe(true);
    expect(seen[0]!.url).toBe("http://127.0.0.1:1/healthz");
  });
});

describe("plain http", () => {
  it("warns for another host and stays quiet for this machine", () => {
    expect(plainHttpWarning("http://127.0.0.1:8090/inbound")).toBe("");
    expect(plainHttpWarning("http://[::1]:8090/inbound")).toBe("");
    expect(plainHttpWarning("https://relay.example/inbound")).toBe("");
    expect(plainHttpWarning("http://relay.example/inbound")).toMatch(/plain http/);
  });

  it("refuses a contact from the support domain itself", async () => {
    const c = new AliasZeroClient({ endpoint, secret: SECRET, supportAddress: "support@example.com", fetch: fakeFetch(200, { status: "forwarded" }) });
    for (const email of ["support@example.com", "anyone@EXAMPLE.COM", "x@example.com."]) {
      const err = await c.submitContact({ name: "Eve", email, message: "m" }).catch((e: unknown) => e);
      expect(err).toBeInstanceOf(AliasZeroValidationError);
      expect((err as AliasZeroValidationError).errors.email).toBe("Please enter your own email address.");
    }
  });

  it("verifySignature returns false on odd input", async () => {
    const h = { from: "a@x.test", to: "s@x.test" };
    for (const timestamp of ["²", "1800000000\n", "+1800000000", "１８００"]) {
      expect(await verifySignature("k".repeat(32), { ...h, timestamp, signature: "0".repeat(64) }, "x", { now: () => 1_800_000_000_000 })).toBe(false);
    }
    expect(await verifySignature("k".repeat(32), { ...h, timestamp: "1800000000", signature: "é".repeat(64) }, "x", { now: () => 1_800_000_000_000 })).toBe(false);
  });
});

// @vitest-environment jsdom
import { describe, expect, it } from "vitest";
import { submitContact } from "../src/browser.js";
import { fakeFetch } from "./helpers.js";

describe("submitContact (browser)", () => {
  it("checks the input before posting", async () => {
    const seen: Request[] = [];
    const r = await submitContact("/api/contact", { name: "", email: "bad", message: "" }, { fetch: fakeFetch(200, {}, seen) });
    expect(r.ok).toBe(false);
    expect(r.ok === false && Object.keys(r.errors ?? {}).sort()).toEqual(["email", "message", "name"]);
    expect(seen).toHaveLength(0);
  });

  it("posts clean JSON and returns the backend's answer", async () => {
    const seen: Request[] = [];
    const r = await submitContact(
      "http://localhost/api/contact",
      { name: " Jane ", email: "jane@customer.example", message: "hi" },
      { fetch: fakeFetch(200, { ok: true, status: "forwarded" }, seen) },
    );
    expect(r).toEqual({ ok: true, status: "forwarded" });
    expect(await seen[0]!.json()).toMatchObject({ name: "Jane", email: "jane@customer.example", message: "hi" });
    expect(seen[0]!.headers.get("content-type")).toBe("application/json");
  });

  it("reports a network failure and an odd answer as errors", async () => {
    const down = (async () => {
      throw new TypeError("offline");
    }) as typeof fetch;
    const ok = { name: "a", email: "a@b.co", message: "m" };
    expect((await submitContact("/api/contact", ok, { fetch: down })).ok).toBe(false);
    expect(await submitContact("http://localhost/api/contact", ok, { fetch: fakeFetch(500, "<html>") })).toEqual({
      ok: false,
      error: "Unexpected answer from the server (HTTP 500).",
    });
  });
});

import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { describe, expect, it } from "vitest";
import { AliasZeroClient, AliasZeroRejected, createContactHandler } from "../src/index.js";
import { createNodeContactHandler } from "../src/node.js";
import { SECRET, fakeFetch } from "./helpers.js";

function client(code = 200, body: unknown = { status: "forwarded" }, seen: Request[] = []) {
  return new AliasZeroClient({
    endpoint: "http://127.0.0.1:1/inbound",
    secret: SECRET,
    supportAddress: "support@example.com",
    fetch: fakeFetch(code, body, seen),
  });
}

const form = { name: "Jane", email: "jane@customer.example", message: "hello" };

describe("createContactHandler (Fetch API)", () => {
  it("sends a JSON form", async () => {
    const h = createContactHandler({ client: client() });
    const res = await h(new Request("http://site.example/api/contact", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(form) }));
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true, status: "forwarded" });
  });

  it("sends a URL-encoded form", async () => {
    const h = createContactHandler({ client: client() });
    const res = await h(
      new Request("http://site.example/api/contact", {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams(form).toString(),
      }),
    );
    expect(res.status).toBe(200);
  });

  it("answers 400 with field errors, 405 for GET, 415 for other types", async () => {
    const h = createContactHandler({ client: client() });
    const bad = await h(new Request("http://s.example/c", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" }));
    expect(bad.status).toBe(400);
    expect(Object.keys((await bad.json()).errors).sort()).toEqual(["email", "message", "name"]);
    expect((await h(new Request("http://s.example/c"))).status).toBe(405);
    expect((await h(new Request("http://s.example/c", { method: "POST", headers: { "Content-Type": "text/plain" }, body: "x" }))).status).toBe(415);
    expect((await h(new Request("http://s.example/c", { method: "POST", headers: { "Content-Type": "application/json" }, body: "[1]" }))).status).toBe(400);
  });

  it("hides server-side failures from the visitor", async () => {
    const h = createContactHandler({ client: client(401, { error: "bad signature" }) });
    const res = await h(new Request("http://s.example/c", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(form) }));
    expect(res.status).toBe(502);
    expect(JSON.stringify(await res.json())).not.toContain("signature");
  });

  it("answers a relay refusal with 422 and keeps the reason out of the answer", async () => {
    const logged: unknown[] = [];
    const h = createContactHandler({ client: client(422, { reject: "private.example refused the message over Line: 550 5.1.1 owner@private.example unknown" }), onResult: (_r, _req, err) => logged.push(err) });
    const res = await h(new Request("http://s.example/c", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(form) }));
    expect(res.status).toBe(422);
    const text = await res.text();
    expect(JSON.parse(text)).toEqual({ ok: false, error: "Your message was refused and was not sent. Please contact us another way." });
    expect(text).not.toContain("private.example");
    expect(logged[0]).toBeInstanceOf(AliasZeroRejected);
    expect((logged[0] as Error).message).toContain("private.example");
  });

  it("enforces allowed origins and answers preflight", async () => {
    const h = createContactHandler({ client: client(), allowedOrigins: ["https://app.example"] });
    const post = (origin: string) =>
      h(new Request("http://api.example/c", { method: "POST", headers: { Origin: origin, "Content-Type": "application/json" }, body: JSON.stringify(form) }));
    expect((await post("https://evil.example")).status).toBe(403);
    const good = await post("https://app.example");
    expect(good.status).toBe(200);
    expect(good.headers.get("access-control-allow-origin")).toBe("https://app.example");
    const pre = await h(new Request("http://api.example/c", { method: "OPTIONS", headers: { Origin: "https://app.example" } }));
    expect(pre.status).toBe(204);
    expect((await post("http://api.example")).status).toBe(200);
  });

  it("refuses an oversized body", async () => {
    const h = createContactHandler({ client: client(), maxBodyBytes: 100 });
    const res = await h(new Request("http://s.example/c", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ...form, message: "x".repeat(500) }) }));
    expect(res.status).toBe(413);
  });
});

describe("createNodeContactHandler (node:http and Express)", () => {
  async function serve(handler: Parameters<typeof createServer>[1]) {
    const srv = createServer(handler);
    await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
    const url = `http://127.0.0.1:${(srv.address() as AddressInfo).port}/api/contact`;
    return { url, close: () => new Promise<void>((r) => srv.close(() => r())) };
  }

  it("works on plain node:http", async () => {
    const seen: Request[] = [];
    const h = createNodeContactHandler({ client: client(200, { status: "forwarded" }, seen) });
    const s = await serve((req, res) => void h(req, res));
    try {
      const res = await fetch(s.url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(form) });
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ ok: true, status: "forwarded" });
      expect(seen).toHaveLength(1);
    } finally {
      await s.close();
    }
  });

  it("accepts a body an Express parser already read", async () => {
    const h = createNodeContactHandler({ client: client() });
    const s = await serve((req, res) => {
      // What express.urlencoded() leaves behind: the stream is drained and req.body is an object.
      let text = "";
      req.on("data", (c) => (text += c));
      req.on("end", () => {
        (req as typeof req & { body: unknown }).body = Object.fromEntries(new URLSearchParams(text));
        void h(req, res);
      });
    });
    try {
      const res = await fetch(s.url, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams(form) });
      expect(res.status).toBe(200);
    } finally {
      await s.close();
    }
  });
});

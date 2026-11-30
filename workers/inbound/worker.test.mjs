// Run: node --test workers/inbound/worker.test.mjs
// Checks that the Worker signs exactly like the Go server (see
// internal/server/testdata/signature.txt, written by the Go test).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import worker, { sign, isReplyAddress, configProblem, fallbackAllowed } from "./worker.js";

const vector = JSON.parse(readFileSync(new URL("../../internal/server/testdata/signature.json", import.meta.url)));

test("signature matches the Go server", async () => {
  const sig = await sign(vector.secret, vector.ts, vector.from, vector.to, new TextEncoder().encode(vector.body));
  assert.equal(sig, vector.signature);
});

test("reply addresses are told apart from support addresses", () => {
  assert.equal(isReplyAddress("Reply+abc@buildforpeople.dev", "reply+"), true);
  assert.equal(isReplyAddress("support@buildforpeople.dev", "reply+"), false);
});

function fakeMessage(to) {
  const m = {
    from: "jane@customer.example",
    to,
    raw: new Blob(["From: jane@customer.example\r\n\r\nhi"]).stream(),
    rejected: null,
    forwardedTo: null,
    forwardHeaders: null,
    setReject(r) { m.rejected = r; },
    async forward(addr, headers) { m.forwardedTo = addr; m.forwardHeaders = headers || null; },
  };
  return m;
}

const env = { ALIASZERO_URL: "https://relay.test/inbound", ALIASZERO_SECRET: "s".repeat(32), FALLBACK_TO: "owner@proton.example" };

test("a refusal from the server becomes an SMTP rejection", async () => {
  globalThis.fetch = async () => new Response(JSON.stringify({ reject: "unknown recipient" }), { status: 422 });
  const m = fakeMessage("support@buildforpeople.dev");
  await worker.email(m, env);
  assert.equal(m.rejected, "unknown recipient");
});

test("customer mail falls back to the owner when the server is down", async () => {
  globalThis.fetch = async () => { throw new Error("connection refused"); };
  const m = fakeMessage("support@buildforpeople.dev");
  await worker.email(m, env);
  assert.equal(m.forwardedTo, "owner@proton.example");
});

test("an owner reply is deferred, not lost, when the server is down", async () => {
  globalThis.fetch = async () => new Response("", { status: 502 });
  const m = fakeMessage("reply+abcdefghijklmnopqrst@buildforpeople.dev");
  await worker.email(m, env);
  assert.equal(m.forwardedTo, null);
  assert.match(m.rejected, /Temporary/);
});

test("the Worker never posts to plain http or with a short secret", async () => {
  let called = false;
  globalThis.fetch = async () => { called = true; return new Response("{}", { status: 200 }); };
  for (const bad of [{ ALIASZERO_URL: "http://relay.test/inbound" }, { ALIASZERO_SECRET: "short" }, { ALIASZERO_URL: "https://relay.test/inbound?key=1" }]) {
    const m = fakeMessage("support@buildforpeople.dev");
    await worker.email(m, { ...env, ...bad });
    assert.equal(called, false);
    assert.equal(m.forwardedTo, "owner@proton.example");
    assert.match(m.forwardHeaders.get("X-AliasZero-Fallback"), /settings problem/);
  }
  assert.equal(configProblem(env), "");
});

test("a wrong secret is flagged on the fallback copy instead of passing silently", async () => {
  globalThis.fetch = async () => new Response(JSON.stringify({ error: "bad signature" }), { status: 401 });
  const m = fakeMessage("support@buildforpeople.dev");
  await worker.email(m, env);
  assert.equal(m.forwardedTo, "owner@proton.example");
  assert.match(m.forwardHeaders.get("X-AliasZero-Fallback"), /signature/);
});

test("ALIASZERO_FALLBACK=off keeps all mail inside the relay", async () => {
  globalThis.fetch = async () => { throw new Error("connection refused"); };
  const m = fakeMessage("support@buildforpeople.dev");
  await worker.email(m, { ...env, ALIASZERO_FALLBACK: "off" });
  assert.equal(m.forwardedTo, null);
  assert.match(m.rejected, /Temporary/);
});

test("a redirect is not followed and is flagged on the fallback copy", async () => {
  let init = null;
  globalThis.fetch = async (_url, i) => { init = i; return new Response(null, { status: 301, headers: { Location: "https://elsewhere.example/" } }); };
  const m = fakeMessage("support@buildforpeople.dev");
  await worker.email(m, env);
  assert.equal(init.redirect, "manual");
  assert.equal(m.forwardedTo, "owner@proton.example");
  assert.match(m.forwardHeaders.get("X-AliasZero-Fallback"), /redirect/);
});

test("with ALIASES set, only listed support addresses fall back", async () => {
  globalThis.fetch = async () => { throw new Error("connection refused"); };
  const listed = { ...env, ALIASES: "Support@buildforpeople.dev, hello@buildforpeople.dev" };
  const ok = fakeMessage("support@buildforpeople.dev");
  await worker.email(ok, listed);
  assert.equal(ok.forwardedTo, "owner@proton.example");
  const other = fakeMessage("random@buildforpeople.dev");
  await worker.email(other, listed);
  assert.equal(other.forwardedTo, null);
  assert.match(other.rejected, /Temporary/);
  assert.equal(fallbackAllowed("random@buildforpeople.dev", env), true);
});

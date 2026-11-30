// Run: node --test workers/inbound/worker.test.mjs
// Checks that the Worker signs exactly like the Go server (see
// internal/server/testdata/signature.txt, written by the Go test).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import worker, { sign, isReplyAddress } from "./worker.js";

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
    setReject(r) { m.rejected = r; },
    async forward(addr) { m.forwardedTo = addr; },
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

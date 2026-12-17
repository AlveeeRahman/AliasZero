// Run: node --test workers/inbound/worker.test.mjs
// Checks that the Worker signs exactly like the Go server (see
// internal/server/testdata/signature.txt, written by the Go test).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import worker, { sign, isReplyAddress, configProblem, fallbackAllowed, fallbackMode, relayReason, RetryLater } from "./worker.js";
import * as workerModule from "./worker.js";

const vector = JSON.parse(readFileSync(new URL("../../internal/server/testdata/signature.json", import.meta.url)));

test("signature matches the Go server", async () => {
  const sig = await sign(vector.secret, vector.ts, vector.from, vector.to, new TextEncoder().encode(vector.body));
  assert.equal(sig, vector.signature);
});

test("reply addresses are told apart from support addresses", () => {
  assert.equal(isReplyAddress("Reply+abc@example.com", "reply+"), true);
  assert.equal(isReplyAddress("support@example.com", "reply+"), false);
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

const base = { ALIASZERO_URL: "https://relay.test/inbound", ALIASZERO_SECRET: "s".repeat(32), FALLBACK_TO: "owner@proton.example" };
// The old raw forward, kept only as an explicit choice.
const env = { ...base, ALIASZERO_FALLBACK: "forward-unsafe" };

test("a refusal from the server becomes an SMTP rejection", async () => {
  globalThis.fetch = async () => new Response(JSON.stringify({ reject: "unknown recipient" }), { status: 422 });
  const m = fakeMessage("support@example.com");
  await worker.email(m, env);
  assert.equal(m.rejected, "unknown recipient");
});

test("customer mail falls back to the owner when the server is down", async () => {
  globalThis.fetch = async () => { throw new Error("connection refused"); };
  const m = fakeMessage("support@example.com");
  await worker.email(m, env);
  assert.equal(m.forwardedTo, "owner@proton.example");
});

test("an owner reply is deferred, not lost, when the server is down", async () => {
  globalThis.fetch = async () => new Response("", { status: 502 });
  const m = fakeMessage("reply+abcdefghijklmnopqrst@example.com");
  await assert.rejects(worker.email(m, env), RetryLater);
  assert.equal(m.forwardedTo, null);
  assert.equal(m.rejected, null);
});

test("the Worker never posts to plain http or with a short secret", async () => {
  let called = false;
  globalThis.fetch = async () => { called = true; return new Response("{}", { status: 200 }); };
  for (const bad of [{ ALIASZERO_URL: "http://relay.test/inbound" }, { ALIASZERO_SECRET: "short" }, { ALIASZERO_URL: "https://relay.test/inbound?key=1" }]) {
    const m = fakeMessage("support@example.com");
    await worker.email(m, { ...env, ...bad });
    assert.equal(called, false);
    assert.equal(m.forwardedTo, "owner@proton.example");
    assert.match(m.forwardHeaders.get("X-AliasZero-Fallback"), /settings problem/);
  }
  assert.equal(configProblem(env), "");
});

test("a wrong secret is flagged on the fallback copy instead of passing silently", async () => {
  globalThis.fetch = async () => new Response(JSON.stringify({ error: "bad signature" }), { status: 401 });
  const m = fakeMessage("support@example.com");
  await worker.email(m, env);
  assert.equal(m.forwardedTo, "owner@proton.example");
  assert.match(m.forwardHeaders.get("X-AliasZero-Fallback"), /signature/);
});

test("ALIASZERO_FALLBACK=off keeps all mail inside the relay", async () => {
  globalThis.fetch = async () => { throw new Error("connection refused"); };
  const m = fakeMessage("support@example.com");
  await worker.email(m, { ...env, ALIASZERO_FALLBACK: "off" });
  assert.equal(m.forwardedTo, null);
  // setReject is permanent, so the text must not promise a retry.
  assert.match(m.rejected, /not delivered/);
  assert.doesNotMatch(m.rejected, /later|again/i);
});

test("a redirect is not followed and is flagged on the fallback copy", async () => {
  let init = null;
  globalThis.fetch = async (_url, i) => { init = i; return new Response(null, { status: 301, headers: { Location: "https://elsewhere.example/" } }); };
  const m = fakeMessage("support@example.com");
  await worker.email(m, env);
  assert.equal(init.redirect, "manual");
  assert.equal(m.forwardedTo, "owner@proton.example");
  assert.match(m.forwardHeaders.get("X-AliasZero-Fallback"), /redirect/);
});

test("with ALIASES set, only listed support addresses fall back", async () => {
  globalThis.fetch = async () => { throw new Error("connection refused"); };
  const listed = { ...env, ALIASES: "Support@example.com, hello@example.com" };
  const ok = fakeMessage("support@example.com");
  await worker.email(ok, listed);
  assert.equal(ok.forwardedTo, "owner@proton.example");
  const other = fakeMessage("random@example.com");
  await assert.rejects(worker.email(other, listed), RetryLater);
  assert.equal(other.forwardedTo, null);
  assert.equal(other.rejected, null);
  assert.equal(fallbackAllowed("random@example.com", env), true);
});

test("by default nothing goes around the relay: the sender is told to retry", async () => {
  globalThis.fetch = async () => { throw new Error("connection refused"); };
  for (const mode of [undefined, "forward", "retry", "Forward"]) {
    for (const to of ["support@example.com", "reply+abcdefghijklmnopqrst@example.com"]) {
      const m = fakeMessage(to);
      await assert.rejects(worker.email(m, { ...base, ALIASZERO_FALLBACK: mode }), RetryLater);
      assert.equal(m.forwardedTo, null, `${mode} ${to}`);
      assert.equal(m.rejected, null, `${mode} ${to}`);
    }
  }
  assert.equal(fallbackMode({}), "retry");
  assert.equal(fallbackAllowed("support@example.com", base), false);
});

test("a wrong secret or a settings problem is retried, never forwarded raw, by default", async () => {
  globalThis.fetch = async () => new Response("{}", { status: 401 });
  const m = fakeMessage("support@example.com");
  await assert.rejects(worker.email(m, base), RetryLater);
  assert.equal(m.forwardedTo, null);
  const n = fakeMessage("support@example.com");
  await assert.rejects(worker.email(n, { ...base, ALIASZERO_URL: "http://relay.test/inbound" }), RetryLater);
  assert.equal(n.forwardedTo, null);
});

test("a non-Latin sender address is posted as UTF-8 bytes and signed as text", async () => {
  let seen = null;
  globalThis.fetch = async (url, init) => {
    seen = { headers: new Headers(init.headers), body: init.body };
    return new Response(JSON.stringify({ status: "forwarded" }), { status: 200 });
  };
  const m = fakeMessage("support@example.com");
  m.from = "李@例え.jp";
  await worker.email(m, base);
  assert.equal(m.rejected, null);
  // The server reads the header bytes as UTF-8, as Go's net/http does.
  const asText = (v) => new TextDecoder().decode(Uint8Array.from(v, (c) => c.charCodeAt(0)));
  const from = asText(seen.headers.get("X-AliasZero-From"));
  assert.equal(from, "李@例え.jp");
  const ts = seen.headers.get("X-AliasZero-Timestamp");
  assert.equal(seen.headers.get("X-AliasZero-Signature"), await sign(base.ALIASZERO_SECRET, ts, from, "support@example.com", seen.body));
});

test("a 4xx that is not the relay's own refusal is retried, not bounced for good", async () => {
  for (const status of [400, 403, 404, 405, 408, 421]) {
    globalThis.fetch = async () => new Response(JSON.stringify({ reject: "blocked by a proxy" }), { status });
    const m = fakeMessage("support@example.com");
    await assert.rejects(worker.email(m, base), RetryLater, `status ${status}`);
    assert.equal(m.rejected, null, `status ${status}`);
    assert.equal(m.forwardedTo, null, `status ${status}`);
  }
});

test("only 413 and 422 from the relay refuse the mail for good", async () => {
  for (const [status, reason] of [[413, "message too large"], [422, "unknown recipient"]]) {
    globalThis.fetch = async () => new Response(JSON.stringify({ reject: reason }), { status });
    const m = fakeMessage("support@example.com");
    await worker.email(m, base);
    assert.equal(m.rejected, reason);
    assert.equal(m.forwardedTo, null);
  }
});

test("a relay that never answers times out and the sender is told to retry", async () => {
  let signal = null;
  globalThis.fetch = (_url, init) => new Promise((_resolve, reject) => {
    signal = init.signal;
    if (!signal) return; // without a signal the call would hang forever
    signal.addEventListener("abort", () => reject(signal.reason));
  });
  const m = fakeMessage("support@example.com");
  const started = Date.now();
  // Node does not keep the process alive for AbortSignal.timeout alone.
  const keepAlive = setTimeout(() => {}, 5000);
  await assert.rejects(worker.email(m, { ...base, ALIASZERO_TIMEOUT_MS: "50" }), RetryLater).finally(() => clearTimeout(keepAlive));
  assert.ok(signal, "the post carries an abort signal");
  assert.ok(Date.now() - started < 5000);
  assert.equal(m.rejected, null);
  assert.equal(m.forwardedTo, null);
});

test("the answer timeout is 90 seconds unless ALIASZERO_TIMEOUT_MS sets another", () => {
  const timeoutMs = workerModule.timeoutMs;
  assert.equal(typeof timeoutMs, "function");
  assert.equal(timeoutMs({}), 90000);
  assert.equal(timeoutMs({ ALIASZERO_TIMEOUT_MS: "" }), 90000);
  assert.equal(timeoutMs({ ALIASZERO_TIMEOUT_MS: "abc" }), 90000);
  assert.equal(timeoutMs({ ALIASZERO_TIMEOUT_MS: "-5" }), 90000);
  assert.equal(timeoutMs({ ALIASZERO_TIMEOUT_MS: "30000" }), 30000);
});

test("the relay's daily limit shows in the retry reason, not as an outage", async () => {
  globalThis.fetch = async () => new Response(JSON.stringify({ error: "sending limit reached" }), { status: 503 });
  const m = fakeMessage("reply+abcdefghijklmnopqrst@example.com");
  await assert.rejects(worker.email(m, base), (err) => err instanceof RetryLater && /503: sending limit reached/.test(err.message));
  assert.equal(m.rejected, null);
});

test("only the relay's short reason is read, never a proxy's page", async () => {
  assert.equal(await relayReason(new Response(JSON.stringify({ error: "busy" }), { status: 503 })), "busy");
  assert.equal(await relayReason(new Response("<html>Bad gateway</html>", { status: 502 })), "");
  assert.equal(await relayReason(new Response(JSON.stringify({ error: "see https://evil.example now" }), { status: 503 })), "");
  assert.equal(await relayReason(new Response(JSON.stringify({ error: 42 }), { status: 503 })), "");
});

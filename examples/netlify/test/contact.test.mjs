// Calls the function's default export with real Fetch Requests, the way the
// Netlify runtime does, against the AliasZero dev server. Node 22.18 or newer
// strips the TypeScript types from contact.mts on import.
// scripts/ci.sh starts the dev server and sets ALIASZERO_DEV_URL.
import { test, describe, beforeEach } from "node:test";
import assert from "node:assert/strict";

const base = process.env.ALIASZERO_DEV_URL;
Object.assign(process.env, {
  ALIASZERO_ENDPOINT: `${base}/inbound`,
  ALIASZERO_SECRET: "aliaszero-dev-secret-do-not-use-in-production",
  ALIASZERO_SUPPORT_ADDRESS: "support@example.com",
});
const { default: contact, config } = await import("../netlify/functions/contact.mts");
const url = "https://site.example/api/contact";
const post = (body, headers = {}) =>
  contact(new Request(url, { method: "POST", headers: { "Content-Type": "application/json", ...headers }, body }), {});
const outbox = async () => (await fetch(`${base}/_dev/outbox`)).json();

test("config routes POST and OPTIONS on /api/contact with a rate limit", () => {
  assert.equal(config.path, "/api/contact");
  assert.deepEqual(config.method, ["POST", "OPTIONS"]);
  assert.equal(config.rateLimit.windowLimit, 5);
});

describe("function", { skip: !base && "ALIASZERO_DEV_URL not set" }, () => {
  beforeEach(() => fetch(`${base}/_dev/reset`, { method: "POST" }));

  test("a JSON form reaches the owner through AliasZero", async () => {
    const r = await post(JSON.stringify({ name: "Jane", email: "jane@customer.example", subject: "Hi", message: "via Netlify" }));
    assert.equal(r.status, 200);
    assert.deepEqual(await r.json(), { ok: true, status: "forwarded" });
    const out = await outbox();
    assert.equal(out.length, 1);
    assert.match(out[0].raw.replace(/\r\n[ \t]+/g, " "), /Reply-To: .*reply\+[a-z2-7]{20}@example\.com/);
  });

  test("bad input gets field errors and sends nothing", async () => {
    const r = await post("{}");
    assert.equal(r.status, 400);
    assert.deepEqual(Object.keys((await r.json()).errors).sort(), ["email", "message", "name"]);
    assert.deepEqual(await outbox(), []);
  });

  test("a post from another site is refused", async () => {
    const r = await post(JSON.stringify({ name: "A", email: "a@customer.example", message: "m" }), { Origin: "https://other.example" });
    assert.equal(r.status, 403);
    assert.deepEqual(await outbox(), []);
  });
});

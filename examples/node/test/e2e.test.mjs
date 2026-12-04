// Browser module -> this backend -> the AliasZero dev server -> its outbox.
// scripts/ci.sh starts the dev server and sets ALIASZERO_DEV_URL.
import { test, describe, before, after, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { submitContact } from "@aliaszero/client/browser";
import { makeServer } from "../server.mjs";
import { makeApp } from "../express-server.mjs";

const base = process.env.ALIASZERO_DEV_URL;
const env = {
  ALIASZERO_ENDPOINT: `${base}/inbound`,
  ALIASZERO_SECRET: "aliaszero-dev-secret-do-not-use-in-production",
  ALIASZERO_SUPPORT_ADDRESS: "support@example.com",
};

function listen(server) {
  return new Promise((r) => {
    const s = server.listen(0, "127.0.0.1", () => r({ url: `http://127.0.0.1:${s.address().port}/api/contact`, close: () => new Promise((c) => s.close(c)) }));
  });
}

for (const [name, make] of [["node:http", () => makeServer(env)], ["express", () => makeApp(env)]]) {
  describe(`${name} backend`, { skip: !base && "ALIASZERO_DEV_URL not set" }, () => {
    let srv;
    before(async () => (srv = await listen(make())));
    after(() => srv.close());
    beforeEach(() => fetch(`${base}/_dev/reset`, { method: "POST" }));

    test("a JSON form reaches the owner through AliasZero", async () => {
      const r = await submitContact(srv.url, { name: "Jane", email: "jane@customer.example", subject: "Hi", message: `via ${name}` });
      assert.deepEqual(r, { ok: true, status: "forwarded" });
      const out = await (await fetch(`${base}/_dev/outbox`)).json();
      assert.equal(out.length, 1);
      // A long header is folded onto a second line, so unfold before matching.
      const head = out[0].raw.replace(/\r\n[ \t]+/g, " ");
      assert.match(head, /Reply-To: .*reply\+[a-z2-7]{20}@example\.com/);
      assert.match(head, /From: .*reply\+[a-z2-7]{20}@example\.com/);
    });

    test("an HTML form post works too", async () => {
      const res = await fetch(srv.url, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ name: "Bob", email: "bob@customer.example", message: "plain form" }),
      });
      assert.equal(res.status, 200);
      assert.equal((await res.json()).status, "forwarded");
    });

    test("bad input gets field errors and sends nothing", async () => {
      const res = await fetch(srv.url, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
      assert.equal(res.status, 400);
      assert.deepEqual(Object.keys((await res.json()).errors).sort(), ["email", "message", "name"]);
      assert.deepEqual(await (await fetch(`${base}/_dev/outbox`)).json(), []);
    });

    test("a wrong secret is a 502 that does not leak details", async () => {
      const bad = name === "express" ? makeApp({ ...env, ALIASZERO_SECRET: "y".repeat(40) }) : makeServer({ ...env, ALIASZERO_SECRET: "y".repeat(40) });
      const s = await listen(bad);
      try {
        const res = await fetch(s.url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name: "a", email: "a@b.example", message: "m" }) });
        assert.equal(res.status, 502);
        assert.doesNotMatch(await res.text(), /signature|secret/i);
      } finally {
        await s.close();
      }
    });
  });
}

test("missing settings fail fast", () => {
  assert.throws(() => makeServer({}), /ALIASZERO_ENDPOINT is not set/);
});

test("a malformed Host header gets 400 and the server keeps running", async () => {
  const net = await import("node:net");
  const srv = await listen(makeServer({ ...env, ALIASZERO_ENDPOINT: "https://relay.test/inbound" }));
  const port = new URL(srv.url).port;
  const raw = (host) =>
    new Promise((resolve, reject) => {
      const c = net.connect(port, "127.0.0.1", () => c.end(`POST /api/contact HTTP/1.1\r\nHost: ${host}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}`));
      let data = "";
      c.on("data", (d) => (data += d));
      c.on("end", () => resolve(data));
      c.on("error", reject);
    });
  try {
    assert.match(await raw("["), /^HTTP\/1\.1 400/);
    assert.match(await raw("127.0.0.1"), /^HTTP\/1\.1 400/); // empty form: field errors, proving it still answers
  } finally {
    await srv.close();
  }
});

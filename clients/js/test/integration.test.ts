// End to end against the real AliasZero server code (cmd/aliaszero-devserver),
// which runs the real signature check and relay with an outbox instead of SMTP.
// scripts/ci.sh starts it and sets ALIASZERO_DEV_URL.
import { beforeEach, describe, expect, it } from "vitest";
import { AliasZeroAuthError, AliasZeroClient, AliasZeroRejected } from "../src/index.js";
import { SECRET, decodeBase64Body, decodeWords, parse } from "./helpers.js";

const base = process.env.ALIASZERO_DEV_URL;
const run = base ? describe : describe.skip;

async function outbox(): Promise<{ from: string; rcpt: string; raw: string }[]> {
  return (await fetch(`${base}/_dev/outbox`)).json();
}

run("against the AliasZero dev server", () => {
  const client = () => new AliasZeroClient({ endpoint: `${base}/inbound`, secret: SECRET, supportAddress: "support@example.com" });

  beforeEach(async () => {
    await fetch(`${base}/_dev/reset`, { method: "POST" });
  });

  it("is healthy", async () => {
    expect(await client().health()).toBe(true);
  });

  it("forwards a contact form to the owner with a reply address", async () => {
    const r = await client().submitContact({
      name: "Jané Doe",
      email: "jane@customer.example",
      subject: "Résumé ✓",
      message: "Hello from the JS client",
    });
    expect(r.status).toBe("forwarded");
    const out = await outbox();
    expect(out).toHaveLength(1);
    expect(out[0]!.rcpt).toBe("owner@gmail.example");
    const { headers, body } = parse(out[0]!.raw);
    expect(headers["reply-to"]).toMatch(/reply\+[a-z2-7]{20}@example\.com/);
    expect(decodeWords(headers.from!)).toContain("Jané Doe (jane@customer.example) via Example Support");
    expect(decodeWords(headers.subject!)).toBe("Résumé ✓");
    // The forward has its own Message-ID, with the returned id last in References.
    expect(headers.references!.trim().split(/\s+/).at(-1)).toBe(r.messageId);
    expect(headers["message-id"]).not.toBe(r.messageId);
    expect(decodeBase64Body(body)).toContain("Hello from the JS client");
  });

  it("sends a raw message as is", async () => {
    const raw = "From: Bob <bob@customer.example>\r\nTo: support@example.com\r\nSubject: raw\r\nMessage-ID: <raw-1@customer.example>\r\n\r\nplain body\r\n";
    expect(await client().send(raw, { to: "support@example.com", from: "bob@customer.example" })).toEqual({ status: "forwarded" });
    expect(parse((await outbox())[0]!.raw).body).toBe("plain body\r\n");
  });

  it("drops a loop from our own domain", async () => {
    const raw = "From: support@example.com\r\nSubject: loop\r\n\r\nx\r\n";
    expect(await client().send(raw, { to: "support@example.com" })).toEqual({ status: "dropped" });
  });

  it("answers a repeated signed post as a duplicate", async () => {
    const at = Date.now();
    const c = new AliasZeroClient({ endpoint: `${base}/inbound`, secret: SECRET, supportAddress: "support@example.com", now: () => at });
    const raw = "From: Bob <bob@customer.example>\r\nTo: support@example.com\r\nSubject: twice\r\nMessage-ID: <twice-1@customer.example>\r\n\r\nbody\r\n";
    expect(await c.send(raw, { to: "support@example.com", from: "bob@customer.example" })).toEqual({ status: "forwarded" });
    expect(await c.send(raw, { to: "support@example.com", from: "bob@customer.example" })).toEqual({ status: "duplicate" });
    expect(await outbox()).toHaveLength(1);
  });

  it("rejects an unknown recipient for good", async () => {
    await expect(client().submitContact({ name: "a", email: "a@b.example", message: "m" }, { to: "nobody@example.com" })).rejects.toBeInstanceOf(AliasZeroRejected);
  });

  it("refuses the wrong secret", async () => {
    const c = new AliasZeroClient({ endpoint: `${base}/inbound`, secret: "x".repeat(40), supportAddress: "support@example.com" });
    await expect(c.submitContact({ name: "a", email: "a@b.example", message: "m" })).rejects.toBeInstanceOf(AliasZeroAuthError);
  });

  it("refuses a stale timestamp", async () => {
    const c = new AliasZeroClient({ endpoint: `${base}/inbound`, secret: SECRET, supportAddress: "support@example.com", now: () => Date.now() - 10 * 60_000 });
    await expect(c.submitContact({ name: "a", email: "a@b.example", message: "m" })).rejects.toBeInstanceOf(AliasZeroAuthError);
  });

  for (const sender of ["李@例え.jp", "jöse@exämple.com"]) {
    it(`accepts the non-Latin sender address ${sender}`, async () => {
      const raw = `From: ${sender}\r\nSubject: hi\r\n\r\nhello\r\n`;
      expect(await client().send(raw, { to: "support@example.com", from: sender })).toEqual({ status: "forwarded" });
      expect(await outbox()).toHaveLength(1);
    });
  }
});

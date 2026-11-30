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
  const client = () => new AliasZeroClient({ endpoint: `${base}/inbound`, secret: SECRET, supportAddress: "support@buildforpeople.dev" });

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
    expect(headers["reply-to"]).toMatch(/reply\+[a-z2-7]{20}@buildforpeople\.dev/);
    expect(decodeWords(headers.from!)).toContain("Jané Doe (jane@customer.example) via BuildForPeople Support");
    expect(decodeWords(headers.subject!)).toBe("Résumé ✓");
    expect(headers["message-id"]).toBe(r.messageId);
    expect(decodeBase64Body(body)).toContain("Hello from the JS client");
  });

  it("sends a raw message as is", async () => {
    const raw = "From: Bob <bob@customer.example>\r\nTo: support@buildforpeople.dev\r\nSubject: raw\r\nMessage-ID: <raw-1@customer.example>\r\n\r\nplain body\r\n";
    expect(await client().send(raw, { to: "support@buildforpeople.dev", from: "bob@customer.example" })).toEqual({ status: "forwarded" });
    expect(parse((await outbox())[0]!.raw).body).toBe("plain body\r\n");
  });

  it("drops a loop from our own domain", async () => {
    const raw = "From: support@buildforpeople.dev\r\nSubject: loop\r\n\r\nx\r\n";
    expect(await client().send(raw, { to: "support@buildforpeople.dev" })).toEqual({ status: "dropped" });
  });

  it("rejects an unknown recipient for good", async () => {
    await expect(client().submitContact({ name: "a", email: "a@b.example", message: "m" }, { to: "nobody@buildforpeople.dev" })).rejects.toBeInstanceOf(AliasZeroRejected);
  });

  it("refuses the wrong secret", async () => {
    const c = new AliasZeroClient({ endpoint: `${base}/inbound`, secret: "x".repeat(40), supportAddress: "support@buildforpeople.dev" });
    await expect(c.submitContact({ name: "a", email: "a@b.example", message: "m" })).rejects.toBeInstanceOf(AliasZeroAuthError);
  });

  it("refuses a stale timestamp", async () => {
    const c = new AliasZeroClient({ endpoint: `${base}/inbound`, secret: SECRET, supportAddress: "support@buildforpeople.dev", now: () => Date.now() - 10 * 60_000 });
    await expect(c.submitContact({ name: "a", email: "a@b.example", message: "m" })).rejects.toBeInstanceOf(AliasZeroAuthError);
  });
});

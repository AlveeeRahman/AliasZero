import { describe, expect, it } from "vitest";
import { buildContactMessage, normalizeContact, validateContact } from "../src/index.js";
import { decodeBase64Body, decodeWords, parse } from "./helpers.js";

describe("contact input", () => {
  it("accepts a normal form", () => {
    const c = normalizeContact({ name: " Jane ", email: "jane@customer.example", message: "Hello\r\nthere " });
    expect(c).toMatchObject({ name: "Jane", email: "jane@customer.example", message: "Hello\nthere" });
    expect(validateContact(c)).toEqual({});
  });

  it("names every bad field", () => {
    const e = validateContact(normalizeContact({ name: "", email: "not-an-email", message: "" }));
    expect(Object.keys(e).sort()).toEqual(["email", "message", "name"]);
    expect(validateContact(normalizeContact({ name: "a", email: "a@b.c", message: "x".repeat(20001) })).message).toBeTruthy();
    expect(validateContact(normalizeContact({ name: "a", email: "a b@c.d", message: "m" })).email).toBeTruthy();
  });

  it("strips line breaks so no header can be injected", () => {
    const c = normalizeContact({
      name: "Eve\r\nBcc: victim@x.example",
      email: "eve@x.example",
      subject: "hi\nBcc: victim@x.example",
      message: "m",
    });
    const { raw } = buildContactMessage(c, { to: "support@example.com" });
    const head = raw.slice(0, raw.indexOf("\r\n\r\n"));
    expect(head.split("\r\n").some((l) => /^bcc:/i.test(l))).toBe(false);
  });
});

describe("buildContactMessage", () => {
  it("writes a plain-text message AliasZero can forward", () => {
    const c = normalizeContact({
      name: "Jané O\"Neil",
      email: "jane@customer.example",
      subject: "Résumé question ✓",
      message: "Line one\nLine two ü",
      fields: { page: "/pricing" },
    });
    const m = buildContactMessage(c, { to: "support@example.com", date: new Date(Date.UTC(2026, 10, 30, 8, 0, 0)) });
    const { headers, body } = parse(m.raw);
    expect(decodeWords(headers.from!)).toBe("Jané O\"Neil <jane@customer.example>");
    expect(headers.to).toBe("<support@example.com>");
    expect(decodeWords(headers.subject!)).toBe("Résumé question ✓");
    expect(headers.date).toBe("Mon, 30 Nov 2026 08:00:00 +0000");
    expect(headers["message-id"]).toMatch(/^<[0-9a-f]{32}@example\.com>$/);
    expect(headers["content-transfer-encoding"]).toBe("base64");
    expect(decodeBase64Body(body)).toBe("Line one\r\nLine two ü\r\n\r\n--\r\npage: /pricing\r\n");
    expect(m.envelopeFrom).toBe("jane@customer.example");
    expect(m.raw.split("\r\n").every((l) => l.length <= 78)).toBe(true);
  });

  it("quotes an ASCII name with special characters", () => {
    const { raw } = buildContactMessage(normalizeContact({ name: 'Bob "B" \\ Smith', email: "b@x.example", message: "m" }), {
      to: "support@example.com",
    });
    expect(parse(raw).headers.from).toBe('"Bob \\"B\\" \\\\ Smith" <b@x.example>');
  });

  it("uses the default subject", () => {
    const { raw } = buildContactMessage(normalizeContact({ name: "a", email: "a@b.co", message: "m" }), {
      to: "support@example.com",
      defaultSubject: "Website enquiry",
    });
    expect(parse(raw).headers.subject).toBe("Website enquiry");
  });
});

import { startAddress } from "../src/contact.js";

describe("startAddress", () => {
  it("matches the Go client", () => {
    expect(startAddress("reply+", "example.com", "Jane <Jane.Doe@Example.org>")).toBe("reply+new.jane.doe=example.org@example.com");
    expect(startAddress("reply+", "example.com", "d.sample@acme-nord.de.example")).toBe("reply+new.d.sample=acme-nord.de.example@example.com");
    expect(startAddress("reply+", "example.com", "not an address")).toBe("");
    expect(startAddress("reply+", "example.com", "")).toBe("");
  });

  it("can name the support address to write as", () => {
    expect(startAddress("reply+", "example.com", "Jane <Jane.Doe@Example.org>", "Founder")).toBe("reply+new.jane.doe=example.org=founder@example.com");
    expect(startAddress("reply+", "example.com", "jane@example.org", "")).toBe("reply+new.jane=example.org@example.com");
    expect(startAddress("reply+", "example.com", "jane@example.org", "a@b")).toBe("");
    expect(startAddress("reply+", "example.com", "jane@example.org", "x=y")).toBe("");
  });
});

import { subjectStart } from "../src/contact.js";

describe("subjectStart", () => {
  it("matches the Go client", () => {
    expect(subjectStart("Jane <Jane.Doe@Example.org>", "Your listing is live")).toBe("jane.doe@example.org: Your listing is live");
    expect(subjectStart("d.sample@acme-nord.de.example", " Hi\r\n")).toBe("d.sample@acme-nord.de.example: Hi");
    expect(subjectStart("not an address", "Hi")).toBe("");
    expect(subjectStart("", "Hi")).toBe("");
  });
});

describe("an address longer than mail allows", () => {
  it("is refused at once, however it is built", () => {
    const slow = "!@!." + "!.".repeat(100_000) + "@";
    const start = performance.now();
    expect(startAddress("reply+", "example.com", slow)).toBe("");
    expect(subjectStart(slow, "Hi")).toBe("");
    expect(performance.now() - start).toBeLessThan(1000);
    expect(startAddress("reply+", "example.com", "j@" + "a.".repeat(150) + "example")).toBe("");
  });
});

// Shared with the Go, Python and PHP tests: RFC 5321 section 4.5.3.1 limits
// a local part to 64 octets and an address to 254, in octets.
describe("RFC 5321 octet limits", () => {
  it("keeps start addresses and Subject starts inside them", async () => {
    const { startAddress, subjectStart } = await import("../src/index.js");
    const x = (n: number) => "x".repeat(n);
    expect(startAddress("reply+", "example.com", `jane@${x(41)}.example`)).toBe(`reply+new.jane=${x(41)}.example@example.com`);
    expect(startAddress("reply+", "example.com", `jane@${x(42)}.example`)).toBe("");
    expect(startAddress("reply+", "example.com", `${"ö".repeat(20)}@${x(15)}.example`)).toBe("");
    expect(startAddress("reply+", "example.com", `jane@${x(36)}.example`)).toBe(`reply+new.jane=${x(36)}.example@example.com`);
    expect(startAddress("reply+", "example.com", `jane@${x(36)}.example`, "founder")).toBe("");
    expect(startAddress("reply+", "example.com", `${"a".repeat(60)}@${"b".repeat(61)}.example`)).toBe("");
    expect(subjectStart(`${"e".repeat(64)}@x.example`, "Hi")).toBe(`${"e".repeat(64)}@x.example: Hi`);
    expect(subjectStart(`${"e".repeat(65)}@x.example`, "Hi")).toBe("");
    expect(subjectStart(`${"ö".repeat(130)}@x.example`, "Hi")).toBe("");
    expect(subjectStart(`jane@${"ö".repeat(130)}.example`, "Hi")).toBe("");
  });
});

describe("startAddress with a long run of blanks", () => {
  it("trims spaces and tabs around the chosen address in linear time", () => {
    expect(startAddress("reply+", "example.com", "jane@example.org", " \tFounder\t ")).toBe("reply+new.jane=example.org=founder@example.com");
    const started = Date.now();
    expect(startAddress("reply+", "example.com", "jane@example.org", "a" + "\t".repeat(100000) + "b")).toBe("");
    expect(Date.now() - started).toBeLessThan(500);
  });
});

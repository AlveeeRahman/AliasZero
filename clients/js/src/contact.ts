// Contact form input and its checks. This file has no secrets and no Node
// imports, so the browser entry point and the server entry point share it.

import { asciiLower } from "./fold.js";

export interface ContactInput {
  name: string;
  email: string;
  subject?: string;
  message: string;
  /** Extra fields shown at the end of the message, for example a page or an order number. */
  fields?: Record<string, string>;
  /** Honeypot. Real people leave it empty. Bots that fill it are ignored. */
  website?: string;
}

export type ContactErrors = Partial<Record<"name" | "email" | "subject" | "message" | "fields", string>>;

export const LIMITS = { name: 100, email: 254, subject: 200, message: 20000, fields: 20, fieldValue: 500 } as const;

// What no address character may be: ASCII controls and space, DEL, the C1
// controls, the Unicode spaces and the specials. The domain has no empty
// label (RFC 5321 section 4.1.2). The same rule as every other client.
const NOT_ADDR = "\\u0000-\\u0020\\u007f-\\u009f\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000\\ufeff@<>()\\[\\]\",;:\\\\";
const ADDR_PART = new RegExp(`^[^${NOT_ADDR}]+$`, "u");

// isAddress reports a plain address: one "@", a local part and a domain of
// two or more labels, none empty, with no character from NOT_ADDR. It is
// the same rule as a single pattern, written without one, so no input can
// make it slow.
function isAddress(s: string): boolean {
  const at = s.indexOf("@");
  if (at <= 0 || at !== s.lastIndexOf("@") || !ADDR_PART.test(s.slice(0, at))) return false;
  const labels = s.slice(at + 1).split(".");
  return labels.length >= 2 && labels.every((l) => l !== "" && ADDR_PART.test(l));
}
const EMAIL = { test: isAddress };
const AS_LOCAL = new RegExp(`^[^=${NOT_ADDR}]+$`, "u");


// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g;

/** clean trims a single-line value and removes line breaks and control characters. */
export function cleanLine(v: unknown): string {
  return String(v ?? "")
    .replace(/[\r\n]+/g, " ")
    .replace(/[\u0085\u2028\u2029]/g, " ")
    .replace(CONTROL, "")
    .trim();
}

function cleanText(v: unknown): string {
  return String(v ?? "")
    .replace(/\r\n?/g, "\n")
    .replace(CONTROL, "")
    .trim();
}

/** normalizeContact turns loose form data into a ContactInput with clean values. */
export function normalizeContact(raw: Record<string, unknown>): ContactInput {
  const fields: Record<string, string> = {};
  if (raw.fields && typeof raw.fields === "object") {
    for (const [k, v] of Object.entries(raw.fields as Record<string, unknown>)) fields[cleanLine(k)] = cleanLine(v);
  }
  const out: ContactInput = {
    name: cleanLine(raw.name),
    email: cleanLine(raw.email),
    subject: cleanLine(raw.subject),
    message: cleanText(raw.message),
    website: cleanLine(raw.website),
  };
  if (Object.keys(fields).length) out.fields = fields;
  return out;
}

/** validateContact returns an error per field, or an empty object when the input is fine. */
export function validateContact(c: ContactInput): ContactErrors {
  const e: ContactErrors = {};
  if (!c.name) e.name = "Please enter your name.";
  else if (c.name.length > LIMITS.name) e.name = `Keep your name under ${LIMITS.name} characters.`;
  if (!c.email) e.email = "Please enter your email address.";
  else if (c.email.length > LIMITS.email || !EMAIL.test(c.email)) e.email = "Please enter a valid email address.";
  if (c.subject && c.subject.length > LIMITS.subject) e.subject = `Keep the subject under ${LIMITS.subject} characters.`;
  if (!c.message) e.message = "Please write a message.";
  else if (c.message.length > LIMITS.message) e.message = `Keep the message under ${LIMITS.message} characters.`;
  if (c.fields) {
    const entries = Object.entries(c.fields);
    if (entries.length > LIMITS.fields || entries.some(([k, v]) => !k || k.length > 100 || v.length > LIMITS.fieldValue)) {
      e.fields = "Too many or too long extra fields.";
    }
  }
  return e;
}

/** The JSON your backend's contact endpoint answers with. */
export type ContactResponse =
  | { ok: true; status: "forwarded" | "replied" | "dropped" | "duplicate" | "ignored" }
  | { ok: false; errors?: ContactErrors; error?: string };

const START_EMAIL = EMAIL;

/**
 * The address the owner writes to, from the personal mailbox, to send a
 * message to `customer` from the support address: prefix + "new." + local +
 * "=" + domain + "@" + supportDomain, for example
 * reply+new.jane=example.org@example.com. Empty when `customer` is not a
 * plain address. `as` picks the support address to write as, by its local
 * part ("founder" gives reply+new.jane=example.org=founder@example.com), for
 * a mailbox that answers for more than one. Matches StartAddress and
 * StartAddressAs in the Go client.
 */
export function startAddress(prefix: string, supportDomain: string, customer: string, as = ""): string {
  let addr = asciiLower(cleanLine(customer));
  const i = addr.lastIndexOf("<");
  if (i >= 0 && addr.endsWith(">")) addr = addr.slice(i + 1, -1);
  if (addr.length > LIMITS.email || !START_EMAIL.test(addr) || /[@ ]/.test(prefix + supportDomain) || !supportDomain) return "";
  const at = addr.indexOf("@");
  const chosen = asciiLower(trimSpaceTab(as));
  if (chosen && !AS_LOCAL.test(chosen)) return "";
  return fitSmtp(`${asciiLower(prefix)}new.${addr.slice(0, at)}=${addr.slice(at + 1)}${chosen ? "=" + chosen : ""}@${asciiLower(supportDomain)}`);
}

// trimSpaceTab drops spaces and tabs at both ends, with a loop, since a
// trailing-blank pattern takes quadratic time on a long run of tabs.
function trimSpaceTab(s: string): string {
  let a = 0;
  let b = s.length;
  while (a < b && (s[a] === " " || s[a] === "\t")) a++;
  while (b > a && (s[b - 1] === " " || s[b - 1] === "\t")) b--;
  return s.slice(a, b);
}

const utf8 = new TextEncoder();

/**
 * fitSmtp returns `addr` when it keeps the limits of RFC 5321 section
 * 4.5.3.1, counted in octets: 64 for the local part and 254 for the address.
 * Otherwise "". Matches fitSMTP in the Go client.
 */
function fitSmtp(addr: string): string {
  const at = addr.lastIndexOf("@");
  const local = utf8.encode(addr.slice(0, Math.max(at, 0))).length;
  if (at < 1 || local > 64 || utf8.encode(addr).length > 254) return "";
  return addr;
}

/**
 * The Subject for a Subject start: the owner writes a new mail to the support
 * address itself, for example founder@example.com, with this Subject, and the
 * server sends it to `customer` from that address with the Subject `subject`.
 * For example "jane@example.org: Your listing is live". Empty when `customer`
 * is not a plain address. Matches SubjectStart in the Go client.
 */
export function subjectStart(customer: string, subject: string): string {
  let addr = asciiLower(cleanLine(customer));
  const i = addr.lastIndexOf("<");
  if (i >= 0 && addr.endsWith(">")) addr = addr.slice(i + 1, -1);
  if (addr.length > LIMITS.email || !START_EMAIL.test(addr) || !fitSmtp(addr)) return "";
  return `${addr}: ${cleanLine(subject)}`;
}

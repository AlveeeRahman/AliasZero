// Builds a plain-text RFC 5322 message from contact form input, in the shape
// AliasZero forwards as customer mail.

import type { ContactInput } from "./contact.js";
import { cleanLine } from "./contact.js";

const enc = new TextEncoder();

function isAscii(s: string): boolean {
  return /^[\x20-\x7e]*$/.test(s);
}

function base64(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

/** encodeWord encodes a header value as RFC 2047 UTF-8 base64 words when it is not plain ASCII. */
export function encodeWord(v: string): string {
  if (isAscii(v)) return v;
  // Each encoded word stays under 75 characters: 45 bytes of input is 60 of base64.
  const words: string[] = [];
  let chunk: number[] = [];
  for (const ch of v) {
    const b = enc.encode(ch);
    if (chunk.length + b.length > 45) {
      words.push(`=?UTF-8?B?${base64(Uint8Array.from(chunk))}?=`);
      chunk = [];
    }
    chunk.push(...b);
  }
  if (chunk.length) words.push(`=?UTF-8?B?${base64(Uint8Array.from(chunk))}?=`);
  return words.join("\r\n ");
}

/** formatAddress writes "Name" <addr>, quoting or encoding the name as needed. */
export function formatAddress(name: string, addr: string): string {
  const n = cleanLine(name);
  if (!n) return `<${addr}>`;
  if (!isAscii(n)) return `${encodeWord(n)} <${addr}>`;
  return `"${n.replace(/(["\\])/g, "\\$1")}" <${addr}>`;
}

function randomHex(bytes: number): string {
  const b = new Uint8Array(bytes);
  globalThis.crypto.getRandomValues(b);
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
}

export interface BuildOptions {
  /** The support address the message goes to, for example support@buildforpeople.dev. */
  to: string;
  /** Used for the Message-ID. Defaults to the domain of `to`. */
  messageIdDomain?: string;
  /** Subject when the form has none. */
  defaultSubject?: string;
  date?: Date;
}

export interface BuiltMessage {
  raw: string;
  messageId: string;
  envelopeFrom: string;
  envelopeTo: string;
}

/** buildContactMessage turns checked contact input into a raw message. */
export function buildContactMessage(c: ContactInput, opts: BuildOptions): BuiltMessage {
  const to = cleanLine(opts.to);
  const domain = opts.messageIdDomain ?? to.split("@")[1] ?? "localhost";
  const messageId = `<${randomHex(16)}@${domain}>`;
  const subject = cleanLine(c.subject) || opts.defaultSubject || "Contact form";
  let text = c.message.replace(/\r\n?/g, "\n");
  if (c.fields && Object.keys(c.fields).length) {
    text += "\n\n--\n" + Object.entries(c.fields).map(([k, v]) => `${cleanLine(k)}: ${cleanLine(v)}`).join("\n");
  }
  const body = base64(enc.encode(text.replace(/\n/g, "\r\n") + "\r\n")).replace(/.{1,76}/g, "$&\r\n");
  const headers = [
    `From: ${formatAddress(c.name, c.email)}`,
    `To: <${to}>`,
    `Subject: ${encodeWord(subject)}`,
    `Date: ${(opts.date ?? new Date()).toUTCString().replace("GMT", "+0000")}`,
    `Message-ID: ${messageId}`,
    "MIME-Version: 1.0",
    "Content-Type: text/plain; charset=utf-8",
    "Content-Transfer-Encoding: base64",
  ];
  return { raw: headers.join("\r\n") + "\r\n\r\n" + body, messageId, envelopeFrom: c.email, envelopeTo: to };
}

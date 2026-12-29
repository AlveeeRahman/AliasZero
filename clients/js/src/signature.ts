// The request signature, shared with the Go server (internal/server.Sign) and
// the Cloudflare Worker. It uses Web Crypto, which Node 20.3+, Bun, Deno, edge
// runtimes and browsers all provide as globalThis.crypto.subtle.

const enc = new TextEncoder();

export type Body = string | Uint8Array | ArrayBuffer;

function subtle(): SubtleCrypto {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new Error("AliasZero needs Web Crypto (globalThis.crypto.subtle). Use Node 20.3 or newer.");
  return s;
}

export function toBytes(body: Body): Uint8Array {
  if (typeof body === "string") return enc.encode(body);
  if (body instanceof Uint8Array) return body;
  return new Uint8Array(body);
}

function hex(buf: ArrayBuffer): string {
  let out = "";
  for (const b of new Uint8Array(buf)) out += b.toString(16).padStart(2, "0");
  return out;
}

export async function sha256Hex(body: Body): Promise<string> {
  return hex(await subtle().digest("SHA-256", toBytes(body) as BufferSource));
}

/**
 * sign returns the X-AliasZero-Signature value: hex HMAC-SHA256 over
 * "<unix seconds>\n<envelope from>\n<envelope to>\n<sha256 hex of body>".
 */
export async function sign(secret: string, ts: string, from: string, to: string, body: Body): Promise<string> {
  const key = await subtle().importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const msg = `${ts}\n${from}\n${to}\n${await sha256Hex(body)}`;
  return hex(await subtle().sign("HMAC", key, enc.encode(msg)));
}

/**
 * verifySignature checks a signature the way the server does, including the
 * five minute clock window. Use it if you put your own receiver in front of
 * AliasZero, for example a queue.
 */
export async function verifySignature(
  secret: string,
  headers: { timestamp: string; from: string; to: string; signature: string },
  body: Body,
  opts: { now?: () => number; maxSkewSeconds?: number } = {},
): Promise<boolean> {
  // 1 to 20 ASCII digits and lower-case hex of the right length, as every
  // client and the server check them.
  const sec = Number(headers.timestamp);
  if (!/^[0-9]{1,20}$/.test(headers.timestamp) || !Number.isSafeInteger(sec) || !headers.to) return false;
  if (typeof headers.signature !== "string" || !/^[0-9a-f]{64}$/.test(headers.signature)) return false;
  const nowSec = Math.floor((opts.now ?? Date.now)() / 1000);
  if (Math.abs(nowSec - sec) > (opts.maxSkewSeconds ?? 300)) return false;
  const want = await sign(secret, headers.timestamp, headers.from, headers.to, body);
  return timingSafeEqual(want, headers.signature);
}

function timingSafeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/**
 * headerValue carries a UTF-8 address in an HTTP header. fetch only takes
 * characters up to U+00FF, so each UTF-8 byte goes in as one character. The
 * server reads the raw bytes back as UTF-8, and the signature covers the
 * original text.
 */
export function headerValue(s: string): string {
  let out = "";
  for (const b of enc.encode(s)) out += String.fromCharCode(b);
  return out;
}

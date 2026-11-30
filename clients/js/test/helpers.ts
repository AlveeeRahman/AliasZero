import { readFileSync } from "node:fs";
import { resolve } from "node:path";

// Tests run from clients/js (vitest's root), in node and jsdom environments alike.
export const repoRoot = resolve(process.cwd(), "../..");

export const vector = JSON.parse(readFileSync(resolve(repoRoot, "internal/server/testdata/signature.json"), "utf8")) as { body: string; from: string; to: string; ts: string; secret: string; signature: string };

export const SECRET = "aliaszero-dev-secret-do-not-use-in-production";

/** parse splits a raw message into lower-case headers (unfolded) and the body. */
export function parse(raw: string): { headers: Record<string, string>; body: string } {
  const i = raw.indexOf("\r\n\r\n");
  const head = raw.slice(0, i).replace(/\r\n[ \t]+/g, " ");
  const headers: Record<string, string> = {};
  for (const line of head.split("\r\n")) {
    const j = line.indexOf(":");
    headers[line.slice(0, j).toLowerCase()] = line.slice(j + 1).trim();
  }
  return { headers, body: raw.slice(i + 4) };
}

export function decodeBase64Body(body: string): string {
  return Buffer.from(body.replace(/\s+/g, ""), "base64").toString("utf8");
}

/** decodeWords decodes RFC 2047 UTF-8 words in B and Q encoding. */
export function decodeWords(v: string): string {
  return v
    .replace(/\?=\s+=\?/g, "?==?")
    .replace(/=\?UTF-8\?([BQ])\?([^?]*)\?=/gi, (_, kind: string, text: string) => {
      if (kind.toUpperCase() === "B") return Buffer.from(text, "base64").toString("utf8");
      const bytes = text.replace(/_/g, " ").replace(/=([0-9A-F]{2})/gi, (_m, h: string) => String.fromCharCode(parseInt(h, 16)));
      return Buffer.from(bytes, "latin1").toString("utf8");
    });
}

export function fakeFetch(status: number, body: unknown, seen: Request[] = []): typeof fetch {
  return (async (input: RequestInfo | URL, init?: RequestInit) => {
    seen.push(new Request(input, init));
    return new Response(typeof body === "string" ? body : JSON.stringify(body), {
      status,
      headers: { "Content-Type": "application/json" },
    });
  }) as typeof fetch;
}

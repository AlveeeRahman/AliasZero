// A ready-made contact endpoint in the Fetch API shape (Request in, Response
// out). That shape runs as is in Next.js route handlers, Remix, Hono, Bun,
// Deno and Cloudflare Workers. The ./node entry wraps it for Express and
// plain node:http.

import { AliasZeroClient, AliasZeroRejected, AliasZeroValidationError } from "./client.js";
import type { ContactResponse } from "./contact.js";

const REFUSED = "Your message was refused and was not sent. Please contact us another way.";

export interface HandlerOptions {
  client: AliasZeroClient;
  /** Origins allowed to post from a browser on another site. Same-origin requests and requests without an Origin header always pass. */
  allowedOrigins?: string[];
  /** Largest request body, in bytes. Default 64 KiB. */
  maxBodyBytes?: number;
  /** Called after each attempt, for your own logging. Never receives the secret. err is the thrown error, if any, so a relay refusal's reason (err.message) reaches your log and not the visitor. */
  onResult?: (r: ContactResponse, req: Request, err?: unknown) => void;
  defaultSubject?: string;
}

function json(body: ContactResponse | { ok: false; error: string }, status: number, extra: HeadersInit = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...extra } });
}

export function createContactHandler(opts: HandlerOptions): (req: Request) => Promise<Response> {
  const max = opts.maxBodyBytes ?? 64 * 1024;
  const allowed = new Set(opts.allowedOrigins ?? []);

  return async (req) => {
    const origin = req.headers.get("Origin");
    const selfOrigin = new URL(req.url).origin;
    const cors: Record<string, string> = {};
    if (origin && origin !== selfOrigin) {
      if (!allowed.has(origin)) return json({ ok: false, error: "origin not allowed" }, 403);
      cors["Access-Control-Allow-Origin"] = origin;
      cors["Vary"] = "Origin";
    }
    if (req.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: { ...cors, "Access-Control-Allow-Methods": "POST", "Access-Control-Allow-Headers": "Content-Type" },
      });
    }
    if (req.method !== "POST") return json({ ok: false, error: "method not allowed" }, 405, { Allow: "POST, OPTIONS", ...cors });

    const len = Number(req.headers.get("Content-Length") ?? "0");
    if (len > max) return json({ ok: false, error: "request too large" }, 413, cors);
    let data: Record<string, unknown>;
    try {
      const text = await req.text();
      if (new TextEncoder().encode(text).length > max) return json({ ok: false, error: "request too large" }, 413, cors);
      const type = req.headers.get("Content-Type") ?? "";
      if (type.includes("application/json")) data = JSON.parse(text);
      else if (type.includes("application/x-www-form-urlencoded")) data = Object.fromEntries(new URLSearchParams(text));
      else return json({ ok: false, error: "send JSON or a URL-encoded form" }, 415, cors);
      if (!data || typeof data !== "object" || Array.isArray(data)) throw new Error("not an object");
    } catch {
      return json({ ok: false, error: "could not read the form" }, 400, cors);
    }

    let out: ContactResponse;
    let code: number;
    let failure: unknown;
    try {
      const r = await opts.client.submitContact(data, { defaultSubject: opts.defaultSubject });
      out = { ok: true, status: r.status };
      code = 200;
    } catch (err) {
      failure = err;
      if (err instanceof AliasZeroValidationError) {
        out = { ok: false, errors: err.errors };
        code = 400;
      } else if (err instanceof AliasZeroRejected) {
        // The relay's reason can name a mail server or say why an address was
        // stopped. It stays on the error that onResult gets.
        out = { ok: false, error: REFUSED };
        code = 422;
      } else {
        // Auth and network problems are ours, not the visitor's. Keep details out of the response.
        out = { ok: false, error: "Your message could not be sent right now. Please try again later." };
        code = 502;
      }
    }
    opts.onResult?.(out, req, failure);
    return json(out, code, cors);
  };
}

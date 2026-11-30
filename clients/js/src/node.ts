// node:http and Express adapter for the contact handler.

import type { IncomingMessage, ServerResponse } from "node:http";
import { createContactHandler, type HandlerOptions } from "./handler.js";

export * from "./index.js";

type NodeReq = IncomingMessage & { body?: unknown; originalUrl?: string };

async function readBody(req: NodeReq, max: number): Promise<string> {
  // Express with express.json() or express.urlencoded() has read the stream already.
  if (req.body !== undefined) {
    return typeof req.body === "string" ? req.body : JSON.stringify(req.body);
  }
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > max) throw new Error("too large");
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks).toString("utf8");
}

/**
 * createNodeContactHandler returns (req, res) => void for node:http,
 * Express (app.post("/api/contact", handler)) and Connect-style servers.
 */
export function createNodeContactHandler(opts: HandlerOptions): (req: NodeReq, res: ServerResponse) => Promise<void> {
  const handle = createContactHandler(opts);
  const max = opts.maxBodyBytes ?? 64 * 1024;
  return async (req, res) => {
    const proto = (req.headers["x-forwarded-proto"] as string | undefined)?.split(",")[0] ?? "http";
    const url = new URL(req.originalUrl ?? req.url ?? "/", `${proto}://${req.headers.host ?? "localhost"}`);
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) {
      if (v === undefined) continue;
      headers.set(k, Array.isArray(v) ? v.join(", ") : v);
    }
    let body: string | undefined;
    const method = req.method ?? "GET";
    if (method === "POST") {
      try {
        body = await readBody(req, max);
      } catch {
        res.writeHead(413, { "Content-Type": "application/json" }).end(JSON.stringify({ ok: false, error: "request too large" }));
        return;
      }
      // An Express body parser already decoded the form into an object, which readBody turned into JSON.
      if (req.body !== undefined && typeof req.body !== "string") headers.set("Content-Type", "application/json");
      headers.delete("content-length");
    }
    const out = await handle(new Request(url, { method, headers, body }));
    const outHeaders: Record<string, string> = {};
    out.headers.forEach((v, k) => (outHeaders[k] = v));
    res.writeHead(out.status, outHeaders).end(await out.text());
  };
}

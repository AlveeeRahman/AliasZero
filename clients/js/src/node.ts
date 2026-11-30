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
  const send = (res: ServerResponse, status: number, error: string) =>
    res.writeHead(status, { "Content-Type": "application/json" }).end(JSON.stringify({ ok: false, error }));
  return async (req, res) => {
    // A visitor controls these headers. A value that does not make a URL or a
    // Request answers 400 instead of throwing out of the handler, which would
    // stop a node:http server.
    let url: URL;
    const headers = new Headers();
    let method = req.method ?? "GET";
    try {
      const proto = (req.headers["x-forwarded-proto"] as string | undefined)?.split(",")[0]?.trim() === "https" ? "https" : "http";
      url = new URL(req.originalUrl ?? req.url ?? "/", `${proto}://${req.headers.host ?? "localhost"}`);
      for (const [k, v] of Object.entries(req.headers)) {
        if (v === undefined) continue;
        headers.set(k, Array.isArray(v) ? v.join(", ") : v);
      }
      method = new Request(url, { method }).method;
    } catch {
      send(res, 400, "bad request");
      return;
    }
    let body: string | undefined;
    if (method === "POST") {
      try {
        body = await readBody(req, max);
      } catch {
        send(res, 413, "request too large");
        return;
      }
      // An Express body parser already decoded the form into an object, which readBody turned into JSON.
      if (req.body !== undefined && typeof req.body !== "string") headers.set("Content-Type", "application/json");
      headers.delete("content-length");
    }
    let out: Response;
    try {
      out = await handle(new Request(url, { method, headers, body }));
    } catch {
      send(res, 500, "Your message could not be sent right now. Please try again later.");
      return;
    }
    const outHeaders: Record<string, string> = {};
    out.headers.forEach((v, k) => (outHeaders[k] = v));
    res.writeHead(out.status, outHeaders).end(await out.text());
  };
}

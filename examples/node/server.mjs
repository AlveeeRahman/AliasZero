// Plain node:http backend for a contact form. POST /api/contact takes JSON or
// a URL-encoded form and hands it to AliasZero, signed with the secret.
import { createServer } from "node:http";
import { createNodeContactHandler } from "@aliaszero/client/node";
import { allowedOrigins, clientFromEnv } from "./config.mjs";

export function makeServer(env = process.env) {
  const contact = createNodeContactHandler({
    client: clientFromEnv(env),
    allowedOrigins: allowedOrigins(env),
    onResult: (r) => console.log("contact", r.ok ? r.status : "failed"),
  });
  return createServer((req, res) => {
    const path = new URL(req.url ?? "/", "http://x").pathname;
    if (path === "/api/contact") return void contact(req, res);
    res.writeHead(404, { "Content-Type": "application/json" }).end('{"ok":false,"error":"not found"}');
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number(process.env.PORT ?? 3000);
  makeServer().listen(port, "127.0.0.1", () => console.log(`contact backend on http://127.0.0.1:${port}/api/contact`));
}

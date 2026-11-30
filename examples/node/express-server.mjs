// The same backend on Express 5.
import express from "express";
import { createNodeContactHandler } from "@aliaszero/client/node";
import { allowedOrigins, clientFromEnv } from "./config.mjs";

export function makeApp(env = process.env) {
  const app = express();
  // Body parsers are optional: the handler reads the raw body when none ran.
  app.use(express.json({ limit: "64kb" }));
  app.use(express.urlencoded({ extended: false, limit: "64kb" }));
  const contact = createNodeContactHandler({ client: clientFromEnv(env), allowedOrigins: allowedOrigins(env) });
  app.all("/api/contact", (req, res) => void contact(req, res));
  return app;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number(process.env.PORT ?? 3000);
  makeApp().listen(port, "127.0.0.1", () => console.log(`contact backend (Express) on http://127.0.0.1:${port}/api/contact`));
}

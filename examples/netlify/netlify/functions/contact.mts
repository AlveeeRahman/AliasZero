// The contact form endpoint as a Netlify Function (the Request in, Response
// out signature): POST /api/contact with name, email, subject and message,
// as JSON or a URL-encoded form. It runs on the server only, so the secret
// never reaches the browser.
import type { Config } from "@netlify/functions";
import { AliasZeroClient, createContactHandler } from "@aliaszero/client";

let handle: ((req: Request) => Promise<Response>) | undefined;

export default async (req: Request): Promise<Response> => {
  // Made on the first request, from the site's environment variables.
  handle ??= createContactHandler({
    client: new AliasZeroClient({
      endpoint: process.env.ALIASZERO_ENDPOINT ?? "",
      secret: process.env.ALIASZERO_SECRET ?? "",
      supportAddress: process.env.ALIASZERO_SUPPORT_ADDRESS ?? "",
    }),
    // Origins of other sites allowed to post here, if any. Your own site
    // always may.
    allowedOrigins: (process.env.ALIASZERO_ALLOWED_ORIGINS ?? "").split(",").filter(Boolean),
  });
  return handle(req);
};

export const config: Config = {
  path: "/api/contact",
  method: ["POST", "OPTIONS"],
  // At most 5 posts a minute from one visitor. Netlify answers 429 above it.
  rateLimit: { windowLimit: 5, windowSize: 60, aggregateBy: ["ip", "domain"] },
};

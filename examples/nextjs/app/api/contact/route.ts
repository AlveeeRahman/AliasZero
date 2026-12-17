// The contact form endpoint: POST /api/contact with name, email, subject and
// message, as JSON or a URL-encoded form. It runs on the server only, so the
// secret never reaches the browser.
import { AliasZeroClient, createContactHandler } from "@aliaszero/client";

let handle: ((req: Request) => Promise<Response>) | undefined;

// The client is made on the first request, not when the module loads, so
// `next build` works without the secret in its environment.
function handler(): (req: Request) => Promise<Response> {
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
  return handle;
}

export function POST(req: Request): Promise<Response> {
  return handler()(req);
}

export function OPTIONS(req: Request): Promise<Response> {
  return handler()(req);
}

# @aliaszero/client

The JavaScript and TypeScript client for [AliasZero](https://github.com/AlveeeRahman/AliasZero), a mail relay that lets you answer customers from your support address without showing them your own mailbox. It makes AliasZero's one signed call, `POST /inbound`, and gives you a ready contact form endpoint.

It runs on Node 20.3 or newer, Bun, Deno and edge runtimes. The `browser` entry runs in the browser and holds no secret.

```
npm install @aliaszero/client
```

**Never put `ALIASZERO_SECRET` in browser code.** The server client refuses to run in a browser.

## A contact form endpoint

`createContactHandler` takes a Fetch API `Request` and returns a `Response`. That shape runs as it is in Next.js route handlers, Netlify Functions, Remix, Hono, Bun, Deno and Cloudflare Workers.

Next.js, `app/api/contact/route.ts`:

```ts
import { AliasZeroClient, createContactHandler } from "@aliaszero/client";

let handle: ((req: Request) => Promise<Response>) | undefined;

// Made on the first request, not when the module loads, so `next build`
// runs without the secret in its environment.
export function POST(req: Request): Promise<Response> {
  handle ??= createContactHandler({
    client: new AliasZeroClient({
      endpoint: process.env.ALIASZERO_ENDPOINT!, // for example https://support.example.com/inbound
      secret: process.env.ALIASZERO_SECRET!,
      supportAddress: process.env.ALIASZERO_SUPPORT_ADDRESS!, // for example support@example.com
    }),
  });
  return handle(req);
}
```

The endpoint takes `name`, `email`, `subject` and `message` as JSON or a URL-encoded form. JSON can add a `fields` object, for example an order number. It answers `{"ok":true,"status":"forwarded"}`, or `400` with `{"ok":false,"errors":{...}}` for bad input, so the page can show each error next to its field.

Express or plain `node:http`: use `createNodeContactHandler` from `@aliaszero/client/node`.

## In the browser

```ts
import { submitContact } from "@aliaszero/client/browser";

const result = await submitContact("/api/contact", { name, email, subject, message });
if (result.ok) showThanks();
else showErrors(result.errors ?? { form: result.error });
```

## Your own route

`client.submitContact(input, { defaultSubject })` checks the input and sends it. It throws `AliasZeroValidationError` with `errors` for bad input, `AliasZeroRejected` when the relay refuses the message for good, `AliasZeroAuthError` for a wrong secret or clock, and `AliasZeroTemporaryError` when it is safe to try again later.

## More

Examples for Next.js, Netlify Functions, Express and React are in the [examples folder](https://github.com/AlveeeRahman/AliasZero/tree/main/examples), and the API is in [api/openapi.yaml](https://github.com/AlveeeRahman/AliasZero/blob/main/api/openapi.yaml). MIT licence.

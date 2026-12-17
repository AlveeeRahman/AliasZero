# Next.js example

A contact form endpoint for a Next.js app, `app/api/contact/route.ts`, using `createContactHandler` from [`clients/js`](../../clients/js). It takes `name`, `email`, `subject` and `message` as JSON or a URL-encoded form, sends the message through AliasZero, and answers with the same JSON as every other AliasZero client.

Tested with Next.js 16.5 (App Router, Turbopack) on Node 22: `next build` and `next start`, then `scripts/live_stack.py endpoint` against a real AliasZero server and Mailpit. See [`docs/LIVE-STACK.md`](../../docs/LIVE-STACK.md).

## In your own app

1. Install the client. It is not on npm yet, so make the tarball npm would publish and install that:

   ```
   (cd AliasZero/clients/js && npm ci && npm pack)
   npm install ../path/to/AliasZero/clients/js/aliaszero-client-2.0.0.tgz
   ```

2. Copy `app/api/contact/route.ts` into your app.
3. Set three environment variables on the server, never with a `NEXT_PUBLIC_` prefix, because that would put them in the browser bundle:

   ```
   ALIASZERO_ENDPOINT=https://support.example.com/inbound
   ALIASZERO_SECRET=<the server's ALIASZERO_SECRET>
   ALIASZERO_SUPPORT_ADDRESS=support@example.com
   ```

   `ALIASZERO_ALLOWED_ORIGINS` is optional: a comma separated list of other sites allowed to post to the endpoint. Your own site always may.

You don't need `next.config.ts`. It is here only because this example links the client from `../../clients/js`, outside the folder Turbopack resolves from.

The route makes the AliasZero client on the first request, not when the module loads, so `next build` runs without the secret.

## The form

In a client component, post the form with the browser entry. It holds no secret:

```tsx
"use client";
import { submitContact } from "@aliaszero/client/browser";

async function onSubmit(form: HTMLFormElement) {
  const f = new FormData(form);
  const text = (k: string) => String(f.get(k) ?? "");
  const result = await submitContact("/api/contact", {
    name: text("name"), email: text("email"), subject: text("subject"), message: text("message"),
  });
  // result.ok, or result.errors with one message per field, or result.error
}
```

Add a captcha and a rate limit in front of a public form, for example your host's firewall or a check in the route before it calls the handler. Anyone can type anyone's address into a form.

## Run it here

```
(cd ../../clients/js && npm ci && npm run build)
npm ci
npm run build
ALIASZERO_ENDPOINT=http://127.0.0.1:8090/inbound ALIASZERO_SECRET=... ALIASZERO_SUPPORT_ADDRESS=support@example.com npm start
```

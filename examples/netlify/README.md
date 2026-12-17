# Netlify Functions example

A contact form endpoint as a Netlify Function, `netlify/functions/contact.mts`, using `createContactHandler` from [`clients/js`](../../clients/js). It uses Netlify's current function signature: a default export that takes a web `Request` and returns a `Response`, and a `config` export with the route. It takes `name`, `email`, `subject` and `message` as JSON or a URL-encoded form at `/api/contact` and answers with the same JSON as every other AliasZero client.

The `config` export also sets a rate limit of five posts a minute per visitor, which Netlify enforces on every plan. Add a captcha too. Anyone can type anyone's address into a form.

Sources: [Get started with functions](https://docs.netlify.com/build/functions/get-started/?fn-language=ts), [Functions API](https://docs.netlify.com/build/functions/api/), [Environment variables](https://docs.netlify.com/build/functions/environment-variables/) and [Rate limiting](https://docs.netlify.com/manage/security/secure-access-to-sites/rate-limiting/), read 17 December 2026.

## In your own site

1. Install the client and Netlify's function types:

   ```
   npm install @aliaszero/client
   npm install --save-dev @netlify/functions
   ```

   To use a copy built from the repository instead, run `npm ci && npm pack` in `clients/js` and install the `aliaszero-client-*.tgz` file it writes. Don't install it by path for a deploy: the function bundle would then hold a link to a folder that isn't there.

2. Copy `netlify/functions/contact.mts` into your site's `netlify/functions` folder.
3. In the Netlify UI, set three environment variables. On plans that scope them, the scope must include Functions. Variables in `netlify.toml` don't reach functions. A change takes effect with the next deploy.

   ```
   ALIASZERO_ENDPOINT=https://support.example.com/inbound
   ALIASZERO_SECRET=<the server's ALIASZERO_SECRET>
   ALIASZERO_SUPPORT_ADDRESS=support@example.com
   ```

   `ALIASZERO_ALLOWED_ORIGINS` is optional: a comma separated list of other sites allowed to post to the endpoint. Your own site always may.

4. Post your form to `/api/contact`. In the browser, `submitContact` from `@aliaszero/client/browser` does it and holds no secret.

With `config.path` set, the function answers only at `/api/contact`, not at `/.netlify/functions/contact`.

## How it was tested

- `netlify functions:serve` from Netlify CLI 27.29 served the function at `/api/contact`, and `scripts/live_stack.py endpoint` passed against a real `aliaszero serve` and Mailpit (see [`docs/LIVE-STACK.md`](../../docs/LIVE-STACK.md)). The CLI's workers refuse Node's `--use-openssl-ca` option, so run it with that option out of `NODE_OPTIONS`.
- `netlify functions:build` made the deploy bundle with the client installed from the `npm pack` tarball. The bundle's own `contact.mjs`, served on `node:http` with real `Request` objects, passed the same live check.
- `npm test` calls the function with real `Request` objects against the AliasZero dev server. `scripts/ci.sh` runs it. It needs Node 22.18 or newer, which strips the TypeScript types on import.

## Run the tests here

```
(cd ../../clients/js && npm ci && npm run build)
npm ci
ALIASZERO_DEV_URL=http://127.0.0.1:8199 npm test
```

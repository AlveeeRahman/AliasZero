# AliasZero clients

AliasZero's server takes one signed HTTP call, `POST /inbound`, described in [../api/openapi.yaml](../api/openapi.yaml). These packages make that call for you. They do not change how mail flows: Cloudflare, then the Worker, then the Go server, then your SMTP provider.

The usual job is a contact form. The browser posts the form to your own backend. Your backend holds `ALIASZERO_SECRET` and sends the message to AliasZero, which forwards it to the owner with a reply address, like any other support mail.

**Never put `ALIASZERO_SECRET` or your SMTP key in browser code.** The server clients refuse to run in a browser.

## Go

`clients/go` is the Go module `github.com/AlveeeRahman/AliasZero/clients/go`, standard library only, for Go 1.22 or newer. The AliasZero server's own packages sit under `internal/`, so other Go programs can't import them. This module is the part a Go website imports.

```
go get github.com/AlveeeRahman/AliasZero/clients/go@main
```

```go
import aliaszero "github.com/AlveeeRahman/AliasZero/clients/go"

client, err := aliaszero.New(aliaszero.Config{
	Endpoint:       "http://127.0.0.1:8090/inbound", // same host
	Secret:         os.Getenv("ALIASZERO_SECRET"),
	SupportAddress: "support@example.com",
})
if err != nil {
	log.Fatal(err)
}
mux.Handle("/api/contact", client.ContactHandler(aliaszero.HandlerOptions{}))
```

Or call `client.SubmitContact(ctx, aliaszero.Contact{...}, aliaszero.SubmitOptions{})` from your own handler. Errors match with `errors.Is`: `aliaszero.ErrRejected`, `ErrAuth`, `ErrBadRequest` and `ErrTemporary`, and bad input comes back as `*aliaszero.ValidationError`. [go/examples/contactform](go/examples/contactform) is a small web server with a form, and [go/README.md](go/README.md) has the rest.

## JavaScript and TypeScript

`clients/js` is `@aliaszero/client`, for Node 20.3 or newer, Bun, Deno and edge runtimes. It is not on npm yet. Build it once, then install it by path:

```
cd AliasZero/clients/js && npm ci && npm run build
cd your-app && npm install ../path/to/AliasZero/clients/js
```

Or make the same tarball npm would publish and install that, which copies the client into your app instead of linking it: `npm pack` in `clients/js` writes `aliaszero-client-2.0.0.tgz`, then `npm install ../path/to/aliaszero-client-2.0.0.tgz`.

Building and testing the client need Node 22.22.2 or newer, because its test tools (jsdom 31, vitest 5) do. The built client runs on Node 20.3 or newer.

A Next.js route handler, `app/api/contact/route.ts`:

```ts
import { AliasZeroClient, createContactHandler } from "@aliaszero/client";

let handle: ((req: Request) => Promise<Response>) | undefined;

// Made on the first request, not when the module loads, so `next build`
// runs without the secret in its environment.
export function POST(req: Request): Promise<Response> {
  handle ??= createContactHandler({
    client: new AliasZeroClient({
      endpoint: process.env.ALIASZERO_ENDPOINT!, // http://127.0.0.1:8090/inbound on the same host
      secret: process.env.ALIASZERO_SECRET!,
      supportAddress: "support@example.com",
    }),
  });
  return handle(req);
}
```

The whole Next.js app is in [../examples/nextjs](../examples/nextjs), and the same handler as a Netlify Function is in [../examples/netlify](../examples/netlify). Next.js 16 builds with Turbopack, which doesn't follow a client installed by path from outside the app, so install the `npm pack` tarball there.

Express or plain node:http: see [../examples/node](../examples/node). It uses `createNodeContactHandler` from `@aliaszero/client/node`.

In the browser, use only the browser entry. It holds no secret and posts JSON to your backend:

```ts
import { submitContact } from "@aliaszero/client/browser";

const result = await submitContact("/api/contact", { name, email, subject, message });
if (result.ok) showThanks();
else showErrors(result.errors ?? { form: result.error });
```

## React

[../examples/react-astryx](../examples/react-astryx) is a contact page built on Meta's Astryx design system with a small `useAliasZeroContact` hook. Copy the hook into any React app. It needs only `@aliaszero/client/browser`.

## Python, Django, FastAPI and Flask

`clients/python` is the `aliaszero` package, standard library only, for Python 3.10 or newer. Install it by path: `pip install "./clients/python[django]"`. The ready FastAPI and Flask handlers are in the `[fastapi]` and `[flask]` extras, and [python/README.md](python/README.md) shows both. To run its tests with the same versions CI uses:

```
python3 -m venv .venv
.venv/bin/pip install -c clients/python/requirements-dev.lock -e "clients/python[django,fastapi,flask,test]"
cd clients/python && ../../.venv/bin/python -m pytest -q
```

```python
import os
from aliaszero import AliasZeroClient

client = AliasZeroClient(
    "http://127.0.0.1:8090/inbound",
    os.environ["ALIASZERO_SECRET"],
    support_address="support@example.com",
)
client.submit_contact({"name": "Jane", "email": "jane@example.com", "message": "Hello"})
```

Django:

```python
INSTALLED_APPS = [..., "aliaszero.django"]
ALIASZERO = {
    "ENDPOINT": "http://127.0.0.1:8090/inbound",
    "SECRET": os.environ["ALIASZERO_SECRET"],
    "SUPPORT_ADDRESS": "support@example.com",
}
# urls.py
urlpatterns = [path("api/", include("aliaszero.django.urls"))]  # POST /api/contact
```

Or use `aliaszero.django.forms.ContactForm` in your own view and call `form.send()`. CSRF protection stays on: a script posting JSON sends the `csrftoken` cookie value in the `X-CSRFToken` header. [../examples/django_site](../examples/django_site) shows both.

## PHP, Laravel and WordPress

`clients/php` is the `aliaszero/client` Composer package, for PHP 8.1 or newer, with no other dependencies. Install it by path. Plain PHP:

```php
$client = new AliasZero\Client('http://127.0.0.1:8090/inbound', getenv('ALIASZERO_SECRET'), 'support@example.com');
(new AliasZero\ContactEndpoint($client))->serve();
```

Laravel picks up its service provider by itself: set `ALIASZERO_ENDPOINT`, `ALIASZERO_SECRET` and `ALIASZERO_SUPPORT_ADDRESS` in `.env` and add `Route::post('/contact', AliasZero\Laravel\ContactController::class)->middleware('throttle:5,10');`. [php/README.md](php/README.md) has the rest.

WordPress sites use the plugin in [../integrations/wordpress](../integrations/wordpress): a `[aliaszero_contact]` form, and a switch that sends Contact Form 7 forms through AliasZero.

## Ruby and Rails

`clients/ruby` is the `aliaszero` gem, for Ruby 3.0 or newer, standard library only. Install it by path. In Rails, `post "/contact", to: AliasZero::ContactApp.new(client: AliasZero::Client.new(...))` in `config/routes.rb`. [ruby/README.md](ruby/README.md) has the rest.

## Responses

The Go handler, the JavaScript handler, the Django view, the PHP endpoint and Laravel controller, and the Ruby Rack app answer the same way, so a form can post to any of them:

| HTTP | Body | Meaning |
| --- | --- | --- |
| 200 | `{"ok": true, "status": "forwarded"}` | Sent. `status` may also be `ignored` when the honeypot field was filled |
| 400 | `{"ok": false, "errors": {"email": "..."}}` | A field is wrong. Nothing was sent |
| 422 | `{"ok": false, "error": "..."}` | AliasZero refused it for good, for example an unknown support address |
| 502 | `{"ok": false, "error": "..."}` | A server-side problem. Details stay in your logs, not in the answer |

## Errors from the clients

| Class (Go: `errors.Is` value; PHP and Ruby: the exception's `kind`) | When |
| --- | --- |
| `AliasZeroRejected` (`ErrRejected`) | HTTP 413 or 422. Don't retry |
| `AliasZeroAuthError` (`ErrAuth`) | HTTP 401: wrong secret, or the clocks differ by more than five minutes |
| `AliasZeroBadRequest` (`ErrBadRequest`) | HTTP 400 |
| `AliasZeroTemporaryError` (`ErrTemporary`) | Network error, timeout or 5xx. Safe to retry |
| `AliasZeroValidationError` (`*ValidationError`) | The contact input failed the checks. Nothing was sent |

Which client fits which kind of website, including hosted shops and site builders that need no code at all, is in [../docs/V2-BACKEND-COMPAT.md](../docs/V2-BACKEND-COMPAT.md).

## Before a form goes live

- Add a captcha and a rate limit. Anyone can type any address into a contact form.
- Keep the backend on the same host as AliasZero if you can. The public `/aliaszero/inbound` route accepts only Cloudflare and may be blocked by Bot Fight Mode.

## Testing

`scripts/ci.sh` at the repo root runs every test here, including end to end runs against `cmd/aliaszero-devserver`, which uses the real server code with a fake mail sender.

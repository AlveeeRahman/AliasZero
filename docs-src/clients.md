# Client libraries

The server takes one signed HTTP call, `POST /inbound`. Each client package makes that call for you, so your own code can send mail into AliasZero. Most people use it for a contact form on their website.

```{image} ../docs/images/workflow/contact-forms.png
:alt: A contact form on your own website, in four lanes: visitor, your backend, your server and your mailbox. The visitor fills in the form. The contact handler checks the origin, a 64 KiB body limit and every field. The client builds the mail, signs it and posts it to POST /inbound. AliasZero checks the signature and forwards the mail to you. You press Reply and the visitor gets it from support@. A refused form gets 400 with the field errors, 422 when the relay refuses the mail, or 502 for a server problem.
:width: 100%
```

The browser posts the form to your own backend. Your backend holds `ALIASZERO_SECRET`, checks the fields, and sends the message to AliasZero. AliasZero forwards it to you with a reply address, like any other support mail. Your reply reaches the visitor from the support address.

:::{warning}
Never put `ALIASZERO_SECRET` or your DKIM key in browser code. The server clients refuse to run in a browser. Only the separate browser entry of the JavaScript package runs there, and it holds no secret.
:::

There are three packages, and they behave the same way. They compute the same signature, run the same field checks and answer a form with the same JSON. One browser form can post to any of them.

| Package | Language | Needs | Install |
| --- | --- | --- | --- |
| `github.com/AlveeeRahman/AliasZero/clients/go` | Go | Go 1.22 or newer, standard library only | `go get` |
| `@aliaszero/client` | JavaScript and TypeScript | Node 20.3 or newer, Bun, Deno or an edge runtime | `npm install @aliaszero/client` |
| `aliaszero` | Python, with optional Django support | Python 3.10 or newer, standard library only | By path with `pip` |

All three packages are version 2.2.3 and pass the same tests.

## Go

```bash
go get github.com/AlveeeRahman/AliasZero/clients/go@main
```

Install it from `main`. A Go module tag from v2 on needs `/v2` at the end of the module path, which this client doesn't have, so 2.2.3 has no Go module tag. The tags `clients/go/v1.6.0` and `clients/go/v1.5.0` hold older versions.

A contact form in a few lines:

```go
package main

import (
	"log"
	"net/http"
	"os"

	aliaszero "github.com/AlveeeRahman/AliasZero/clients/go"
)

func main() {
	client, err := aliaszero.New(aliaszero.Config{
		Endpoint:       "http://127.0.0.1:8090/inbound", // AliasZero on the same host
		Secret:         os.Getenv("ALIASZERO_SECRET"),
		SupportAddress: "support@example.com",
	})
	if err != nil {
		log.Fatal(err)
	}
	http.Handle("/api/contact", client.ContactHandler(aliaszero.HandlerOptions{}))
	log.Fatal(http.ListenAndServe("127.0.0.1:8080", nil))
}
```

The handler takes JSON or a URL-encoded form with `name`, `email`, `subject`, `message` and `website`. Leave `website` out of sight on your page. It is a trap for bots, and a filled one means nothing is sent. In JSON, `fields` adds extra lines under the message.

### Config

| Field | Meaning |
| --- | --- |
| `Endpoint` | The relay's `POST /inbound` URL, for example `http://127.0.0.1:8090/inbound`. Required. |
| `Secret` | `ALIASZERO_SECRET`, at least 32 characters. Required. |
| `SupportAddress` | Where contact mail goes, for example `support@example.com`. |
| `HTTPClient` | Defaults to a client with a 30 second timeout. |
| `HealthURL` | Defaults to the endpoint with `/inbound` replaced by `/healthz`. |
| `Logger` | Gets the plain HTTP warning. Defaults to `slog.Default()`. |
| `Now` | The clock for the signature timestamp. Defaults to `time.Now`. |

`New` refuses an endpoint that isn't an `http` or `https` URL, and a secret shorter than 32 characters. It logs a warning when the endpoint is plain `http` to another machine, because the message would travel unencrypted.

### HandlerOptions

| Field | Meaning |
| --- | --- |
| `AllowedOrigins` | Sites that may post from a browser, for example `https://www.example.com`. Same-site posts and posts with no `Origin` header always pass, also behind a proxy that ends TLS. |
| `MaxBodyBytes` | The largest request body. Defaults to 64 KiB. |
| `DefaultSubject` | Used when the form has no subject. |
| `OnResult` | Called after each attempt, for your own logging. It never gets the secret. |

### Your own handler

```go
res, err := client.SubmitContact(r.Context(), aliaszero.Contact{
	Name: name, Email: email, Subject: subject, Message: message,
}, aliaszero.SubmitOptions{})
var bad *aliaszero.ValidationError
switch {
case errors.As(err, &bad):
	// bad.Errors maps a field name to a message for the visitor
case errors.Is(err, aliaszero.ErrRejected):
	// refused for good, don't retry
case errors.Is(err, aliaszero.ErrTemporary):
	// network or 5xx, safe to retry later
case errors.Is(err, aliaszero.ErrAuth):
	// wrong secret, or the clocks are more than five minutes apart
}
```

`SubmitContact` returns a `SubmitResult` with the `Status` and the `MessageID` it set. `SubmitOptions.To` sends to another support address, and `SubmitOptions.DefaultSubject` fills an empty subject.

Other parts of the package:

- `client.Send(ctx, raw, to, envelopeFrom)` posts a raw RFC 5322 message you built yourself.
- `client.Health(ctx)` checks `/healthz` on the relay's host.
- `aliaszero.Sign` and `aliaszero.VerifySignature` expose the signature. See [HTTP API](http-api.md).
- `aliaszero.BuildContactMessage` builds the mail that `SubmitContact` sends.
- `aliaszero.StartAddress(prefix, supportDomain, customer)` returns the start address for a customer, for example `reply+new.jane=example.org@example.com`. It is empty when the result would be longer than mail allows (RFC 5321), so use a Subject start for such an address.
- `aliaszero.CleanLine` trims a one-line value and removes line breaks, so it can't start a new mail header.

## JavaScript and TypeScript

Install it from npm:

```bash
npm install @aliaszero/client
```

To use a copy built from the repository instead, run `npm ci && npm pack` in `clients/js` and install the `aliaszero-client-*.tgz` file it writes.

Building and testing the package needs Node 22.22.2 or a later 22, 24.15 or newer, or 26 or newer, because its test tools do. The built package runs on Node 20.3 or newer.

It has three entry points:

| Import | Use it for |
| --- | --- |
| `@aliaszero/client` | Server code. The client, the error classes, `createContactHandler` for a `Request` and `Response` runtime, and the helpers. |
| `@aliaszero/client/node` | Express or plain `node:http`, through `createNodeContactHandler`. |
| `@aliaszero/client/browser` | Browser code. `submitContact` posts JSON to your backend. It holds no secret. |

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

In the browser:

```ts
import { submitContact } from "@aliaszero/client/browser";

const result = await submitContact("/api/contact", { name, email, subject, message });
if (result.ok) showThanks();
else showErrors(result.errors ?? { form: result.error });
```

`AliasZeroClient` takes `endpoint`, `secret`, `supportAddress`, `timeoutMs` (30 seconds by default), `healthUrl`, `fetch` and `now`. Its methods are `send(raw, { to, from, signal })`, `submitContact(...)` and `health()`. The handler takes `client`, `allowedOrigins`, `maxBodyBytes` (64 KiB by default), `onResult` and `defaultSubject`. `onResult(response, request, error)` gets the error as its third argument, so a relay refusal's reason reaches your log and never the visitor.

It also has the same helpers as the Go client: `LIMITS`, `cleanLine`, `normalizeContact`, `validateContact`, `startAddress`, `buildContactMessage`, `sign`, `verifySignature` and `plainHttpWarning`.

The repository has four examples. `examples/node` uses Express and plain `node:http`. `examples/nextjs` is the Next.js route above in a full app. `examples/netlify` is the same handler as a Netlify Function, with a per-visitor rate limit in its config. `examples/react-astryx` is a React contact page with a small `useAliasZeroContact` hook that needs only the browser entry.

## Python and Django

```bash
git clone https://github.com/AlveeeRahman/AliasZero.git
pip install "./AliasZero/clients/python[django]"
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

`AliasZeroClient(endpoint, secret, *, support_address, timeout, health_url, clock, opener)` has a 30 second timeout by default. Its methods:

- `send(raw, *, to, envelope_from="")` posts a raw message and returns the status.
- `submit_contact(data, *, to, default_subject)` returns `{"status": ..., "message_id": ...}`, or `{"status": "ignored"}` when the honeypot was filled.
- `health()` returns `True` when `/healthz` answers `ok`.

The helpers are `Contact.from_mapping`, `Contact.errors`, `start_address`, `build_contact_message`, `sign` and `verify_signature`.

### Django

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

`SECRET` falls back to the `ALIASZERO_SECRET` environment variable, and `TIMEOUT` is 30 seconds unless you set it. You can also use `aliaszero.django.forms.ContactForm` in your own view and call `form.send()`.

CSRF protection stays on. A script that posts JSON sends the value of the `csrftoken` cookie in the `X-CSRFToken` header. `examples/django_site` shows both ways.

## What the form gets back

The Go handler, the JavaScript handlers and the Django view give these main answers:

| HTTP | Body | Meaning |
| --- | --- | --- |
| 200 | `{"ok": true, "status": "forwarded"}` | Sent. `status` is `ignored` when the honeypot was filled. |
| 400 | `{"ok": false, "errors": {"email": "..."}}` | A field is wrong. Nothing was sent. |
| 422 | `{"ok": false, "error": "Your message was refused and was not sent. Please contact us another way."}` | AliasZero refused it for good, for example an unknown support address. The visitor always gets this fixed sentence. The relay's reason can name a mail server, so it goes only to your log or result hook. |
| 502 | `{"ok": false, "error": "..."}` | A problem on the server side. The details stay in your logs. |

## Field limits

All three packages check the same limits, in characters:

| Field | Limit |
| --- | --- |
| `name` | 100, required |
| `email` | 254, required, must look like an address |
| `subject` | 200 |
| `message` | 20,000, required |
| `fields` | 20 extra fields, each value up to 500 |

## Errors

| JavaScript and Python class | Go | When |
| --- | --- | --- |
| `AliasZeroRejected` | `ErrRejected` | HTTP 413 or 422. Don't retry. |
| `AliasZeroAuthError` | `ErrAuth` | HTTP 401: a wrong secret, or clocks more than five minutes apart. |
| `AliasZeroBadRequest` | `ErrBadRequest` | HTTP 400. |
| `AliasZeroTemporaryError` | `ErrTemporary` | A network error, a timeout or any other answer, such as 429 or 5xx. Safe to retry. |
| `AliasZeroValidationError` | `*ValidationError` | The contact input failed the checks, or the visitor's address is on the support address's own domain. Nothing was sent. |

## Try it with no mail at all

The repository has a development server that runs the real relay code with a fake mail sender. From the repository root:

```bash
go run ./cmd/aliaszero-devserver -listen 127.0.0.1:8099 &
cd clients/go
ALIASZERO_ENDPOINT=http://127.0.0.1:8099/inbound \
ALIASZERO_SECRET=aliaszero-dev-secret-do-not-use-in-production \
ALIASZERO_SUPPORT=support@example.com \
go run ./examples/contactform
```

Open `http://127.0.0.1:8080` and send the form. Then `curl http://127.0.0.1:8099/_dev/outbox` shows the mail AliasZero would have sent you, with its `reply+` address.

## Before a form goes live

- Add a captcha and a rate limit. Anyone can type any address into a contact form.
- Keep your backend on the same host as AliasZero if you can, and post to `http://127.0.0.1:8090/inbound`. The public `/aliaszero/inbound` route lets only Cloudflare in and may be blocked by Bot Fight Mode. Use `https://` for anything that crosses a network.

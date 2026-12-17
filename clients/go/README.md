# AliasZero client for Go

Sign and send mail to an AliasZero relay from a Go program, most often the contact form on your own website. It uses only the standard library and needs Go 1.22 or newer.

```
go get github.com/AlveeeRahman/AliasZero/clients/go@main
```

Install it from `main`. A Go module tag from v2 on needs `/v2` at the end of the module path, which this client doesn't have, so 2.1.1 has no Go module tag.

It does the same job as the JavaScript and Python clients next to it: the same HMAC signature, the same contact form checks and the same JSON answers, so one browser form can post to any of them. Keep it on the server, because it holds `ALIASZERO_SECRET`.

## A contact form in a few lines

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

The handler takes JSON or a URL-encoded form with `name`, `email`, `subject`, `message` and `website`, the honeypot field that people leave empty. In JSON, `fields` adds extra lines under the message. It answers:

| HTTP | Body | Meaning |
| --- | --- | --- |
| 200 | `{"ok":true,"status":"forwarded"}` | Sent, or `ignored` when the honeypot was filled |
| 400 | `{"ok":false,"errors":{"email":"..."}}` | A field is wrong. Nothing was sent |
| 422 | `{"ok":false,"error":"Your message was refused and was not sent. Please contact us another way."}` | AliasZero refused it for good, for example an unknown support address. The reason stays in the error that `OnResult` gets |
| 502 | `{"ok":false,"error":"..."}` | A server-side problem. Details stay in your logs |

A browser on another site can post only if its origin is in `AllowedOrigins`. Same-site posts pass, also behind a proxy that ends TLS.

## Your own handler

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

`client.Send(ctx, raw, to, from)` posts a raw RFC 5322 message you built yourself. `aliaszero.Sign` and `aliaszero.VerifySignature` expose the signature, and `client.Health(ctx)` checks `/healthz` on the relay's host.

## Try it with no mail at all

From the repository root, start the dev server, which runs the real relay with a fake mail sender, then the example:

```
go run ./cmd/aliaszero-devserver -listen 127.0.0.1:8099 &
cd clients/go
ALIASZERO_ENDPOINT=http://127.0.0.1:8099/inbound \
ALIASZERO_SECRET=aliaszero-dev-secret-do-not-use-in-production \
ALIASZERO_SUPPORT=support@example.com \
go run ./examples/contactform
```

Open http://127.0.0.1:8080 and send the form. `curl http://127.0.0.1:8099/_dev/outbox` shows the mail AliasZero would have sent you, with its `reply+` address.

## Before a form goes live

- Add a captcha and a rate limit. Anyone can type any address into a contact form.
- Keep the site on the same host as AliasZero if you can. Use `https://` for anything else. The client warns at start-up when the endpoint is plain http to another machine.

## Tests

`go test ./...` runs the unit tests. With `ALIASZERO_DEV_URL` set to a running dev server it also runs end to end against the real relay code. `scripts/ci.sh` at the repository root does both.

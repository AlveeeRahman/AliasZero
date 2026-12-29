# HTTP API

The server answers two requests, and a third when delivery events are on. The Email Worker makes the first, and the clients make the same call from your backend. [`api/openapi.yaml`](https://github.com/AlveeeRahman/AliasZero/blob/main/api/openapi.yaml) in the repository describes it in OpenAPI form.

| Request | What it does |
| --- | --- |
| `GET /healthz` | Answers `ok`. Use it to check the service is up. |
| `POST /inbound` | Takes one raw mail message, signed. |
| `POST /events/{service}` | Takes a sending service's delivery events. Only there when `ALIASZERO_EVENTS_SERVICE` is set, see [Delivery events](#delivery-events). |

The server listens on `127.0.0.1:8090` by default. Your web server maps the public path `/aliaszero/inbound` to `/inbound` and lets only Cloudflare reach it. A backend on the same host can post to `http://127.0.0.1:8090/inbound` directly.

## The request

The body is the raw message (`Content-Type: message/rfc822`), with the same size limit as Cloudflare Email Routing. Four headers go with it:

| Header | Value |
| --- | --- |
| `X-AliasZero-Timestamp` | The time of signing, in Unix seconds. |
| `X-AliasZero-From` | The envelope sender. |
| `X-AliasZero-To` | The envelope recipient, for example `support@example.com`. |
| `X-AliasZero-Signature` | The signature below, as 64 lower-case hex characters. |

`aliaszero safe resend` also sends a header of its own, covered by its signature, so a resend is never taken for the request before it. Clients and the Worker don't send it.

## The signature

The signature is HMAC-SHA256, keyed with `ALIASZERO_SECRET`, over four lines joined by a newline:

```text
<timestamp>
<envelope from>
<envelope to>
<hex SHA-256 of the body>
```

In symbols, with $K$ the secret, $ts$ the timestamp, $f$ and $r$ the envelope sender and recipient, and $B$ the body:

$$\sigma = \text{HMAC-SHA256}\Big(K,\ ts \,\Vert\, \text{LF} \,\Vert\, f \,\Vert\, \text{LF} \,\Vert\, r \,\Vert\, \text{LF} \,\Vert\, \text{hex}\big(\text{SHA-256}(B)\big)\Big)$$

The server acts on a post only when all three of these hold:

- The timestamp is within 5 minutes of the server's clock, either side.
- The signature matches. The comparison takes the same time no matter how many characters match.
- The same signature has not been seen before. A repeat gets `200 {"status": "duplicate"}` and nothing more is done.

Every client has `Sign` and `VerifySignature`, so you rarely write this yourself. The Go server, the Worker and all five clients (Go, JavaScript, PHP, Python and Ruby) check one shared test vector, `internal/server/testdata/signature.json`, so a client that signs differently fails its tests.

## Answers

Every answer is a small JSON object.

| Status | Body | Meaning |
| --- | --- | --- |
| 200 | `{"status": "forwarded"}` | A customer's mail went to you. |
| 200 | `{"status": "replied"}` | Your reply or start mail went to the customer. A start mail held for your confirmation also answers `replied`. The log line says which. |
| 200 | `{"status": "dropped"}` | Stopped on purpose, for example a mail loop, a duplicate delivery, or a bounce or read receipt to the support address. |
| 200 | `{"status": "duplicate"}` | This signed request was already handled. Nothing more was done. |
| 400 | `{"error": "missing headers"}` | The timestamp or recipient header is missing, or the timestamp isn't a whole number. |
| 401 | `{"error": "stale request"}` | The timestamp is more than 5 minutes off. Check both clocks. |
| 401 | `{"error": "bad signature"}` | The signature doesn't match. Check that both sides use the same secret. |
| 413 | `{"reject": "message too large"}` | Over the size limit. Refused for good. |
| 422 | `{"reject": "<reason>"}` | Refused for good. The reason is the text the sender's bounce carries. |
| 429 | `{"error": "too many messages from this sender"}` | One customer passed the hourly limit. Try again later. |
| 502 | `{"error": "temporary failure"}` | Something failed on the way, such as the database. Try again later. |
| 503 | `{"error": "busy"}` | Too much unchecked data at once, the replay set is full, or a first send of the same mail is still under way. |
| 503 | `{"error": "body not received in time"}` | The body took too long to arrive. |
| 503 | `{"error": "sending limit reached"}` | The daily send limit is reached. |

The 429 and 503 answers carry a `Retry-After` header. Only 413 and 422 mean "don't send this again". Everything else is safe to retry, which is why the Worker turns them into a temporary error for the sender's server.

## Reasons a mail is refused

A 422 carries one plain sentence. These are the ones you are most likely to meet. [Troubleshooting](troubleshooting.md) says what to do about each.

- this address only accepts replies from the mailbox owner
- unknown or expired conversation
- only the mailbox that wrote the held mail can confirm it
- this confirmation expired, write the mail again
- unknown or expired confirmation
- too many start mails were held for confirmation today, try again tomorrow
- the mail has no Message-ID, so it can't be held for your confirmation
- the mail provider refused the message, followed by the status code. A customer's bounce adds only the enhanced code, such as 5.1.1. Your own bounce adds the provider's text with addresses masked

## Delivery events

`POST /events/{service}` takes the webhook of one sending service: Resend, Postmark, Mailgun or SendGrid. It exists only when `ALIASZERO_EVENTS_SERVICE` names the service, and `{service}` must be that name. A permanent bounce, a spam complaint or a suppression from a customer's address stops later replies and start mails to that address, and you get one short note about it. An event about your own mailbox stops nothing: it is logged and listed in `aliaszero failures`. An event about a mail that went to several people in one transaction, as Resend reports a reply with people on Cc, stops no one, because it doesn't say which address it is about. An event seen before is ignored, so a service may send it again. A delivered event never undoes a stop. Your web server maps a public path such as `/aliaszero/events/` to `/events/`. The sending service's servers are not Cloudflare's, so this path must not sit behind the Cloudflare-only address check of `/aliaszero/inbound`. `deploy/Caddyfile.snippet` has a commented-out block for it. Behind Caddy or another proxy on the same host, also set `ALIASZERO_TRUSTED_PROXIES=127.0.0.1`, so the limit on failed checks counts each sender on its own and not every request as the proxy. `aliaszero doctor` warns when events are on without it.

### Checks

Every request must carry HTTP Basic auth with the user name `aliaszero` and `ALIASZERO_EVENTS_PASSWORD`. Put both in the webhook URL you give the service, for example `https://aliaszero:PASSWORD@mail.example.com/aliaszero/events/sendgrid`. The comparison takes the same time no matter how many characters match. After that the body is read and the service's own check runs. Resend and SendGrid sign the exact bytes received, and their signature is checked before any JSON is read. Mailgun puts its signature inside the JSON body, and it covers only a timestamp and a one-time token, not the event, so each token is honoured once.

| Service | Signature |
| --- | --- |
| `resend` | Standard Webhooks: `svix-id`, `svix-timestamp` and `svix-signature`, HMAC-SHA256 with the `whsec_` secret over the id, timestamp and body. |
| `postmark` | None. Postmark does not sign webhooks, so the password is the only check. |
| `mailgun` | The `signature` object in the body: hex HMAC-SHA256 with the webhook signing key over the timestamp and token. A token is honoured once, also after a restart, since tokens are kept in the database. |
| `sendgrid` | `X-Twilio-Email-Event-Webhook-Signature` and `X-Twilio-Email-Event-Webhook-Timestamp`: ECDSA P-256 over SHA-256 of the timestamp and body. |

For Resend and SendGrid the signed timestamp must also be within a few minutes of the server's clock. For Mailgun the window is wider and covers Mailgun's own retries, which is safe because a token is never honoured twice.

Resend and Mailgun report the Message-ID of the mail an event is about. Postmark and SendGrid report it only when the mail carried it for them, and AliasZero adds it only when `ALIASZERO_EVENTS_SERVICE` names that service. AliasZero reads it from Postmark's metadata key `aliaszero-msgid`, which a mail sets with the header `X-PM-Metadata-aliaszero-msgid`, and from SendGrid's unique argument `aliaszero_msgid`, which a mail sets in its `X-SMTPAPI` header. Both hold the Message-ID without angle brackets.

### Answers

| Status | Body | Meaning |
| --- | --- | --- |
| 200 | `{"status": "ok"}` | Taken. Also for an event type AliasZero does not act on, and for an event seen before, so the service does not send it again. |
| 400 | `{"error": "bad event"}` | The body is not the service's event format. A SendGrid body with a good signature gets 200 instead, and the log says it was dropped, because SendGrid would send it again for a long time. |
| 401 | `{"error": "bad credentials"}` | Basic auth is missing or wrong. The answer has a `WWW-Authenticate` header. |
| 401 | `{"error": "bad signature"}` | The signature is missing or doesn't match. Check the signing key. |
| 401 | `{"error": "stale request"}` | The signed timestamp is too far from the server's clock. Check the clock. |
| 404 | `{"error": "not found"}` | The path names another service than the one set up. |
| 406 | `{"error": "bad event"}` or `{"error": "signature used before"}` | Mailgun only: refused for good. Mailgun stops retrying on 406. |
| 413 | `{"error": "body too large"}` | Larger than any service sends. |
| 500 | `{"error": "try again"}` | An event could not be recorded, for example the database was busy. The service sends it again. |
| 503 | `{"error": "busy"}` | Too much unchecked data at once, or the same Mailgun request is being handled right now. Try again later. |

SendGrid posts many events in one request. Each is handled on its own, and one that is not a valid event is skipped so the rest still count. When one fails to be recorded the whole request gets 500, and the events already recorded are ignored when SendGrid sends it again.

# HTTP API

The server answers two requests. The Email Worker makes the first, and the clients make the same call from your backend. [`api/openapi.yaml`](https://github.com/AlveeeRahman/AliasZero/blob/main/api/openapi.yaml) in the repository describes it in OpenAPI form.

| Request | What it does |
| --- | --- |
| `GET /healthz` | Answers `ok`. Use it to check the service is up. |
| `POST /inbound` | Takes one raw mail message, signed. |

The server listens on `127.0.0.1:8090` by default. Your web server maps the public path `/aliaszero/inbound` to `/inbound` and lets only Cloudflare reach it. A backend on the same host can post to `http://127.0.0.1:8090/inbound` directly.

## The request

The body is the raw message (`Content-Type: message/rfc822`), at most 25 MiB, the same limit as Cloudflare Email Routing. Four headers go with it:

| Header | Value |
| --- | --- |
| `X-AliasZero-Timestamp` | The time of signing, in Unix seconds. |
| `X-AliasZero-From` | The envelope sender. |
| `X-AliasZero-To` | The envelope recipient, for example `support@example.com`. |
| `X-AliasZero-Signature` | The signature below, as 64 lower-case hex characters. |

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
- The same signature has not been seen before. A repeat gets `200 {"status": "duplicate"}` and nothing more is done. The server remembers each signature for at least 10 minutes, twice the clock window, and holds up to 20,000.

Every client has `Sign` and `VerifySignature`, so you rarely write this yourself. The Go server, the Worker and all three clients check one shared test vector, `internal/server/testdata/signature.json`, so a client that signs differently fails its tests.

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
| 413 | `{"reject": "message too large"}` | Over 25 MiB. Refused for good. |
| 422 | `{"reject": "<reason>"}` | Refused for good. The reason is the text the sender's bounce carries. |
| 429 | `{"error": "too many messages from this sender"}` | One customer passed the hourly limit. Try again later. |
| 502 | `{"error": "temporary failure"}` | Something failed on the way, such as the SMTP provider. Try again later. |
| 503 | `{"error": "busy"}` | Too much unchecked data at once, the replay set is full, or a first send of the same mail is still under way. |
| 503 | `{"error": "body not received in time"}` | The body took longer than 30 seconds to arrive. |
| 503 | `{"error": "sending limit reached"}` | The daily send limit is reached. |

The 429 and 503 answers carry a `Retry-After` header. Only 413 and 422 mean "don't send this again". Everything else is safe to retry, which is why the Worker turns them into a temporary error for the sender's server.

## Reasons a mail is refused

A 422 carries one plain sentence. These are the ones you are most likely to meet. [Troubleshooting](troubleshooting.md) says what to do about each.

- this address only accepts replies from the mailbox owner
- unknown or expired conversation
- your mail provider does not sign the To header of your mail, so this reply can't be tied to this address
- only the mailbox that wrote the held mail can confirm it
- this confirmation expired, write the mail again
- unknown or expired confirmation
- too many start mails were held for confirmation today, try again tomorrow
- the mail has no Message-ID, so it can't be held for your confirmation
- the mail provider refused the message, followed by the status code. A customer's bounce adds only the enhanced code, such as 5.1.1. Your own bounce adds the provider's text with addresses masked

## Delivery events

With `ALIASZERO_EVENTS_SECRET` set, the server also takes `POST /events` from your mail provider. It checks the Standard Webhooks signature: the `svix-id`, `svix-timestamp` and `svix-signature` headers (or the same names starting `webhook-`), an HMAC-SHA256 over `id.timestamp.body` with the secret after `whsec_`, and a timestamp at most 5 minutes off. The body is Resend's event JSON, at most 256 KiB.

| Answer | Meaning |
| --- | --- |
| 200 | Taken, or an event type the relay ignores. |
| 400 | The body is not JSON. |
| 401 | No good signature, or the timestamp is too old. |
| 413 | The body is too large. |
| 500 | The database failed. The provider sends the event again. |

Without the setting, `/events` answers 404.


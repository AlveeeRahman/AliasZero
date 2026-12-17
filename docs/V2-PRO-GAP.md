# AliasZero v2: gaps against paid mail services

Note: written when 2.0 still sent through an SMTP relay. 2.0.0 now delivers mail itself on port 25, from your server or through an exit server. See `docs-src/sending.md` for what shipped.

Status: outline for review. Nothing here is built yet. Code changes start only after the owner approves this outline.

## The result

AliasZero already does the hard part that most alias services skip. Owner replies are accepted only with an aligned DKIM signature, not just a matching From address. Stored mail is sealed. Retries, null senders and auto-replies follow the RFCs.

An expert would still spot five gaps in the first hour:

1. Spam is forwarded under our own domain with no scoring first.
2. Bounces and complaints that happen after the provider accepts a message never come back to the relay.
3. Mail that fails DMARC is labelled, not held.
4. One install serves one domain.
5. There is no way to see what the relay did, apart from logs.

Each one has a fix plan below. The fixes use only open source tools or the free parts of services AliasZero already relies on.

## How this was checked

- Code: branch `zero_v2` at commit `3933268`. Every "has it" below points at a file and line.
- Sources: RFCs and the vendors' own pages, read on 13 December 2026. A claim that could not be checked against a primary page is marked UNVERIFIED.
- Compared with: SimpleLogin, addy.io, Fastmail Masked Email, Hostinger and Titan mail plans, Google Workspace forwarding, and Postfix with PostSRSd.

One correction to the earlier notes: the relay sends through the provider's SMTP submission service (`internal/smtpout/smtp.go:37`), not its HTTPS API.

## Where AliasZero already matches or beats paid services

| Area | What the code does | Evidence |
|---|---|---|
| Owner reply proof | Reply accepted only with an aligned DKIM signature that covers From, Date, Message-ID and To. Replies older than 7 days are refused. SimpleLogin and addy check the sending address, not a signature. | `internal/relay/relay.go:908`, `relay.go:648` |
| DMARC-safe forwarding | From and Reply-To are rewritten to a per-thread reply address on our domain, so forwarded mail aligns with our own SPF and DKIM. No SRS needed, because the relay sends a new message instead of passing the old envelope on. | `relay.go:452`, `relay.go:555` |
| Reply address strength | 100 random bits per thread, stored sealed with AES-256-GCM and found through an HMAC index. | `relay.go:203` |
| Retry semantics | Temporary failure makes the Cloudflare Worker throw, which Cloudflare turns into a 4xx so the sender's server retries. Permanent failure uses `setReject`, a 5xx. This matches Cloudflare's own handler rules. | `workers/inbound/worker.js:100`, `worker.js:122`, `relay.go:267` |
| Loops and null senders | Delivery reports, empty envelope senders, `mailer-daemon` and `postmaster` are dropped (RFC 5321 section 4.5.5). Auto-replies are detected by `Auto-Submitted` and `Precedence` (RFC 3834). The relay's own notes carry `Auto-Submitted: auto-generated`. | `relay.go:370`, `relay.go:378`, `relay.go:1116`, `confirm.go:147` |
| Header rules | Headers that RFC 5322 section 3.6 allows once are checked for duplicates on owner replies. Long ids are cut at 900 characters and folded lines stay under 998. | `relay.go:645`, `message.go:110` |
| SMTP smuggling | Bare CR and LF are turned into CRLF before sending. | `internal/smtpout/smtp.go:124` |
| Transport | TLS 1.2 minimum, STARTTLS required on any port other than 465. | `smtp.go:39`, `smtp.go:85` |
| Replay of signed posts | Worker posts are HMAC-signed with a timestamp, 5 minute skew limit and a replay cache. | `internal/server/server.go:29`, `server.go:136` |
| Abuse limits | Hourly cap per customer address, daily send cap per kind, daily cap on confirm notes. | `relay.go:414`, `relay.go:239` |

Size limit: 25 MiB in, the same as Cloudflare Email Routing (`server.go:26`). Hostinger allows 50 MB in and 35 MB out. This is a limit of the inbound service, not a gap we can close alone.

## The gaps, ranked by what an expert notices first

Legend: **Has it**, **Partial**, **Missing**.

### 1. No spam or abuse scoring before forwarding (Missing)

What the code does: every message that passes Cloudflare's checks is forwarded and re-sent under our domain (`relay.go:520`). There is no content score, no RBL lookup and no virus scan.

Why an expert cares: the forward is sent as us. Every spam message we pass on counts against our domain's spam rate. Google asks all senders to stay under 0.3% and ideally under 0.1% ([Google sender guidelines](https://support.google.com/a/answer/81126)). Google's guide for forwarders says to filter spam before forwarding ([Google forwarding best practices](https://support.google.com/a/answer/175365)). SimpleLogin runs SpamAssassin and addy.io runs rspamd for this reason.

Fix plan:
- Add an optional scoring step that calls rspamd (Apache 2.0) over its HTTP API before forwarding. Off by default, one setting to turn on.
- Three outcomes: forward, forward with a `Spam:` subject tag, or hold. Held mail goes to a quarantine table the owner can release.
- Fail open with a log line if rspamd is down, so mail is never lost because the scanner is.
- Virus scanning through ClamAV is a second, separate option, because it needs about 1 GB of memory.

### 2. Bounces and complaints after acceptance never reach the relay (Missing)

What the code does: the relay sees only the SMTP reply from the provider (`smtp.go:37`). If the provider accepts a message and the recipient's server later bounces it, or the recipient marks it as spam, nothing tells the relay or the owner.

Why an expert cares: this is the first thing a mail host checks. Without it you keep sending to dead addresses and to people who complained, and the provider will suspend the account. SimpleLogin and addy.io both show failed deliveries to the user. Titan caps bounces per mailbox per hour and per day.

What the provider offers: Resend sends webhook events including `email.bounced`, `email.complained`, `email.delivery_delayed`, `email.failed` and `email.suppressed`, each with an `svix-id` header for dedupe ([Resend event types](https://resend.com/docs/dashboard/webhooks/event-types)).

Fix plan:
- Add a `/events` endpoint that checks the webhook signature, drops repeats by `svix-id` and records the event against the thread.
- Hard bounce or complaint: mark the customer address as suppressed, stop sending to it, and send the owner one short note.
- Soft bounce and delay: record only, show in the status view (gap 5).
- Keep it provider-neutral behind a small interface, so a user running their own Postfix can feed DSNs (RFC 3464) into the same table later.

### 3. Mail that fails DMARC is labelled, not held (Partial)

What the code does: if Cloudflare's topmost `Authentication-Results` says DMARC did not pass, the forward's display name starts with `Unverified:` (`relay.go:553`, `relay.go:591`). The message is still forwarded.

How bad it is: smaller than it looks. Cloudflare Email Routing already rejects mail that fails both SPF and DKIM and mail whose domain publishes a DMARC reject or quarantine policy ([Cloudflare postmaster page](https://developers.cloudflare.com/email-routing/postmaster/)). What gets through is mail from domains with `p=none` or no DMARC record. That is still where most spoofing of small businesses happens.

Fix plan:
- New setting with three choices: `label` (today), `hold`, `reject`. Default stays `label` so nothing changes for current users.
- `hold` puts the message in the same quarantine as gap 1 and sends the owner a short note.
- Base the check on DMARC as now published in RFC 9989, which replaced RFC 7489's `pct`, `rf` and `ri` tags and added `np` ([dmarc.org](https://dmarc.org/)).

### 4. One domain per install (Missing)

What the code does: one `ALIASZERO_DOMAIN` (`internal/config/config.go:129`). Several aliases and inboxes are supported, but all on one domain.

Why an expert cares: every paid host sells many domains and many mailboxes from one system. A founder comparing products asks "how many customers can one server carry" early.

Fix plan:
- Move domain settings from environment variables into the sealed store: domain, aliases, owners, inbox per alias, limits.
- Keep the environment variables as the way to set up the first domain, so a one-domain install stays as simple as today.
- Per-domain DNS check command that prints what is missing (MX, SPF, DKIM, DMARC, MTA-STS, TLS-RPT), the way addy.io's domain page does.
- This is the largest change on the list. It should come after gaps 1 to 3.

### 5. No way to see what the relay did (Missing)

What the code does: `/healthz` and structured logs with redaction (`server.go:63`). No metrics, no list of failed deliveries, no DMARC report handling.

Fix plan:
- `/metrics` in Prometheus text format: messages in, forwarded, held, refused, sent, provider errors, bounces, complaints. Counts only, no addresses.
- A small owner page or CLI command listing the last failed deliveries and held messages, with addresses masked.
- Optional parsing of DMARC aggregate reports (`rua`) sent to a report address, so the owner can see who sends as their domain.

### 6. Group conversations become one-to-one (Partial)

What the code does: a forward goes to one inbox, and the owner's reply goes only to the original customer (`relay.go:771`, `relay.go:812`). People on the customer's Cc are not carried into the thread.

Why an expert cares: support mail often has a customer's colleague or manager on Cc. Google Groups and shared inboxes keep them.

Fix plan:
- Store the customer's Cc list with the thread, each with its own reply address.
- Owner replies go to the customer and to those Cc addresses, never to anyone the owner adds who was not in the thread.
- Cap recipients per message. Hostinger caps at 100 and Resend at 50 per send, so a cap of 20 is safe.

### 7. Mailing list headers are dropped (Missing)

What the code does: the forward copies only content headers (`message.go:91`). `List-Id`, `List-Unsubscribe` and `List-Unsubscribe-Post` are lost.

Why it matters: newsletters sent to a support address lose their unsubscribe button. Mail clients also use `List-Id` to file mail. Google requires one-click unsubscribe (RFC 8058) from bulk senders. Resend accepts these as custom headers ([Resend SMTP docs](https://resend.com/docs/send-with-smtp)).

Fix plan:
- Copy `List-Id`, `List-Unsubscribe` and `List-Unsubscribe-Post` through on forwards, when the original message's DKIM signature covered them, so we never pass on a forged unsubscribe link.

### 8. A small window for duplicate sends (Partial)

What the code does: repeats are dropped by Message-ID or content hash, and an in-flight map stops two copies at once (`relay.go:396`). The record is written after the provider accepts the send (`relay.go:520`, `relay.go:534`). If the process stops between those two lines, the sender's retry sends a second copy.

Fix plan: send a `Resend-Idempotency-Key` header built from the dedupe key, which the provider honours over SMTP ([Resend SMTP docs](https://resend.com/docs/send-with-smtp)). For other providers, write a "sending" record first and finish it after.

### 9. MIME edge cases (Partial)

What the code does: nested parts are cleaned to a depth of 20 (`internal/relay/scrub.go:54`). Go's `net/smtp` adds `BODY=8BITMIME` and `SMTPUTF8` only when the server offers them.

What is missing:
- If a provider does not offer 8BITMIME (RFC 6152), 8-bit bodies are sent anyway. There is no step that re-encodes them as quoted-printable.
- Body lines over 998 characters are not checked (RFC 5322 section 2.1.1).
- Non-ASCII addresses need SMTPUTF8 (RFC 6531) at every hop. Today a refusal comes back as a send error with no clear message.

Fix plan: before sending, re-encode any 8-bit or over-long part as quoted-printable when the server lacks 8BITMIME or a line is too long. Return a plain error message for SMTPUTF8 refusals. Add test cases for each.

### 10. Alias states and sender blocks (Missing)

What the code does: an alias is on or off by configuration. There is no per-sender block.

What others do: Fastmail Masked Email has `pending`, `enabled`, `disabled` and `deleted` states. SimpleLogin lets a user block one contact.

Fix plan: add `disabled` (refuse with 5xx) and `paused` (hold) states per alias, plus a per-sender block list. Both live in the sealed store.

## Things we should not build

- **ARC sealing.** An IETF draft dated 21 October 2026 proposes moving ARC to Historic and says new deployments are discouraged ([draft-ietf-dmarc-arc-to-historic](https://datatracker.ietf.org/doc/draft-ietf-dmarc-arc-to-historic/)). It is still a draft. Our rewrite-and-resign design does not need ARC, because forwards are aligned to our domain.
- **SRS.** Only needed when the old envelope sender is passed on. AliasZero sends a new message from its own address, so SPF passes without it.
- **Our own outbound queue.** By design the sender's server keeps the message and retries on our 4xx. Cloudflare does not queue or retry inside Email Routing, so the sender's queue is the queue ([Cloudflare postmaster page](https://developers.cloudflare.com/email-routing/postmaster/)). This should be stated in the docs so an expert reads it as a choice.

## Handled elsewhere

- MTA-STS, TLS-RPT and per-hop TLS (including ML-KEM): the separate encryption work. `docs/SETUP.md` and `docs/ENCRYPTION.md` cover setup today.
- WordPress, Shopify and Django compatibility: the separate backend work.

## Suggested build order

1. Bounce and complaint events (gap 2), because it protects the sending account.
2. Spam scoring and quarantine (gap 1), sharing the quarantine with gap 3.
3. DMARC hold option (gap 3).
4. Metrics and failed-delivery view (gap 5).
5. Idempotency key, list headers, MIME downgrade (gaps 8, 7, 9). Each is small.
6. Cc threads and alias states (gaps 6, 10).
7. Many domains per install (gap 4).

Each step ships on its own branch with tests and `scripts/ci.sh` passing.

## Sources

- RFC 5321 SMTP, RFC 5322 message format, RFC 6376 DKIM, RFC 7208 SPF, RFC 9989 DMARC, RFC 8617 ARC, RFC 3464 DSN, RFC 3834 automatic responses, RFC 6152 8BITMIME, RFC 6531 SMTPUTF8, RFC 2045 to 2049 MIME, RFC 2369 and RFC 8058 list headers, RFC 8461 MTA-STS, RFC 8460 TLS-RPT.
- Google sender guidelines: https://support.google.com/a/answer/81126
- Google forwarding best practices: https://support.google.com/a/answer/175365
- Microsoft Outlook.com sender rules (5,000 a day, enforced from 5 May 2025, error `550 5.7.515`): https://techcommunity.microsoft.com/blog/microsoftdefenderforoffice365blog/strengthening-email-ecosystem/4399730
- Cloudflare Email Routing postmaster: https://developers.cloudflare.com/email-routing/postmaster/
- Resend webhook event types: https://resend.com/docs/dashboard/webhooks/event-types
- Resend SMTP: https://resend.com/docs/send-with-smtp
- DMARC status: https://dmarc.org/
- ARC to Historic draft: https://datatracker.ietf.org/doc/draft-ietf-dmarc-arc-to-historic/

## Not verified

- Whether Gmail adds ARC seals when it forwards. Google's forwarding page does not say so.
- The exact format addy.io uses for its bounce addresses.
- Whether SimpleLogin turns off an alias by itself after repeated bounces.
- The return-path domain Resend uses for SMTP sends.
- Whether RFC 9989 formally obsoletes RFC 7489. dmarc.org describes the change but the page read did not say "obsoletes".

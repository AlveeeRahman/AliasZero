# Version 2 features from the gap list

This file lists only what is built and tested on `zero_v2`, one entry per item from [V2-PRO-GAP.md](V2-PRO-GAP.md). Each entry names the tests that cover it. Items still open stay in the gap list.

## Spam scoring with rspamd (gap 1)

Off by default. `ALIASZERO_SPAM_URL` turns it on. Free and self-hosted, no outside service.

- Each customer mail goes to rspamd's `POST /checkv2` with `From` (envelope sender) and `Rcpt` (support address) headers, before it is forwarded. One check has a 10 second limit and a 1 MiB answer limit.
- `add header`, `rewrite subject`, `soft reject` and `reject` are spam. The forward gets `X-Spam: Yes`, `X-AliasZero-Spam` with the score, the required score, the action and up to 5 rules that added most, and `[Spam]` before the Subject once. Rule names are kept to letters, digits and `_`, so the scanner can't add text to a header.
- `ALIASZERO_SPAM_ACTION=reject` refuses mail rspamd says to reject, and the sender gets a bounce. Everything milder is labelled. The default, `label`, refuses nothing.
- A failed, slow or bad answer forwards the mail unlabelled and counts `spam-check-failed`. Labelled and refused mail is counted too.
- Owner replies are not scored.
- `ALIASZERO_SPAM_URL` takes plain `http` only to `localhost`, `127.0.0.1` or `::1`, and no user name, query or fragment.
- Not done: the sending server's IP is not passed to rspamd, so IP rules don't fire. There is no hold folder on the server.

Tests: `internal/spam` (fake rspamd over HTTP: verdict, top rules, skipped mail, bad and missing answers, unreachable scanner, address checks), `internal/relay/spam_test.go`, `internal/config` (`ALIASZERO_SPAM_URL`, `ALIASZERO_SPAM_ACTION`).

## Bounces and spam complaints (gap 2)

Off by default. `ALIASZERO_EVENTS_SECRET` turns it on.

- `POST /events` takes the mail provider's signed delivery events. The signature is checked the Standard Webhooks way, with `svix-` or `webhook-` headers, HMAC-SHA256 over `id.timestamp.body`, a 5 minute window, and any of several `v1` signatures accepted so a secret can be rotated. Resend's event body is read.
- A permanent bounce, a spam complaint or a provider suppression stops replies and starts to that customer address. The owner's mail app gets the reason back, without the address. Mail from the customer still reaches the owner.
- The owner gets one short note per stopped address, from the support address, marked `Auto-Submitted: auto-generated`, at most 20 in 24 hours.
- A bounce from an owner mailbox or forward address is only logged.
- Events for mail from another domain on the same provider account, temporary delays and deliveries stop nothing.
- Each event id is acted on once, so the provider's retries do nothing more.
- Stopped addresses are sealed in the database with a blind index, like every other address, and `aliaszero key rotate` re-seals them.
- `aliaszero suppressed` lists them, masked. `aliaszero unsuppress ADDRESS` allows one again.

Tests: `internal/webhook` (signature and parsing), `internal/relay/suppress_test.go`, `internal/server/events_test.go`, `internal/store/suppress_test.go` and the reseal tests in `internal/store/keys_test.go`, `internal/config` (`ALIASZERO_EVENTS_SECRET`).

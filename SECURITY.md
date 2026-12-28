# Security

AliasZero carries your customers' mail and sends replies in your support address's name, so this page says what it protects, what it does not, and how to report a problem.

## Reporting a vulnerability

Please report privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**, or go straight to <https://github.com/AlveeeRahman/AliasZero/security/advisories/new>. Don't open a public issue, pull request or discussion for anything that could be misused.

Say what you found, which commit or release you looked at (`aliaszero version` prints it), and how to reproduce it. A small test that fails is the most useful thing you can send. You'll get an answer in the advisory thread, and the fix credits you there unless you'd rather not be named.

## What AliasZero does

- **Only your mailboxes can send as support.** A message to a reply address goes out only when its From address is in `ALIASZERO_OWNERS` and it carries a valid DKIM signature whose domain matches that From address. A forged From fails the DKIM check, and so does a message changed after your provider signed it.
- **A signed reply can't be reused.** Your provider's DKIM signature must cover Date, Message-ID and To, and the reply or start address the mail arrived at must be in the signed To, or in a Cc the signature covers. An unsigned To or Cc added on top can't carry it. Outlook is the one exception, below. The reply must also be recently dated, and it is sent only once.
- **Reply addresses can't be guessed.** Each conversation gets a random token of 100 bits, and a token works only for its own customer.
- **Your address doesn't leak through headers.** The message sent to the customer is rebuilt from scratch. Only the MIME headers of your reply are kept, and every header that could name you is dropped. Threading ids are mapped to ids the customer has already seen.
- **Your address doesn't leak through the body either.** By default your owner addresses are replaced with the support address in quotes and signatures (`ALIASZERO_LEAK_POLICY`).
- **No header injection or SMTP smuggling.** Every value AliasZero writes is cleaned of line breaks, and line endings in the body are normalised before SMTP.
- **You see who really wrote.** A forward shows the sender's real address next to their name, and is labelled when Cloudflare's own check says DMARC failed. The mail is still forwarded.
- **Only the Worker can post mail.** Each post carries an HMAC-SHA256 signature over a timestamp, the envelope and the body. Old or repeated posts are refused, and the web server takes the post only from Cloudflare's addresses.
- **TLS on every hop.** The Worker posts only to https and never follows a redirect. The SMTP sender refuses to send without TLS 1.2 or later.
- **Minimal, sealed storage.** Message bodies and subjects are kept only for mail that is held or waiting, always sealed, and conversations expire. Customer addresses, names and tokens are sealed with AES-256-GCM. Logs mask addresses and tokens.
- **Limits.** A per-customer hourly limit and a daily send cap keep abuse and bills down. The daily cap counts forwards of customer mail and your own replies separately, so strangers can't use up your ability to answer. Both can be changed or turned off.
- **Optional PGP encryption.** Forwards can be encrypted to your public key, and replies to customers whose key is known. From version 2 the relay can also hold its own key, so mail encrypted to the support and reply addresses is opened, cleaned and encrypted again. Its subkeys change on a timer and old secret parts are deleted. See [docs/ENCRYPTION.md](docs/ENCRYPTION.md).
- **Key lookups can't be turned against your network.** A WKD lookup uses https only and refuses private, local and reserved addresses, checked on the address actually dialled.
- **The Worker never sends mail around the relay silently.** If the relay is down, misconfigured or doesn't answer in time, the Worker by default tells the sender's server to retry later. Only with `ALIASZERO_FALLBACK=forward-unsafe` does a copy go straight to your inbox, and it says why in an `X-AliasZero-Fallback` header. `ALIASZERO_FALLBACK=off` refuses the mail instead. Only the relay's own refusals (413 and 422) bounce for good, never another 4xx from a proxy in front of it.

A check that depends on an outside service (DNS, WKD, DMARC results) only warns. It never stops normal mail.

## What AliasZero does not do

- **It only removes your addresses from the body.** Your typed name, phone number, "Sent from my iPhone" and your provider's footer go to the customer as written. Inside a part encrypted to a key other than the relay's it can't remove anything, so from version 2 such a reply is refused by default (`ALIASZERO_ENCRYPTED_REPLIES`).
- **It doesn't hide that the customer wrote to you.** Your mailbox provider and Cloudflare see every message, as they do today.
- **AliasZero's own encryption is not end to end.** Without PGP, the receiving mail provider sees the mail in clear once it arrives, as with any mail. Version 2.0 dropped the relay key, and it stays off by default. If you turn it back on, the server running AliasZero opens the mail to clean it, so whoever runs that server can read it. Mail is end to end only when you encrypt to the customer's own key in your mail app and set `ALIASZERO_ENCRYPTED_REPLIES=pass`, and then AliasZero can't clean it.
- **It doesn't filter spam.** Cloudflare Email Routing's own checks run first, and everything that passes them is forwarded.
- **It trusts your mailbox provider's DKIM.** Someone who signs in to your mailbox can reply as support.
- **It doesn't send Cc or Bcc.** A reply goes only to the customer of that conversation.

## Known limits

- The Cloudflare-only rule, the TLS mode and Authenticated Origin Pulls are settings in your own Cloudflare account and web server. The code can't set them. [docs/DEPLOY_CHECKLIST.md](docs/DEPLOY_CHECKLIST.md) lists them with safe defaults.
- When the relay is down, the Worker by default (`ALIASZERO_FALLBACK=retry`, since 1.6) tells the sender's server to try again later, so customer mail arrives late but through the relay. Only `forward-unsafe` sends customer mail straight to your inbox, and a reply to that copy would come from your private address.
- Outlook.com and Microsoft 365 don't sign the To header, so nothing in their signature ties a mail to the address it was sent to. Their replies are accepted by default when Microsoft made the signature, because many people answer from Outlook. The cost: anyone who holds a recent signed Outlook mail of yours (one you sent them, for example) and knows one of your `reply+` addresses can change the mail's To to that address, and AliasZero sends it to that conversation's customer as support, while the mail's Date is within 7 days. Reply addresses are secret: only your mailbox gets them. The bounce address a customer may see as Return-Path holds a different token, which opens nothing but bounce handling. Each mail goes out at most once, also when copies arrive at the same moment. `ALIASZERO_ALLOW_OUTLOOK=0` refuses Outlook replies and closes this. `ALIASZERO_ALLOW_UNSIGNED_TO=1` opens the same gap for every other provider that doesn't sign To. iCloud signs To but not Cc, so an iCloud reply needs the reply address in To, and others can stay in Cc.
- Start addresses are not secret: anyone can write `reply+new.` and any address. So since 1.7, a mail to a start address whose signature doesn't cover To (Outlook, Microsoft 365, or any provider let in by `ALIASZERO_ALLOW_UNSIGNED_TO=1`) is not sent at once. AliasZero keeps it and mails you a note at the address that wrote it, naming the person and the subject. Your reply to that note sends the mail. The note's reply address holds 128 random bits, works once, for 24 hours, and only from the mailbox that wrote the held mail. Automatic answers, such as an out-of-office reply, don't count. One mail can be held for one start address only, and at most 20 notes go out a day (`ALIASZERO_CONFIRM_DAILY_LIMIT`). Someone holding a copy of your mail can make AliasZero send you a note, but can't make it send your mail. `ALIASZERO_OUTLOOK_START=refuse` refuses such mail instead. Until you confirm or the hold ends, the held mail is stored sealed in the database, and it is deleted when it is sent or at the first daily clean-up after the hold ends.
- AliasZero runs as one process with one SQLite file. It is built for a small support desk, not for high volume.

## Hardening

- Protect every owner mailbox with two-step sign-in, because DKIM from that mailbox is what lets a reply out.
- Turn on PGP for forwards if your mailbox provider shouldn't read customer mail in clear.
- Keep `ALIASZERO_FALLBACK=retry`, the default. Don't use `forward-unsafe` if keeping your address private matters, because its copies arrive without a `reply+` address. `off` bounces customer mail during an outage instead of holding it.
- Back up the database key. Without it the database can't be read.

## Supply chain

Releases 1.0 to 1.5 were built by the `release` workflow from a tagged commit with GoReleaser, and carry `SHA256SUMS` and a Sigstore build provenance bundle (`aliaszero-<version>.intoto.jsonl`, also registered as a GitHub attestation). The 1.6, 1.7 and 2.0 downloads were built from the tagged commit with the same build settings and carry `SHA256SUMS` but no provenance bundle. Every GitHub Action is pinned to a full commit and runs with read-only permissions unless a job needs more. Dependabot proposes updates to the Go modules, the npm and pip packages and the Actions every week. CodeQL analyses the Go, JavaScript, TypeScript and Python code and the workflows. Go fuzz targets cover the message parser, the header scrubber, log redaction and the PGP key parser. The OpenSSF Scorecard workflow reviews the repository on every change to `main`, and `scripts/ci.sh` runs a gitleaks scan of the whole history.

Go dependencies are pinned in `go.sum`, and the JavaScript packages in their npm lockfiles.

## Supported versions

Only the latest release, and the latest commit on `main`, get fixes.

A high-level map of the attacks AliasZero plans for, against MITRE ATT&CK and D3FEND, is in [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md).

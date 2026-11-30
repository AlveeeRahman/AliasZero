# Security

## What AliasZero does

- **Only your mailboxes can send as support.** A message to a reply address goes out only when its From address is in `ALIASZERO_OWNERS` and it carries a valid DKIM signature whose domain matches that From address. A forged From fails the DKIM check. A message edited after your provider signed it fails too. A reply with a second From header, a broken header line, or extra copies of To, Date, Subject or Message-ID is refused, because each could make the signature vouch for something other than what AliasZero reads.
- **A signed reply cannot be reused.** It must be addressed to its own conversation's reply address, be dated within the last 7 days, and is sent only once.
- **Reply addresses cannot be guessed.** Each thread gets 20 random base32 characters (100 bits). A token only works for its own customer.
- **Your address does not leak through headers.** The message sent to the customer is rebuilt. It keeps only the MIME headers of your reply (Mime-Version, Content-Type, Content-Transfer-Encoding, Content-Language) and AliasZero writes everything else. Received, DKIM-Signature, Return-Path, X-Mailer, X-Gm-* and your provider's own Message-ID are all dropped. References are mapped to ids the customer has seen, and ids from your side are left out.
- **No header injection.** Every value AliasZero writes has CR and LF removed. Bare CR and LF in the body are turned into CRLF before SMTP, so a message cannot end early (SMTP smuggling).
- **Your address does not leak through the body either.** By default your owner addresses are replaced with the support address in quotes and signatures, in plain, quoted-printable, base64 and HTML parts (`ALIASZERO_LEAK_POLICY=rewrite`). `block` refuses the reply instead, and `off` turns this off.
- **You see who really wrote.** A forward shows the sender's real address next to their name, and says where replies go when the customer set a different Reply-To. When Cloudflare's own check says DMARC failed, the name starts with "Unverified:". The mail is still forwarded. `ALIASZERO_SENDER_NOTICE=off` shows only the name.
- **Only the Worker can post mail.** The endpoint checks an HMAC-SHA256 signature over the timestamp, both envelope addresses and the SHA-256 of the body, with a shared secret. Requests older than five minutes are refused, and a request seen before is not handled twice. Caddy only accepts the request from Cloudflare's addresses, and only on `/aliaszero/inbound`.
- **Mail loops are dropped.** A message that claims to come from your own domain to the support address is not forwarded.
- **TLS only.** The SMTP sender refuses to send without TLS 1.2 or later.
- **Minimal, sealed storage.** No bodies or subjects are kept, and threads expire after `ALIASZERO_KEEP_DAYS`. Customer addresses, names and tokens are sealed with AES-256-GCM. Logs mask addresses and tokens.
- **Limits.** At most `ALIASZERO_RATE_PER_HOUR` new messages per customer per hour (default 20) and `ALIASZERO_DAILY_SEND_LIMIT` sends per day (default 500). 0 turns either off.
- **Optional PGP encryption.** With `ALIASZERO_PGP=on`, forwards to you are encrypted to your public key, and replies are encrypted to customers who publish a key through WKD. A key that can't be used, or a lookup that fails, only logs a warning, and the mail goes out plain as before. See [docs/ENCRYPTION.md](docs/ENCRYPTION.md).
- **Key lookups can't be turned against your network.** A WKD lookup uses https only, refuses any private, local or reserved address (checked on the address actually dialled, so DNS rebinding doesn't help), follows at most 3 redirects and only to https, and reads at most 256 KB within 5 seconds.
- **The Worker never sends mail around the relay silently.** If the relay is down, busy or misconfigured, the copy that goes straight to `FALLBACK_TO` carries an `X-AliasZero-Fallback` header with the reason. `ALIASZERO_FALLBACK=off` refuses the mail instead. The Worker never follows a redirect.

## What AliasZero does not do

- **It only removes your addresses from the body.** Your typed name, phone number, "Sent from my iPhone" and your provider's footer go to the customer as written. Set your mailbox signature to the one you want customers to see. Inside an encrypted part AliasZero can't remove anything, see [docs/ENCRYPTION.md](docs/ENCRYPTION.md).
- **It does not hide that the customer wrote to you.** Your provider and Cloudflare see every message, as they do today.
- **Without PGP, mail is not encrypted end to end.** The SMTP provider then sees outgoing mail in clear unless you encrypt it in your mail app. With PGP on, the subject, From, To and date still stay readable, as in all PGP/MIME mail. Mail that is already encrypted passes through unchanged. See [docs/ENCRYPTION.md](docs/ENCRYPTION.md).
- **It does not filter spam.** Cloudflare Email Routing's own checks run first. Everything that passes them is forwarded.
- **It trusts your mailbox provider's DKIM.** If someone signs in to your Gmail, they can reply as support. Protect the owner mailboxes with two-step sign-in.
- **It does not send Cc or Bcc.** A reply goes only to the customer of that thread.

The full threat model, with the attacks AliasZero plans for and the test behind each defence, is in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Reporting a problem

Please report security problems privately, through GitHub's private vulnerability reporting: open the repository's **Security** tab and press **Report a vulnerability**. Don't open a public issue, pull request or discussion for a security problem.

Say what you found, which commit you looked at, and how to reproduce it. A small test that fails is the most useful thing you can send. Only the latest commit on `main` gets fixes.

The repository runs no hosted CI. Every check runs locally with `scripts/ci.sh`, including a gitleaks scan of the whole git history.

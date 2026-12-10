# AliasZero security model

This page describes, at a high level, what AliasZero protects, who it plans for, and how each defence maps to MITRE ATT&CK and D3FEND. Every defence listed here is covered by a test in the repository. [SECURITY.md](../SECURITY.md) has the plain-language version and how to report a problem.

## What it protects

AliasZero lets you answer support mail from your personal mailbox while customers only ever see `support@yourdomain`. Three things must hold:

1. **Nobody else can send as support.** Only your mailboxes, proven by an aligned DKIM signature, can make the relay send.
2. **Your private address never reaches a customer.** Not in headers, quotes, signatures or logs.
3. **Customer data stays private at rest.** Addresses and names are sealed in the database.

## How mail moves

<p align="center"><img src="images/workflow/reply-flow.png" width="900" alt="How a reply moves, in two columns. Left, a customer writes in: the customer writes to support@, Cloudflare Email Routing and the Email Worker pass it on as a signed HTTPS post, AliasZero opens a conversation, and the mail reaches your mailbox over SMTP with TLS, from Jane via Support. Right, you press Reply: your mailbox signs the reply with DKIM, Cloudflare passes it on as a signed HTTPS post, AliasZero checks DKIM and removes your address, and the customer sees only support@."></p>

## Trust boundaries

<p align="center"><img src="images/workflow/trust-boundaries.png" width="900" alt="Trust boundaries, as four stacked zones. The internet, where the customer or anyone writes. Cloudflare, with Email Routing doing spam checks and DMARC, and the Email Worker posting to https only. Your server, where the AliasZero relay takes only HMAC-signed, recent posts from Cloudflare, checks headers, removes your address and keeps a sealed database. Your mail accounts, where the SMTP provider takes mail over TLS 1.2 or later and signs for your domain, and your mailbox uses two-step sign-in. Your reply goes back through Cloudflare and needs aligned DKIM and the right conversation."></p>

The server runs on any Linux host. DNS and the mail edge are on Cloudflare.

## Who it plans for

| Who | What they can do |
|---|---|
| Any outsider | Send mail to `support@` or to a reply address they learned, post to your website's contact form |
| A customer | Keep copies of your signed replies and try to post them again |
| Someone on a network hop | Read or change traffic on any hop that is not TLS |
| Someone who takes over your mailbox, Cloudflare, the SMTP provider or the host | Out of scope for the relay. The setup guide covers two-step sign-in and key handling |

## Defences, mapped to ATT&CK and D3FEND

| ATT&CK technique | Defence | D3FEND | Status |
|---|---|---|---|
| T1684.002 Social Engineering: Email Spoofing | exactly one From, aligned DKIM, repeated signed headers refused | D3-MAN, D3-TAAN | in place |
| T1684.001 Social Engineering: Impersonation | the real sender address and a DMARC label on every forward | D3-SRA, D3-HD | in place, warns only |
| T1566.001, T1566.002 Phishing: Attachment, Link | forwards labelled, not filtered | D3-EF | partly, spam filtering is Cloudflare's |
| T1598 Phishing for Information | your address removed from replies, quotes and signatures | D3-MH | in place |
| T1557 Adversary-in-the-Middle | TLS on every hop, no redirects, HMAC-signed posts with a replay window | D3-ET, D3-MAN | in place, the origin TLS mode is your setting |
| T1040 Network Sniffing | https only from the Worker, TLS required for SMTP | D3-ET | in place |
| T1190 Exploit Public-Facing Application | strict header parsing, size checks before the body is read | D3-ITF | in place |
| T1190 (server-side request forgery through a customer's domain) | key lookups reach only public addresses, https only, size and time limits | D3-OTF | in place |
| T1114.002 Email Collection: Remote Email Collection | optional PGP/MIME, so a copy taken from a provider is ciphertext | D3-MENCR | in place, opt-in |
| T1114.003 Email Collection: Forwarding Rule | conversations expire and can be revoked | D3-ACH | partly |
| T1528 Steal Application Access Token | logs mask tokens, keys and addresses | D3-CRO | in place |
| T1552.001 Unsecured Credentials: Credentials In Files | settings and key files private to the service user, secret scanning of the whole history | D3-LFP | in place |
| T1059.004 Command and Scripting Interpreter: Unix Shell | the installer reads settings as plain text, never as shell | D3-ACH | in place |
| T1195.001 Supply Chain Compromise: Software Dependencies | pinned dependencies and Actions, clean pinned builds, release checksums, release provenance up to 1.5.0 | D3-SU | in place |
| T1583.001 Acquire Infrastructure: Domains | the real sender address is shown. No look-alike domain check | D3-HD | partly |
| T1586.002 Compromise Accounts: Email Accounts | out of scope: a taken-over mailbox passes every check | D3-CH | your setting, two-step sign-in |
| T1078 Valid Accounts | out of scope: Cloudflare, SMTP provider and host logins | D3-CH | your setting |
| T1584.001 Compromise Infrastructure: Domains | out of scope: registrar and DNS takeover | D3-CH | your setting |
| T1499 Endpoint Denial of Service | a byte budget for unsigned posts, read deadlines, per-customer and daily limits | none (D3FEND has no rate-limit technique) | in place |

Technique ids follow ATT&CK Enterprise v20 and D3FEND 1.6.0.

## Block or warn

AliasZero blocks only what a real mail app would never send. Anything that depends on an outside service only warns, so normal mail keeps flowing.

| Check | Blocks or warns | Switch |
|---|---|---|
| One From and aligned DKIM on your reply | blocks | `ALIASZERO_REQUIRE_DKIM` (for testing only) |
| Repeated signed headers, broken header lines | blocks | always on |
| Date, Message-ID and To covered by the signature, the reply or start address in the signed To or a signed Cc, and recently dated | blocks | Outlook.com and Microsoft 365 don't sign To: their replies only need the address in To or Cc, on by default, `ALIASZERO_ALLOW_OUTLOOK=0` turns it off. `ALIASZERO_ALLOW_UNSIGNED_TO` does the same for other providers. Their mail to a start address is held until the owner answers a note sent to the mailbox that wrote it (since 1.7.0), or refused with `ALIASZERO_OUTLOOK_START=refuse` |
| Worker signature and clock window | blocks | always on |
| Your address in your reply text | rewrites by default | `ALIASZERO_LEAK_POLICY` (rewrite, block, off) |
| Your name in quote lines, contact cards and calendar files | rewrites by default | `ALIASZERO_LEAK_POLICY`, `ALIASZERO_OWNER_NAMES` |
| Your address inside a signed reply or its S/MIME certificate | blocks, the bounce says which | always on |
| Per-customer hourly limit (counts forwarded messages only) and daily send caps (forwards and your replies counted apart) | asks the sender to retry later | `ALIASZERO_RATE_PER_HOUR`, `ALIASZERO_DAILY_SEND_LIMIT` |
| Sender address and DMARC label on forwards | warns | `ALIASZERO_SENDER_NOTICE` |
| Worker fallback when the relay is down | tells the sender to retry (raw forward only with `forward-unsafe`) | `ALIASZERO_FALLBACK`, `ALIASES` |
| Owner PGP key that expires later | forwards go out plain with a note, the doctor warns ahead | `ALIASZERO_PGP` |
| Customer key lookup fails or finds nothing | the reply goes out plain | `ALIASZERO_PGP_WKD` |

## Settings that are yours

Some defences live in your own accounts, so the code can't turn them on. They are the web server's Cloudflare-only rule, the Cloudflare TLS mode, Authenticated Origin Pulls and the Worker's fallback. [DEPLOY_CHECKLIST.md](DEPLOY_CHECKLIST.md) lists each with a safe default, a check and an undo.

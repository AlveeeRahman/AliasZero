# AliasZero security model

This page describes, at a high level, what AliasZero protects, who it plans for, and how each defence maps to MITRE ATT&CK and D3FEND. Every defence listed here is covered by a test in the repository. [SECURITY.md](../SECURITY.md) has the plain-language version and how to report a problem.

## What it protects

AliasZero lets you answer support mail from your personal mailbox while customers only ever see `support@yourdomain`. Three things must hold:

1. **Nobody else can send as support.** Only your mailboxes, proven by an aligned DKIM signature, can make the relay send.
2. **Your private address never reaches a customer.** Not in headers, quotes, signatures or logs.
3. **Customer data stays private at rest.** Addresses and names are sealed in the database.

## How mail moves

<p align="center"><img src="images/workflow/reply-flow.png" width="900" alt="How a reply moves through AliasZero, in eight steps with one optional step. 1, Jane writes to support@example.com from any mail app. 2, Cloudflare Email Routing receives it and the Email Worker posts it to your server, signed with your secret. 3, AliasZero checks the signature and its age, drops bounces, loops and repeats, and finds or opens Jane&#x27;s conversation with its own reply address. Optional and off until you turn it on: the mail shield builds the mail and its files again from their harmless parts, and keeps the original when something was left out, which you get by answering the note. With the shield off, the mail goes straight on. 4, the mail reaches your mailbox from Jane via Support, at a reply+ address, sent over TLS 1.2 or later by your SMTP provider or by AliasZero itself. 5, you answer, your mail provider signs the reply with DKIM, and it comes back through Cloudflare. 6, AliasZero checks the reply: From is an owner, DKIM passes and signs Date and Message-ID, the reply address is in a signed To or Cc or Microsoft signed it, and the date is at most 7 days back and 1 day ahead. An auto-reply is dropped and anything else that fails bounces, and when your provider signed it the reason goes to your own mailbox in a note. 7, your address becomes support@ and your name the support name. 8, Jane gets the answer from support@example.com in the same thread."></p>

## Trust boundaries

<p align="center"><img src="images/workflow/trust-boundaries.png" width="900" alt="Where each check happens. Mail crosses four zones, top to bottom. The internet: anyone can write to support@, and nothing there is trusted. MX records point to Cloudflare Email Routing. Cloudflare: Email Routing checks spam and DMARC and hands the mail to the Email Worker, which posts only to an https address with a secret of at least 32 characters. The post is signed with HMAC-SHA256, made in the last 5 minutes, each signature used once, and Caddy lets in Cloudflare&#x27;s addresses only. Your server: AliasZero listens on 127.0.0.1:8090 with only /aliaszero/inbound open to the web, the database is sealed with AES-256-GCM, its key is in an encrypted system credential away from the database, and settings are in /etc/aliaszero/env, mode 0640. Inside your server, optional: the mail shield runs in a locked process of its own that gets one mail, no settings and no keys, has a time limit and a fixed amount of memory, can&#x27;t open files on Linux 5.13 and newer, and can&#x27;t open network connections from Linux 6.7. SMTP goes over TLS 1.2 or later, and a reply needs aligned DKIM. Your mail accounts: your SMTP provider sends as your domain, or AliasZero delivers the mail itself, and only your owner mailboxes can write as support@. Beside them, optional: the scan room, a second machine of yours reached over SSH from your server only. It opens documents the shield can&#x27;t build again, each in a gVisor container of its own with no network and no key, thrown away afterwards. Only pixels come back, and AliasZero makes a new PDF from them. Out of reach: a taken-over mailbox, Cloudflare account, SMTP provider or server. Use two-step sign-in on each."></p>

An SMTP relay is the default way to send. AliasZero can instead sign and deliver mail itself on port 25, over TLS, from your server or through your exit server.

The server runs on any Linux host. DNS and the mail edge are on Cloudflare.

## Who it plans for

| Who | What they can do |
|---|---|
| Any outsider | Send mail to `support@` or to a reply address they learned, post to your website's contact form |
| A customer | Keep copies of your signed replies and try to post them again |
| Someone on a network hop | Read or change traffic on any hop that is not TLS |
| Someone who takes over your mailbox, Cloudflare, the host or the exit server | Out of scope for the relay. The setup guide covers two-step sign-in and key handling |

## Defences, mapped to ATT&CK and D3FEND

| ATT&CK technique | Defence | D3FEND | Status |
|---|---|---|---|
| T1684.002 Social Engineering: Email Spoofing | exactly one From, aligned DKIM, repeated signed headers refused | D3-MAN, D3-TAAN | in place |
| T1684.001 Social Engineering: Impersonation | the real sender address and a DMARC label on every forward | D3-SRA, D3-HD | in place, warns only |
| T1566.001, T1566.002 Phishing: Attachment, Link | forwards labelled, not filtered. With `ALIASZERO_SHIELD=on`, forwards a copy rebuilt from its harmless parts | D3-EF | partly, spam filtering is Cloudflare's |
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
| T1195.001 Supply Chain Compromise: Software Dependencies | pinned dependencies and Actions, clean pinned builds, signed release checksums | D3-SU | in place |
| T1583.001 Acquire Infrastructure: Domains | the real sender address is shown. No look-alike domain check | D3-HD | partly |
| T1586.002 Compromise Accounts: Email Accounts | out of scope: a taken-over mailbox passes every check | D3-CH | your setting, two-step sign-in |
| T1078 Valid Accounts | out of scope: Cloudflare, host and exit server logins | D3-CH | your setting |
| T1584.001 Compromise Infrastructure: Domains | out of scope: registrar and DNS takeover | D3-CH | your setting |
| T1499 Endpoint Denial of Service | a byte budget for unsigned posts, read deadlines, per-customer and daily limits | none (D3FEND has no rate-limit technique) | in place |

Technique ids follow ATT&CK Enterprise v20 and D3FEND 1.6.0.

## Block or warn

AliasZero blocks only what a real mail app would never send. Anything that depends on an outside service only warns, so normal mail keeps flowing.

| Check | Blocks or warns | Switch |
|---|---|---|
| One From and aligned DKIM on your reply | blocks | `ALIASZERO_REQUIRE_DKIM` (for testing only) |
| Repeated signed headers, broken header lines | blocks | always on |
| Date, Message-ID and To covered by the signature, the reply or start address in the signed To or a signed Cc, and recently dated | blocks | Outlook.com and Microsoft 365 don't sign To: their replies only need the address in To or Cc, on by default, `ALIASZERO_ALLOW_OUTLOOK=0` turns it off. `ALIASZERO_ALLOW_UNSIGNED_TO` does the same for other providers. Their mail to a start address is held until the owner answers a note sent to the mailbox that wrote it (since 1.7), or refused with `ALIASZERO_OUTLOOK_START=refuse` |
| Worker signature and clock window | blocks | always on |
| Your address in your reply text | rewrites by default | `ALIASZERO_LEAK_POLICY` (rewrite, block, off) |
| Your name in quote lines, contact cards and calendar files | rewrites by default | `ALIASZERO_LEAK_POLICY`, `ALIASZERO_OWNER_NAMES` |
| Your address inside a signed reply or its S/MIME certificate | blocks, the bounce says which | always on |
| Per-customer (by From address) and per-sender-domain hourly limits, counted by sending network and lower for mail that proved no domain (count forwarded messages only) and one daily send total (forwards and your replies together, with part of it kept for your replies and a smaller part for mail that proved no domain) | asks the sender to retry later | `ALIASZERO_RATE_PER_HOUR`, `ALIASZERO_DOMAIN_RATE_PER_HOUR`, `ALIASZERO_DMARC_FAIL_RATE_PER_HOUR`, `ALIASZERO_DAILY_SEND_LIMIT` |
| Sender address and DMARC label on forwards | warns | `ALIASZERO_SENDER_NOTICE` |
| Worker fallback when the relay is down | tells the sender to retry (raw forward only with `forward-unsafe`) | `ALIASZERO_FALLBACK`, `ALIASES` |
| Owner PGP key that expires later | forwards go out plain with a note, the doctor warns ahead | `ALIASZERO_PGP` |
| Customer key lookup fails or finds nothing | the reply goes out plain | `ALIASZERO_PGP_WKD` |
| Encrypted reply the relay can't open, so can't check for your address | blocks by default (since 2.0) | `ALIASZERO_ENCRYPTED_REPLIES` (refuse, pass) |
| Reply locked with Outlook's Encrypt or Do Not Forward (`message.rpmsg`) | blocks, the bounce says why | always on while `ALIASZERO_LEAK_POLICY` is not off |
| Receiving server with no STARTTLS, or a certificate that fails MTA-STS or DANE | mail waits in the queue, tried again on the usual mail server timing, never sent in clear | `ALIASZERO_DIRECT_TLS`, `ALIASZERO_DANE_RESOLVER` |
| Reply that reached the relay encrypted, for a customer with no known key | goes out plain, or blocks | `ALIASZERO_PGP_REPLY_FALLBACK` (plain, refuse) |
| Customer Autocrypt key in mail that failed DMARC, or naming another address | ignored | always on with the relay key |
| Relay key secret parts | each deleted a set time after its subkey runs out | `ALIASZERO_PGP_ROTATE_DAYS` |

## Settings that are yours

Some defences live in your own accounts, so the code can't turn them on. They are the web server's Cloudflare-only rule, the Cloudflare TLS mode, Authenticated Origin Pulls and the Worker's fallback. [DEPLOY_CHECKLIST.md](DEPLOY_CHECKLIST.md) lists each with a safe default, a check and an undo.

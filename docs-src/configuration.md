# Settings

Every server setting is an environment variable in `/etc/aliaszero/env`. The installer writes that file on the first run. Later runs keep it. `deploy/env.example` in the repository lists every setting with its default.

The file is plain `KEY=value` lines, one per line, read the way systemd reads it. Keep it owned by `root:aliaszero` with mode `0640`. The doctor fails if anyone else can read it.

After a change, check and restart:

```bash
sudo aliaszero doctor
sudo systemctl restart aliaszero
```

The server checks every setting at start. If one is wrong, it prints every problem at once and does not start. A bad data key or an unusable PGP key file is reported on its own after that.

## Required settings

| Setting | What it holds | Rules |
| --- | --- | --- |
| `ALIASZERO_SECRET` | The secret shared with the Email Worker. | At least 32 characters. Make one with `openssl rand -hex 32`. |
| `ALIASZERO_DOMAIN` | The domain of the support addresses and of every reply address. | Stored in lower case. |
| `ALIASZERO_ALIASES` | Every support address, each with the name customers see, separated by `;`. For example `Example Support <support@example.com>; Founder <founder@example.com>; Sales <sales@example.com>`. | At least one, and no upper limit. Each must be on `ALIASZERO_DOMAIN` or one of `ALIASZERO_MORE_DOMAINS`, and must not start with the reply prefix. |
| `ALIASZERO_OWNERS` | The mailboxes you reply from, separated by `,`. | At least one. None may be on `ALIASZERO_DOMAIN` or `ALIASZERO_MORE_DOMAINS`, because that would loop. Never list a customer's address. |
| `ALIASZERO_SMTP_HOST` | With the SMTP relay (the default), the relay's host name, such as `smtp.resend.com` or `email-smtp.us-east-1.amazonaws.com`. With an Amazon SES host, replies leave with a bounce address, so later bounces reach you ([Amazon SES](sending.md#amazon-ses)). | Required for the relay. |
| `ALIASZERO_SMTP_USERNAME`, `ALIASZERO_SMTP_PASSWORD` | The relay's user name and password. For Resend, `resend` and an API key with sending access. For Amazon SES, the SMTP credentials of the same Region. [Sending mail](sending.md#other-sending-services) gives them for the other services it has a section for. | |
| `ALIASZERO_DKIM_KEY` | With own server or exit server, the private key that signs outgoing mail. `aliaszero dkim-key FILE` makes it and prints the DNS record. | Required for `ALIASZERO_SEND=direct`. The installer makes `/etc/aliaszero/dkim.pem`. |

## Mail and storage

| Setting | Default | What it does |
| --- | --- | --- |
| `ALIASZERO_FORWARD_TO` | the first owner | Where customer mail goes. One plain address, not on your own domain. |
| `ALIASZERO_ALIAS_INBOXES` | empty | Gives any support address an inbox of its own: `founder@example.com=you@mail.example`, entries separated by `;`, more mailboxes for one address separated by `,`. The first mailbox gets that address's mail, and only the listed mailboxes answer as it. Addresses not listed use `ALIASZERO_FORWARD_TO` and `ALIASZERO_OWNERS`. A mailbox may be in one place only. When every address is listed, `ALIASZERO_OWNERS` may be empty. |
| `ALIASZERO_LISTEN` | `127.0.0.1:8090` | Where the server listens. Keep it on localhost behind your web server. |
| `ALIASZERO_DB_PATH` | `aliaszero.db` | The SQLite file. The installer sets `/var/lib/aliaszero/aliaszero.db`, so the command line finds the same file. |
| `ALIASZERO_DATA_KEY` | empty | The database key, a 1.x key as 64 hex characters or a version 2 key ring. Any process that can read the service's environment can read it, so prefer the encrypted credential. |
| `ALIASZERO_DATA_KEY_FILE` | empty | A key file of your choice. When empty, the key comes from the encrypted credential `/etc/aliaszero/data-key.cred`, then `/etc/aliaszero/data.key`, then `aliaszero.key` next to the database (1.x). |
| `ALIASZERO_RECOVERY_PUBLIC_KEY` | empty | Your offline recovery key's public half. Turns on backups and the recovery copy of the key. |
| `ALIASZERO_BACKUP_DIR` | `backups` next to the database | Where backups go. |
| `ALIASZERO_BACKUP_EVERY` | `24h` | How often to back up. `0` turns timed backups off. At least `1m`. |
| `ALIASZERO_BACKUP_KEEP` | `7` | How many backups to keep. At least `1`. |
| `ALIASZERO_KEEP_DAYS` | `180` | How many days a quiet conversation is kept. At least `1`. |
| `ALIASZERO_REPLY_PREFIX` | `reply+` | The start of every reply address. No `@` or space. It must match the Worker's `REPLY_PREFIX`. |

## Privacy

| Setting | Default | What it does |
| --- | --- | --- |
| `ALIASZERO_LEAK_POLICY` | `rewrite` | What happens to your owner addresses in a reply's text. `rewrite` replaces them with the support address. `block` refuses the reply. `off` leaves them. |
| `ALIASZERO_OWNER_NAMES` | empty | Extra names your mail apps put in quote lines, separated by `,`. The name in your reply's From, Sender and Reply-To is always covered. |
| `ALIASZERO_SENDER_NOTICE` | `on` | Shows the sender's real address on forwards, and marks mail that failed DMARC. A domain that mixes scripts, or reads as a Latin name in letters of another script, is shown in its ASCII (`xn--`) form, as browsers do. `on` or `off`. |

## Limits

| Setting | Default | What it does |
| --- | --- | --- |
| `ALIASZERO_RATE_PER_HOUR` | `20` | New messages one customer can send in an hour, counted by the From address, so a new Reply-To on each message gives no fresh hour. Only forwarded messages count. Over the limit, the sender's server is asked to try again later. `0` turns it off. |
| `ALIASZERO_DOMAIN_RATE_PER_HOUR` | `60` | New messages from all addresses at one sender domain in an hour, so many made-up addresses at one domain can't get round the per-customer limit. The domain is the From domain when DMARC passed, or the envelope sender's domain when SPF passed for it, so a sender can't use up another domain's hour by naming it. Subdomains count with the domain they belong to (`mail.shop.example` with `shop.example`), so making up subdomains gives no fresh hour. Over the limit, the sender's server is asked to try again later. `0` turns it off. |
| `ALIASZERO_DMARC_FAIL_RATE_PER_HOUR` | `5` | The same, for mail that passed neither DMARC nor SPF. Such mail is counted by the network its server connected from, as Cloudflare's own Received line shows it, because the domain it claims costs nothing to change. All such mail together also stays under `ALIASZERO_DOMAIN_RATE_PER_HOUR`. `0` turns it off. |
| `ALIASZERO_DAILY_SEND_LIMIT` | `90` | Sends in 24 hours, forwards to you and your own replies and starts together. Forwards stop a little before the total, so part of it is always kept for your replies, and mail that passed neither DMARC nor SPF has its own smaller part, so it can't use up the day for customers whose domain checks out. One sender domain, subdomains included, gets only part of the forwards, and mail that starts a conversation stops a little before them, so the people you are already talking with still get through. Over the limit, mail waits at the sender's server and you get one note a day saying so. Keep it within your sending service's daily allowance. `0` turns it off. |
| `ALIASZERO_CONFIRM_DAILY_LIMIT` | `20` | Confirmation notes for held Outlook start mail in 24 hours. `0` turns the cap off. |

## Delivery events

These turn on `POST /events/{service}` for one sending service's webhook, so a bounce, a spam complaint or a suppression it reports after it took a message stops later replies to that customer address. With none of them set the endpoint does not exist. [HTTP API](http-api.md) says what the endpoint answers. `ALIASZERO_EVENTS_SECRET` from earlier 2.0 builds turns nothing on. Behind Caddy or another proxy on the same host, set `ALIASZERO_TRUSTED_PROXIES` too, or the limit on failed requests counts every sender as the proxy.

| Setting | Default | What it does |
| --- | --- | --- |
| `ALIASZERO_EVENTS_SERVICE` | empty | `resend`, `postmark`, `mailgun` or `sendgrid`: the service whose webhook posts to `/events/<service>`. Empty turns the endpoint off. |
| `ALIASZERO_EVENTS_PASSWORD` | empty | Needed when the service is set. Every webhook request must carry HTTP Basic auth with the user name `aliaszero` and this password, so put both in the webhook URL you give the service, as in `https://aliaszero:PASSWORD@mail.example.com/aliaszero/events/postmark`. At least 32 characters with no spaces, for example from `openssl rand -hex 32`. |
| `ALIASZERO_EVENTS_SIGNING_KEY` | empty | The service's own key, which AliasZero checks each request's signature with. For `resend` the webhook's signing secret, starting with `whsec_`. For `mailgun` the HTTP webhook signing key from the API Security page, not the API key. For `sendgrid` the verification key the Event Webhook's signature settings show. Leave it empty for `postmark`, which signs nothing, so the password is its only check. |

## Spam scoring

| Setting | Default | What it does |
| --- | --- | --- |
| `ALIASZERO_SPAM_URL` | empty | A self-hosted rspamd, for example `http://127.0.0.1:11333`. When set, customer mail is scored before it is forwarded. Plain `http` only to this machine. Empty turns this off. See the setup guide. |
| `ALIASZERO_SPAM_ACTION` | `label` | `label` forwards spam with `X-Spam: Yes` and `[Spam]` before the Subject. `reject` refuses mail rspamd would reject, so the sender gets a bounce, and labels the rest. |
| `ALIASZERO_SPAM_SENDER_IP` | `off` | `on` passes the sending server's IP address and HELO name to rspamd, read from the `Received` line Cloudflare's mail server adds, so SPF and IP blocklist rules run. Check one real mail's top `Received` line first. |
| `ALIASZERO_SPAM_SPAMHAUS` | `on` | Lets rspamd's Spamhaus rules run (ZEN for the addresses in `Received` lines, DBL for the domains in the mail). On by default since 2.1.0. `off` makes the relay ask rspamd to skip them. Spamhaus's free lists are for non-commercial, low-volume use through your own DNS resolver, so turn it off if your use doesn't fit. See the setup guide. |

## Mail that fails DMARC

| Setting | Default | What it does |
| --- | --- | --- |
| `ALIASZERO_DMARC_ACTION` | `label` | What happens to customer mail whose From domain failed DMARC. `label` forwards it with `Unverified:` in front of the sender's name. `hold` keeps it on the server and sends you a note, then `aliaszero release ID` forwards it and `aliaszero drop ID` deletes it. `reject` refuses it. A missing or broken DMARC record is always labelled. |
| `ALIASZERO_SHIELD` | `off` | The [mail shield](mail-shield.md). `watch` changes nothing and reports in a header what it would do. `on` forwards a clean copy and keeps the original for 30 days when something was left out. |
| `ALIASZERO_SHIELD_IMAGES` | `block` | `block` leaves out pictures that load from the internet. `keep` leaves out only the tiny ones that track you. |
| `ALIASZERO_SCANROOM_CMD` | empty | The full path of a program that leads to the [scan room](mail-shield.md#the-scan-room). Needs `ALIASZERO_SHIELD=on`. Only variables that start with `SCANROOM_` are passed to it. |
| `ALIASZERO_REPLY_CC` | `off` | `on` sends your replies to the other To and Cc addresses of the customer's mail as well, when it passed DMARC. Your own addresses and the owners are left out. The forward's From names them, so you see who your reply reaches. |
| `ALIASZERO_MORE_DOMAINS` | empty | More domains on this install, separated by commas. Support addresses may be on any of them, and each conversation keeps the domain of its support address. Owners may be on none of them. Each needs its own Email Routing to the same Worker. Domains can also be added without a restart with `aliaszero domains add`. See the setup guide. |

## Counts and failed sends

| Setting | Default | What it does |
| --- | --- | --- |
| `ALIASZERO_METRICS_TOKEN` | empty | Turns on `GET /metrics`, in the Prometheus text format, for requests with `Authorization: Bearer` and this token. At least 32 characters. Counts only, no addresses. Empty turns it off. `aliaszero failures` works without it. |
| `ALIASZERO_TRUSTED_PROXIES` | empty | Proxies whose `X-Forwarded-For` header names the client, separated by commas, such as `127.0.0.1,::1` for Caddy on the same host. The limits per client in [HARDENING.md](https://github.com/AlveeeRahman/AliasZero/blob/main/docs/HARDENING.md) need it behind a proxy. Empty means no forwarded header is read. |

## Safe copy

Off by default. See [Safe copy](safe-copy.md).

| Setting | Default | What it does |
| --- | --- | --- |
| `ALIASZERO_SAFE_COPY` | `off` | Keeps a sealed copy of mail that could not be delivered. `dir` keeps it in a folder on this server, `both` also posts it to your own HTTPS endpoint, `post` posts it and removes it here once the endpoint took it. Needs `ALIASZERO_RECOVERY_PUBLIC_KEY`. |
| `ALIASZERO_SAFE_DIR` | `safe` next to the database | The folder for copies. A full path. |
| `ALIASZERO_SAFE_DAYS` | `30` | How many days a copy is kept. From `1` to `365`. |
| `ALIASZERO_SAFE_MAX_MB` | `1024` | How much the copies may take on this server, in megabytes. At least `16`. |
| `ALIASZERO_SAFE_URL` | empty | Your endpoint, an `https://` URL without a user name or `#`, for `post` and `both`. |
| `ALIASZERO_SAFE_SECRET` | empty | The secret that signs each post, `whsec_` and the base64 of 24 to 64 random bytes. `aliaszero safe secret` makes one. |
| `ALIASZERO_SAFE_URL_PRIVATE` | `off` | `on` lets the URL lead to a private or local address. |

## Sending a forward once

| Setting | Default | What it does |
| --- | --- | --- |
| `ALIASZERO_SEND` | `auto` | `auto` uses whichever way is set up. With both an SMTP relay and `ALIASZERO_DKIM_KEY`, it delivers mail itself when port 25 answers at start (through `ALIASZERO_SOCKS5` if set) and falls back to the SMTP relay when it does not. `relay` always sends through the SMTP relay in `ALIASZERO_SMTP_HOST`, as 1.x did. `direct` delivers to each recipient's mail servers on port 25 (own server or exit server), always over STARTTLS, honouring MTA-STS and DANE, signed with `ALIASZERO_DKIM_KEY`, and keeps mail that can't go out yet in the queue. See [Sending mail](sending.md). |
| `ALIASZERO_SMTP_PORT` | `587` | Relay only. Any port your service names. `465` and `2465`, and the other TLS ports of the services in [Sending mail](sending.md#other-sending-services), are TLS from the start. Every other port, such as `587` or `2525`, is STARTTLS. The relay is never used without TLS. |
| `ALIASZERO_SMTP_PQ` | `prefer` | Relay only. `require` refuses a relay that does not agree on a post-quantum key exchange (TLS 1.3 with X25519MLKEM768 or another hybrid group). The doctor shows which one it agreed. |
| `ALIASZERO_EHLO_NAME` | `ALIASZERO_DOMAIN` | Direct only. The name given in EHLO. Set it to the reverse DNS name of the IP mail leaves from. |
| `ALIASZERO_QUEUE_FIRST_RETRY` | empty | Direct only. The gap before the second try of a queued mail, as a Go duration such as `10m`. Leave it unset for the usual mail server timing. |
| `ALIASZERO_QUEUE_MAX_RETRY_GAP` | empty | Direct only. The longest gap between tries. Gaps grow from the first one up to this. Leave it unset for the usual mail server timing. |
| `ALIASZERO_QUEUE_GIVE_UP` | empty | Direct only. How long a reply to a customer is tried before it is given up and the owners get a failure report. Mail to your own owner mailboxes is never given up. Leave it unset for the usual mail server timing. |
| `ALIASZERO_EXIT_IP` | empty | Direct only. The public IPs mail leaves from when they are not the EHLO name's own address, such as an exit server or a NAT, comma separated. `aliaszero doctor` checks that each has reverse DNS naming `ALIASZERO_EHLO_NAME` and that the name resolves back to it. |
| `ALIASZERO_DIRECT_IP_FAMILY` | empty | Direct only, not with `ALIASZERO_SOCKS5`. `ipv4` or `ipv6` sends over that family only. Empty uses either. Set it when the machine has both and only one has reverse DNS naming `ALIASZERO_EHLO_NAME`. |
| `ALIASZERO_DIRECT_SOURCE_IP` | empty | Direct only, not with `ALIASZERO_SOCKS5`. The address of this machine that mail leaves from, when it has more than one. It must match `ALIASZERO_DIRECT_IP_FAMILY` when that is set, and needs reverse DNS naming `ALIASZERO_EHLO_NAME`. |
| `ALIASZERO_SOCKS5` | empty | Direct only. Send port 25 through a SOCKS5 proxy on an exit server: `host:port` or `socks5://user:password@host:port`. Not needed with a WireGuard tunnel. |
| `ALIASZERO_DANE_RESOLVER` | empty | `host:port` of a DNSSEC-validating resolver on this machine, such as Unbound at `127.0.0.1:53`, or a comma list of up to three, asked in order when one is down. Each one must validate: once one answers SERVFAIL, a later answer counts only when it is validated. Turns on DANE TLSA checks. An address that is not loopback is refused, since the resolver's DNSSEC answers would cross the network unprotected. |
| `ALIASZERO_DANE_RESOLVER_REMOTE` | `off` | `on` accepts an `ALIASZERO_DANE_RESOLVER` address off this machine. Use it only when the path to that resolver is secured, such as a private tunnel you control. |
| `ALIASZERO_TLSRPT` | `off` | `on` sends a daily SMTP TLS Reporting report (RFC 8460) to each receiving domain that asks for one. Own server and exit server sending only. |
| `ALIASZERO_TLSRPT_CONTACT` | empty | Contact named in each TLS report. Empty uses `tls-reports@` your domain. |
| `ALIASZERO_DKIM_SELECTOR` | `aliaszero` | The selector, so the record goes at `aliaszero._domainkey.DOMAIN`. |
| `ALIASZERO_DKIM_KEY_NEXT`, `ALIASZERO_DKIM_SELECTOR_NEXT` | empty | During a key rotation, the new key and its selector. Set both or neither. While set, every mail is signed with both keys. See [Rotate the DKIM key](sending.md#rotate-the-dkim-key). |
| `ALIASZERO_DIRECT_TLS` | `verify` | `verify` checks the receiving server's certificate on every delivery. `encrypt` checks it only where the domain's MTA-STS policy is `enforce`, and still never sends in plain text. |

## Reply checks

| Setting | Default | What it does |
| --- | --- | --- |
| `ALIASZERO_REQUIRE_DKIM` | `true` | Needs a valid, aligned DKIM signature on every owner reply. Takes `true`, `1`, `yes` or `false`, `0`, `no`. Turn it off only for testing. The doctor warns when it is off. |
| `ALIASZERO_ALLOW_OUTLOOK` | `1` | Accepts replies that Microsoft signed (Outlook.com, Hotmail, Live, MSN, Microsoft 365). Microsoft doesn't sign the To header, so only the reply address in To or Cc is checked. `0` refuses them. |
| `ALIASZERO_ALLOW_UNSIGNED_TO` | `0` | `1` accepts replies from any other provider that doesn't sign To, with the same risk. |
| `ALIASZERO_OUTLOOK_START` | `confirm` | Mail to a start address whose signature doesn't cover To. `confirm` holds it until you answer a note. `refuse` refuses it. |

The risk behind the two "allow" settings: anyone holding a recent signed mail of yours from such a provider, and one of your reply addresses, could send that mail on while its Date is less than 7 days old. [Security](security.md#3-proving-a-reply-is-yours) explains the check.

## Version 2: A, B and Line

Since 2.1.0, when neither `ALIASZERO_LINE` nor `ALIASZERO_PIPE` is set and `ALIASZERO_DB_PATH` is a full path, Line runs in `prefer` mode and the pipe is on: mail to a domain that publishes AliasZero records goes over Line, its keys checked through DNS (A) and sealed (B), and all other mail takes the normal path. The service makes the Line key next to the database on first start. If it can't, both turn off with a warning in the log and mail still goes out. Set `ALIASZERO_LINE=off` to turn this off. To receive over Line and get sealed mail yourself, publish your records with `sudo aliaszero pipe setup`. [Version 2: A, B and Line](version-2.md) explains them, and [V2-LINE.md](https://github.com/AlveeeRahman/AliasZero/blob/main/docs/V2-LINE.md) and [V2-OWNER-PIPE.md](https://github.com/AlveeeRahman/AliasZero/blob/main/docs/V2-OWNER-PIPE.md) list every Line and pipe setting.

| Setting | Default | What it does |
| --- | --- | --- |
| `ALIASZERO_PIPE` | `on` (see above) | `on` turns on internal encryption, A and B. `sudo aliaszero pipe setup` makes the keys and prints what to publish. |
| `ALIASZERO_PIPE_RESOLVER` | empty | `host:port` of a DNSSEC-validating resolver on this machine for internal encryption's DANE checks, or a comma list of up to three, asked in order when one is down. When empty, the first loopback resolver in `/etc/resolv.conf` is used if there is one. An address that is not loopback is refused. While no listed resolver answers, mail to and from domains that use internal encryption waits and is tried again, and other mail is not affected. |
| `ALIASZERO_PIPE_RESOLVER_REMOTE` | `off` | `on` accepts an `ALIASZERO_PIPE_RESOLVER` address off this machine. Use it only when the path to that resolver is secured, such as a private tunnel you control. |
| `ALIASZERO_LINE` | `prefer` (see above) | `prefer` sends to Line peers over QUIC and falls back to SMTP when it has to. `require` never falls back: the mail waits and is tried again. |
| `ALIASZERO_LINE_PQ` | `require` | `require` accepts only the X25519MLKEM768 hybrid. `prefer` also accepts plain X25519 from a peer that has no hybrid. |

## PGP

Version 2 dropped PGP forwarding and the relay key. The code is still in the server and stays off unless you turn it on, so this section is here for anyone who still uses it. For new setups, see [Version 2: A, B and Line](version-2.md).

All three are off by default. [Encryption](encryption.md) covers them in full.

| Setting | Default | What it does |
| --- | --- | --- |
| `ALIASZERO_PGP` | `off` | The main switch. `on` needs at least one of `ALIASZERO_PGP_OWNER_KEY`, `ALIASZERO_PGP_INBOX_KEYS`, `ALIASZERO_PGP_WKD=on` and `ALIASZERO_PGP_RELAY_KEY=on`. |
| `ALIASZERO_PGP_OWNER_KEY` | empty | The full path to the public key of the mailbox in `ALIASZERO_FORWARD_TO` (the first owner by default), for example `/etc/aliaszero/owner.asc`. Forwards to that mailbox are encrypted to it. Version 4 keys only. |
| `ALIASZERO_PGP_INBOX_KEYS` | empty | Keys for the mailboxes in `ALIASZERO_ALIAS_INBOXES`: `you@example.org=/etc/aliaszero/you.asc`, entries separated by `;`. Each mailbox must be the first one of an inbox entry. A forward is only ever encrypted to the key of the mailbox it goes to, and a mailbox with no key gets plain forwards. |
| `ALIASZERO_PGP_WKD` | `off` | Encrypts replies to customers who publish a key through WKD. When no key is found, the reply goes out plain. |
| `ALIASZERO_PGP_RELAY_KEY` | `off` | Gives the relay its own key, published in a Web Key Directory for each support and reply address. Mail encrypted to it is opened, cleaned and passed on. The relay can read that mail, so this is not end-to-end encryption. See [Encryption](encryption.md). |
| `ALIASZERO_PGP_ROTATE_DAYS` | `10` | Days each subkey of the relay key is used, from 2 to 365. Its secret part is deleted the same number of days after it runs out. |
| `ALIASZERO_PGP_REPLY_FALLBACK` | `plain` | A reply that reached the relay encrypted, for a customer with no known key. `plain` sends it unencrypted. `refuse` bounces it back to you. |
| `ALIASZERO_ENCRYPTED_REPLIES` | `refuse` | An encrypted reply the relay can't open, such as S/MIME. `refuse` bounces it back to you with the reason, because the relay can't check it for your private address. `pass` sends it on unchanged, as version 1 did. This applies with PGP on or off. |

## Mail hosting

Mail hosting is optional and off by default. Its settings, `ALIASZERO_MAILHOST`, `ALIASZERO_STALWART_*` and `ALIASZERO_MAILHOST_*`, are listed in [Mail hosting with Stalwart](mail-hosting.md#settings).

## Worker variables

You set the Email Worker's own variables in the Cloudflare dashboard under Settings, then Variables and Secrets, or in `wrangler.toml`.

| Name | Type | Value |
| --- | --- | --- |
| `ALIASZERO_URL` | text | `https://yourdomain/aliaszero/inbound`. Must start with `https://`, with no user name, password or query. |
| `ALIASZERO_SECRET` | secret | The same value as the server's `ALIASZERO_SECRET`. At least 32 characters. |
| `FALLBACK_TO` | text | Your inbox. It must already be a verified destination in Email Routing. Used only by `forward-unsafe`. |
| `REPLY_PREFIX` | text | `reply+`, the same as the server. |
| `ALIASZERO_FALLBACK` | text | What happens when the server can't take a mail. `retry` (default) has the sender's server try again later. `off` bounces the mail back to its sender, even when the server is only down for a moment. `forward-unsafe` sends a raw copy to `FALLBACK_TO`. |
| `ALIASES` | text | Optional, comma separated. Only these addresses can ever fall back to `FALLBACK_TO`. Set it if a catch-all rule sends other addresses to the Worker. |
| `ALIASZERO_TIMEOUT_MS` | text | Optional. How long the Worker waits for the server, in milliseconds. `90000` by default. |

The three fallback modes:

- `retry` answers the sender's server with a temporary error, so it delivers the mail again later, still through the relay. Any value the Worker doesn't know, including the old `forward`, means `retry`.
- `off` refuses the mail for good. The sender gets a bounce: "The support relay could not take this message, it was not delivered".
- `forward-unsafe` sends customer mail straight to `FALLBACK_TO`, with an `X-AliasZero-Fallback` header that says why. Mail to a reply address, and mail to an address missing from `ALIASES` when that list is set, still waits at the sender. A reply to that raw copy would come from your own address, so don't press Reply on it.

The Worker bounces mail for good only when the relay itself refuses it, with status 413 or 422, and the bounce carries the relay's reason. Every other answer goes to the fallback mode. That covers a 401 (the secrets differ), a redirect (check `ALIASZERO_URL` and the SSL/TLS mode), any other 4xx from a proxy in front, a 5xx, no answer, and no answer in time.

The Worker fails closed. If `ALIASZERO_URL` is not `https` or the secret is shorter than 32 characters, it never posts the mail. It hands the mail to the fallback mode instead. A redirect is never followed.

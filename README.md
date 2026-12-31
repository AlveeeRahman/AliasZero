## A tribute

The AliasZero v2 is a tribute from the future Pirate King to his big brother, Dr. Hee-Yong Kwon. The head-of-line blocking work and the QUIC integration was done following his big brother's publication referenced below. Let history record this as Mr. Pirate's first ever gift to humanity along with a gift to his big brother!

His paper looks at IEEE 2030.5, the standard a utility uses to control distributed energy resources such as solar inverters and battery storage. It runs HTTP/1.1 over TCP, so every message waits in one line. A lost packet holds up all the bytes behind it until it is sent again, and a few heavy requests hold up the control command queued after them. On a commercial 3 kW solar inverter, a control command sent behind four heavy monitoring requests on one connection finished about 1.8 s after the first request. Suricata, an intrusion detection system, ran with the open Emerging Threats rules and raised no alert specific to either attack. One fix the paper names is to carry each message on its own stream, as QUIC does, so a lost packet holds up only the stream it belongs to.

AliasZero Line applies that fix to mail between two AliasZero servers. Each message gets its own QUIC stream, so a lost packet holds up only its own message. In our cloud lab, a small message sent behind four 1 MiB messages arrived in 37 ms over Line and in about 1.8 s over one TCP connection. At 2% packet loss it took 63 ms over Line and 9.8 s over TCP CUBIC (1.8 s over TCP BBR). Both comparisons used a single TCP connection. Line is on by default between two AliasZero servers that publish their records. [Version 2 on the docs site](https://alveeerahman.github.io/AliasZero/docs/version-2.html) explains it in plain words, and [docs/V2-LINE.md](docs/V2-LINE.md) has every measurement.

> H.-Y. Kwon, A. Kareti, K.-T. Kim, B. Ahn, A. R. Akash and T. Kim, "Disrupting IEEE 2030.5 Standard Distributed Energy Resources (DER) Networks: Head-of-Line Blocking," in 2026 IEEE International Conference on Smart Grid Communications (SmartGridComm), 2026. DOI: [10.1109/SMARTGRIDCOMM69338.2026.11801632](https://doi.org/10.1109/SMARTGRIDCOMM69338.2026.11801632)

---

**[AliasZero on BuildForPeople](https://buildforpeople.dev/p/aliaszero)** is the main page for this project: what it does, who it is for and how to get it.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="logo/aliaszero-logo-dark.svg">
    <img src="logo/aliaszero-logo-light.svg" alt="AliasZero logo: an envelope wearing a blue mask" width="360">
  </picture>
</p>

<p align="center">
<img src="https://img.shields.io/badge/status-live-brightgreen.svg" alt="Status: live">
<a href="https://github.com/AlveeeRahman/AliasZero/releases/latest"><img src="https://img.shields.io/github/v/release/AlveeeRahman/AliasZero?label=release" alt="Latest release"></a>
<a href="https://github.com/AlveeeRahman/AliasZero/actions/workflows/ci.yml"><img src="https://github.com/AlveeeRahman/AliasZero/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
<a href="https://scorecard.dev/viewer/?uri=github.com/AlveeeRahman/AliasZero"><img src="https://api.scorecard.dev/projects/github.com/AlveeeRahman/AliasZero/badge" alt="OpenSSF Scorecard"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
<img src="https://img.shields.io/badge/Go-1.27-00ADD8.svg" alt="Go 1.27">
<img src="https://img.shields.io/badge/clients-Go%20%7C%20TypeScript%20%7C%20Python-lightgrey.svg" alt="Clients for Go, TypeScript and Python">
<img src="https://img.shields.io/badge/Cloudflare-Email%20Workers-F38020.svg" alt="Cloudflare Email Workers">
<img src="https://img.shields.io/badge/SMTP-port%2025%2C%20STARTTLS-lightgrey.svg" alt="SMTP on port 25 with STARTTLS">
</p>

Email-forwarding services forward mail for `support@yourdomain` to your inbox for free. Replying from `support@` is the part they charge for. Gmail's "Send as" used to be the free way around that, and [Google's help page](https://support.google.com/mail/answer/17101213) says Gmail stops supporting it for outside addresses from January 2027.

AliasZero gives you both halves for free, as open source you run yourself. Mail to `support@yourdomain` reaches your Gmail, Proton, Outlook or iCloud inbox. You press Reply as usual, and the customer gets the answer from `support@yourdomain` in the same thread, signed for your domain so it passes DMARC. Your personal address never reaches them. Any address on your domain works, such as `founder@`, `sales@` or `hello@`, as many as you need, and each can go to its own inbox.

It is a small Go server and a Cloudflare Email Worker. The server runs on any Linux host with systemd. It sends mail through an SMTP relay such as Resend or Amazon SES, or straight to the receiving servers on port 25 with its own DKIM signature. There is no account with us, no dashboard and no hosted service. Your mail stays between you, Cloudflare, your server and the sending service you pick. The licence is MIT.

This page covers version 2.2.4. The [docs site](https://alveeerahman.github.io/AliasZero/docs/) goes deeper on every part.

<details>
<summary><b>Stats for nerds</b> (how a reply is trusted)</summary>

A reply goes out only when its From address is one of your mailboxes and it carries a DKIM signature aligned with that address. The signature itself is the proof of who wrote it. The reply must hold exactly one From, no repeated signed headers, the reply address of its own conversation and a recent date, so nobody can move or replay a signed copy. AliasZero builds the message the customer gets from scratch. It keeps only the MIME headers and maps the threading ids to ids the customer has already seen. The Worker signs each post with HMAC-SHA256 over a timestamp, the envelope and the body, and the server accepts only a recent one. Customer addresses, names and tokens are sealed in SQLite with AES-256-GCM and found again by blind index.

</details>

## Contents

<ol type="I">
<li><a href="#why-aliaszero">Why AliasZero</a></li>
<li><a href="#what-you-get">What you get</a></li>
<li><a href="#how-it-works">How it works</a></li>
<li><a href="#what-runs-where">What runs where</a></li>
<li><a href="#install">Install</a>
<ol type="A">
<li><a href="#finish-the-setup">Finish the setup</a></li>
<li><a href="#test-it">Test it</a></li>
<li><a href="#optional-a-resolver-that-checks-dnssec">Optional: a resolver that checks DNSSEC</a></li>
<li><a href="#update">Update</a></li>
<li><a href="#check-a-download">Check a download</a></li>
<li><a href="#uninstall">Uninstall</a></li>
</ol>
</li>
<li><a href="#everyday-use">Everyday use</a></li>
<li><a href="#optional-features">Optional features</a>
<ol type="A">
<li><a href="#mail-shield">Mail shield</a></li>
<li><a href="#safe-copy">Safe copy</a></li>
<li><a href="#mail-hosting">Mail hosting</a></li>
</ol>
</li>
<li><a href="#sending-modes">Sending modes</a></li>
<li><a href="#settings">Settings</a></li>
<li><a href="#command-line">Command line</a></li>
<li><a href="#encryption-step-by-step">Encryption, step by step</a></li>
<li><a href="#security-and-the-maths">Security and the maths</a></li>
<li><a href="#works-with-your-stack">Works with your stack</a></li>
<li><a href="#what-it-keeps">What it keeps</a></li>
<li><a href="#things-people-ask">Things people ask</a></li>
<li><a href="#if-something-looks-wrong">If something looks wrong</a></li>
<li><a href="#what-changed-in-version-2">What changed in version 2</a></li>
<li><a href="#status-and-limits">Status and limits</a></li>
<li><a href="#repository-layout">Repository layout</a></li>
<li><a href="#credits-and-licence">Credits and licence</a></li>
</ol>

## Why AliasZero

Forwarding `support@` to your mailbox looks like enough, but a plain forward breaks in four places:

1. The reply comes from you. Your mail app sends from your personal address, so the customer learns it.
2. Anyone could pose as support. Once replies go through a relay, the relay has to know that a reply is yours, and anyone can type any From.
3. Your address hides in the details. Received lines, Message-IDs, the quoted "you wrote" line and your signature can all name your mailbox even when the From is right.
4. The thread falls apart. Mail apps group a conversation by Message-ID. If the relay drops those ids, every answer lands as a new mail. If it passes them through, your provider's ids reach the customer.

Hosted helpdesks get around this by moving your support into their own inbox, on their servers. AliasZero keeps your inbox and keeps the data on your server. A DKIM signature tied to your mailbox proves a reply is yours. The outgoing message is built from scratch, and a map for each conversation rewrites the threading ids. [The maths behind it](https://alveeerahman.github.io/AliasZero/docs/security.html#the-maths-behind-it) writes each of these down exactly.

## What you get

- As many support addresses as you need, sharing one inbox or each with a mailbox of its own.
- Replies in the same thread, from your support name, signed for your domain. Nothing in the headers or the quoted text names you.
- Proof that a reply is yours. Anyone else who writes to a reply address is refused.
- Mail that waits instead of getting lost. DNS, DMARC and key lookups only warn, and when your server is down the Worker tells the sender's server to try again later.
- A way to write first. Send to the support address with the person's address at the front of the Subject, and it goes out from that support address.
- Calendar invitations you can answer. Accept and Decline go back through the relay, so the customer sees the support address.
- Mail a customer encrypts with S/MIME, PGP or Outlook's Encrypt passes through untouched.
- An optional mail shield that forwards a clean copy of each mail, and gives you the original when you answer its note.
- The database key kept apart from the data, and backups sealed to a recovery key that stays offline with you.
- A one-command installer, and a doctor that checks your settings, key, database and DNS records.
- Contact forms from any backend, with clients for Go, TypeScript and Python.
- No owner dashboard, on purpose. You list, close and reopen conversations from the command line over SSH.

## How it works

<p align="center"><img src="docs/images/workflow/reply-flow.png" width="900" alt="How a reply moves through AliasZero, in eight steps with one optional step. 1, Jane writes to support@example.com from any mail app. 2, Cloudflare Email Routing receives it and the Email Worker posts it to your server, signed with your secret. 3, AliasZero checks the signature and its age, drops bounces, loops and repeats, and finds or opens Jane&#x27;s conversation with its own reply address. Optional and off until you turn it on: the mail shield builds the mail and its files again from their harmless parts, and keeps the original when something was left out, which you get by answering the note. With the shield off, the mail goes straight on. 4, the mail reaches your mailbox from Jane via Support, at a reply+ address, sent over TLS 1.2 or later by your SMTP provider or by AliasZero itself. 5, you answer, your mail provider signs the reply with DKIM, and it comes back through Cloudflare. 6, AliasZero checks the reply: From is an owner, DKIM passes and signs Date and Message-ID, the reply address is in a signed To or Cc or Microsoft signed it, and the date is at most 7 days back and 1 day ahead. An auto-reply is dropped and anything else that fails bounces, and when your provider signed it the reason goes to your own mailbox in a note. 7, your address becomes support@ and your name the support name. 8, Jane gets the answer from support@example.com in the same thread."></p>

1. A customer writes to `support@`. The Worker posts the raw message to AliasZero with an HMAC signature.
2. AliasZero opens a conversation with a random reply token. It forwards the mail to you with From and Reply-To set to `reply+<token>@yourdomain`, and shows the customer's name and address in the display name.
3. You reply. Your provider sends it to the reply address, so Cloudflare hands it back to the Worker.
4. AliasZero checks that the reply came from one of your mailboxes, with a valid DKIM signature from that mailbox's own domain.
5. It builds a new message from your support address to the customer, threaded onto the messages the customer already has. The body and attachments stay, and your private address in them becomes the support address.
6. The mail is signed for your domain and goes out over TLS. The customer's next message joins the same thread.

These diagrams show the three paths in order. [docs/V2-GUIDE.md](docs/V2-GUIDE.md) explains each step.

<details>
<summary><b>A customer writes to a support address</b></summary>

```mermaid
sequenceDiagram
    autonumber
    actor J as Jane (customer)
    participant CF as Cloudflare Email Routing and Worker
    participant AZ as AliasZero relay
    participant SP as Your mail provider's servers
    participant IN as Your inbox
    J->>CF: Mail to support@example.com
    CF->>AZ: HTTPS POST, signed with HMAC-SHA256
    AZ->>AZ: Check the signature, its age and that it is new
    AZ->>AZ: Address paused, disabled or sender blocked?
    AZ->>AZ: Drop bounces, loops and repeats. Check the hourly limit
    opt ALIASZERO_DMARC_ACTION is hold or reject
        AZ->>AZ: Sender's domain failed DMARC: hold for you, or refuse
    end
    opt ALIASZERO_SPAM_URL is set
        AZ->>AZ: Ask rspamd. Label as spam, or refuse
    end
    AZ->>AZ: Find or open the conversation and its reply+ token
    alt The body is encrypted (S/MIME, PGP, Outlook Encrypt, Proton)
        AZ->>AZ: Leave the body byte for byte
    else Plain mail
        AZ->>AZ: Re-encode only parts the next server can't take
    end
    opt ALIASZERO_SHIELD is on
        AZ->>AZ: Build the mail again from its harmless parts, keep the original if something was left out
    end
    AZ->>AZ: Invitations and mail links answer through the relay
    AZ->>SP: Port 25, STARTTLS required, signed with your DKIM key
    SP->>IN: "Jane via Support", From and Reply-To reply+token@example.com
```

</details>

<details>
<summary><b>You reply through the alias</b></summary>

```mermaid
sequenceDiagram
    autonumber
    actor Y as You
    participant P as Your mail provider
    participant CF as Cloudflare and Worker
    participant AZ as AliasZero relay
    participant SP as Jane's mail servers
    actor J as Jane
    Y->>P: Press Reply. To is reply+token@example.com
    P->>CF: Reply, DKIM signed by your provider
    CF->>AZ: HTTPS POST, signed with HMAC-SHA256
    AZ->>AZ: One From, an owner of this address, aligned DKIM valid
    AZ->>AZ: Signature covers Date, Message-ID and To, or Microsoft signed it
    AZ->>AZ: Dated at most 7 days back and 1 day ahead, never sent before
    alt A check fails, or the reply is encrypted and pass-through is off
        AZ-->>CF: Refused with the reason
        CF-->>Y: Bounce that says why
    else Jane's address bounced or complained before
        AZ-->>Y: Bounce: replies to this address are stopped
    else Every check passes
        AZ->>AZ: Rebuild the mail and drop your headers
        AZ->>AZ: Your address becomes support@, threading ids are mapped
        opt ALIASZERO_REPLY_CC is on
            AZ->>AZ: Add the others Jane wrote to as Cc
        end
        AZ->>SP: Port 25, STARTTLS required, signed with your DKIM key
        SP->>J: From support@example.com, same thread, signed for example.com
    end
```

</details>

<details>
<summary><b>You write first with a Subject start</b></summary>

```mermaid
sequenceDiagram
    autonumber
    actor Y as You (owner mailbox)
    participant P as Your mail provider
    participant AZ as AliasZero relay
    actor J as jane@customer.example
    Y->>P: To founder@example.com<br/>Subject "jane@customer.example: Your listing is live"
    P->>AZ: DKIM signed mail, through Cloudflare
    alt From is not an owner, the owner checks fail, or the Subject does not start with an address and a colon
        AZ->>Y: Treated as ordinary support mail and forwarded to the inbox
    else From is an owner who passes the owner checks, and the Subject starts with an address
        AZ->>AZ: Your mailbox answers for founder@? The signature covers Subject?
        AZ->>AZ: The person is not on your domain, not your mailbox, not in To or Cc?
        alt A check fails
            AZ-->>Y: Bounce with the reason. Nothing is sent
        else The same mail arrives a second time
            AZ->>AZ: Already sent once, ignored
        else Your provider does not sign To (Outlook)
            AZ->>Y: Confirmation note. Reply within 24 hours to send it
        else Every check passes
            AZ->>J: From founder@example.com, Subject "Your listing is live"
            Note over AZ,J: A new conversation with its own reply+ address
        end
    end
```

</details>

## What runs where

One program, `aliaszero`, does the work on your server. Everything here is what a normal install makes or needs.

| Part | Where | Notes |
|---|---|---|
| Program | `/usr/local/bin/aliaszero` | Owned by root. The installer builds it from your checkout. |
| Service | `aliaszero.service` (systemd) | Runs as the `aliaszero` user with no capabilities, a read-only system and its own `/tmp`. |
| Settings | `/etc/aliaszero/env` | `root:aliaszero`, mode `0640`. Holds the secret you share with the Worker. |
| Database key | `/etc/aliaszero/data-key.cred` | An encrypted systemd credential. Without `systemd-creds` it is `/etc/aliaszero/data.key`. |
| DKIM key | `/etc/aliaszero/dkim.pem` | Signs mail that AliasZero delivers itself. |
| Database | `/var/lib/aliaszero/aliaszero.db` | SQLite. Addresses, names and tokens are sealed. |
| Email Worker | Cloudflare, `aliaszero-inbound` | Posts incoming mail to `https://yourdomain/aliaszero/inbound`. |

These are the network paths it uses:

| Direction | Port | What for |
|---|---|---|
| In, from Cloudflare only | TCP 443 on your web server | The Worker's posts. Caddy passes `/aliaszero/inbound` to `127.0.0.1:8090`. |
| In, localhost only | TCP 8090 | The relay itself and `/healthz`. Never open it to the internet. |
| In, optional | UDP 7443 | Only if you receive mail over Line (`ALIASZERO_LINE_LISTEN`). |
| Out | TCP 465, 587 or your service's port | With an SMTP relay. |
| Out | TCP 25 | With direct delivery. |
| Out | TCP 443 | MTA-STS and AliasZero policy files, and PGP key lookups when you turn them on. |
| Out | UDP 7443, or the port the other server publishes | Line, to other AliasZero servers. |
| Out | UDP and TCP 53 | DNS. |

In DNS you need Cloudflare's MX records, an SPF record, a DKIM record and a DMARC record. Direct delivery also needs reverse DNS for the sending IP. `aliaszero doctor` checks them.

## Install

You need:

- a domain on Cloudflare with Email Routing on
- a Linux server with systemd, git and Go 1.27 or newer
- Node 22.12 or newer, to deploy the Worker
- a web server in front with a valid certificate (Caddy in the examples)
- a way to send: an SMTP relay account, or outgoing port 25 ([Sending modes](#sending-modes))

<p align="center"><img src="docs/images/workflow/install-deploy.png" width="900" alt="Install and deploy in eight steps. On your server: get the code with a clean checkout, run install.sh to make the aliaszero user, a new secret and the systemd service, let the doctor check settings, DNS and keys, where a FAIL line stops the service and WARN lines only warn, and add the printed Caddy block. In Cloudflare: deploy the Worker and give it the same secret, route a test address to it, write to the test address and press Reply in your mailbox, then add Subaddressing and a reply@ rule and point support@ at the Worker. Optional: a resolver on your server that checks DNSSEC, for internal encryption and DANE. Install Unbound on 127.0.0.1:53 and set ALIASZERO_PIPE_RESOLVER and ALIASZERO_DANE_RESOLVER to it. To update, pin the release: fetch the tags, check out the release&#x27;s tag, run install.sh with ALIASZERO_COMMIT set to that commit, then run aliaszero doctor. It keeps the settings and the database, and installs the new program and service file."></p>

On the server, from a clean checkout:

```
git clone https://github.com/AlveeeRahman/AliasZero.git && cd AliasZero
sudo ./deploy/install.sh --domain example.com \
  --alias "Example Support <support@example.com>" \
  --alias "Founder <founder@example.com>" \
  --alias "Sales <sales@example.com>" \
  --owners "you@gmail.com, you@proton.me" \
  --inbox "founder@example.com=you@outlook.com"
```

Give `--alias` once for each support address. `--owners` lists the mailboxes you reply from, and customer mail goes to the first one. `--inbox` sends one address to a mailbox of its own.

The installer builds AliasZero, creates its user, writes `/etc/aliaszero/env` with a new secret, asks for the SMTP password without showing it, starts the service and runs the doctor. A `FAIL` line from the doctor stops the service again. It never changes Cloudflare, DNS or your web server.

For another sending service, add `--smtp-host`, `--smtp-user` and `--smtp-port`. For direct delivery, add `--send direct`. `--recovery-key recovery.key.pub` turns on sealed backups, and [docs/RECOVERY.md](docs/RECOVERY.md) shows how to make that key on your own computer. `./deploy/install.sh --help` lists every option.

### Finish the setup

The installer prints what is left for you:

1. Publish the DNS records it shows. With an SMTP relay, add the DKIM and SPF records of that service.
2. Paste the printed Caddy block into your site, above any catch-all `handle` ([more on this step](docs/SETUP.md#3-expose-the-endpoint)). It lets in Cloudflare's addresses only.
3. Tell AliasZero that Caddy is a proxy it can trust, so its limits see each client's own address:

   ```
   echo 'ALIASZERO_TRUSTED_PROXIES=127.0.0.1' | sudo tee -a /etc/aliaszero/env
   sudo systemctl restart aliaszero
   sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy
   ```

4. Deploy the Worker. Set `ALIASZERO_URL` in `wrangler.toml` to `https://example.com/aliaszero/inbound` and `FALLBACK_TO` to your inbox, then give it the server's secret:

   ```
   cd workers/inbound && cp wrangler.toml.example wrangler.toml
   npx wrangler@4.171.0 deploy
   sudo sed -n 's/^ALIASZERO_SECRET=//p' /etc/aliaszero/env | npx wrangler@4.171.0 secret put ALIASZERO_SECRET
   ```

5. In Cloudflare Email Routing, turn on Subaddressing. Add a rule for `reply@example.com` and one for a test address, both with "Send to a Worker" and `aliaszero-inbound`. Add the test address to `ALIASZERO_ALIASES` and restart the service.

Set SSL/TLS in Cloudflare to Full (strict). Leave the Worker's path out of any rate limiting or WAF rule that would catch it. [The setup guide](https://alveeerahman.github.io/AliasZero/docs/setup.html) has every step with its checks, and [the deploy checklist](docs/DEPLOY_CHECKLIST.md) lists the Cloudflare and web server settings with safe defaults.

### Test it

```
sudo aliaszero check
sudo aliaszero doctor
curl -s http://127.0.0.1:8090/healthz
```

The health check answers `ok`. In the doctor's output, `FAIL` lines are settings to fix. DNS results are `WARN` lines and never stop mail, except an MTA-STS policy in enforce mode that leaves out one of your MX hosts. That one is a `FAIL`, because senders that check MTA-STS will not deliver to that host.

Then send a mail to the test address from a mailbox that is not one of your owners. It should reach your inbox from `<sender name> via <support name>`. Reply from an owner mailbox, and the test mailbox should get the answer from the support address in the same thread. When that works, point the real `support@` rule at the Worker.

After a week, make your domain harder to forge. [Step 7 of the setup guide](docs/SETUP.md#7-tighten-dmarc-and-transport) raises DMARC from `p=none` to `p=reject`, and [the encryption guide](docs/ENCRYPTION.md#level-1-make-senders-use-tls-to-reach-you-mta-sts-and-tls-rpt) adds MTA-STS and TLS reports, so other servers must use TLS to reach you.

### Optional: a resolver that checks DNSSEC

Internal encryption and DANE trust DNS answers only from a resolver on this machine that checks DNSSEC. Many servers' default resolver doesn't. Unbound does once it is installed:

```
sudo apt-get install -y unbound bind9-dnsutils
printf 'server:\n  interface: 127.0.0.1\n  port: 53\n' | sudo tee /etc/unbound/unbound.conf.d/aliaszero.conf
sudo systemctl restart unbound
dig @127.0.0.1 isc.org +dnssec | grep flags
```

The flags line should show `ad`. Add these lines to `/etc/aliaszero/env`, restart AliasZero and run the doctor:

```
ALIASZERO_PIPE_RESOLVER=127.0.0.1:53
ALIASZERO_DANE_RESOLVER=127.0.0.1:53
```

If something else already uses port 53 on 127.0.0.1, use another port such as 5335 in all three places.

### Update

Fetch the release you want, check it out, then run the installer pinned to that commit:

```
cd AliasZero
git fetch --force --tags origin
git checkout --detach v2.2.4
sudo ALIASZERO_COMMIT="$(git rev-parse HEAD)" ./deploy/install.sh
sudo aliaszero doctor
```

The installer stops if the checkout is at another commit. It keeps your settings and the database. Use the tag of the release you want, or a full commit id. `aliaszero version` prints what you run.

### Check a download

Every release on the [releases page](https://github.com/AlveeeRahman/AliasZero/releases/latest) carries Linux amd64 and arm64 programs and `SHA256SUMS`, signed with ML-DSA-87. The public key is [`release-signing.pub`](release-signing.pub). Use an `aliaszero` you built from source or already trust, not the one inside the download:

```
aliaszero verify-release --pub release-signing.pub SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

The first command fails if anyone changed `SHA256SUMS` after it was signed.

### Uninstall

Point the Email Routing rule for `support@` back at your inbox first, so no mail is lost. Then:

```
sudo systemctl disable --now aliaszero
sudo rm /etc/systemd/system/aliaszero.service /usr/local/bin/aliaszero
sudo rm -r /etc/aliaszero /var/lib/aliaszero
sudo userdel aliaszero
```

Remove the Caddy block and delete the Worker in the Cloudflare dashboard.

## Everyday use

To answer a customer, press Reply on the forward. Reply addresses work from every mailbox in `ALIASZERO_OWNERS`, and the reply address must be in To or Cc.

To write first, send a new mail to the support address and put the person's address and a colon at the front of the Subject:

```
To: support@example.com
Subject: jane@customer.example: Your listing is live
```

Jane gets it from `support@example.com` with the Subject `Your listing is live`. A mail to `reply+new.jane=customer.example@example.com` does the same. To pick the support address it comes from, add its local part, as in `reply+new.jane=customer.example=sales@example.com`.

Outlook.com and Microsoft 365 don't sign the To header, so AliasZero can't tell that you sent a first mail to that address. It holds the mail and sends you a note. Reply to the note within 24 hours and your mail goes out as written. If you didn't write to that person, ignore the note.

To answer a calendar invitation, press Accept or Decline. The answer goes through the relay, and the customer sees the support address.

To get a kept original back, answer the note about it from the mailbox that got it. When the note came as its own mail, reply to it. When it sits at the top of a customer's mail, write to the address in the note, because Reply there goes to the customer. An empty mail is enough, and it works once.

[docs/REPLY-ROUTING.md](docs/REPLY-ROUTING.md) explains each route. [AGENTS.md](AGENTS.md) has the same rules for AI agents that draft or send mail for you.

### Many support addresses

List every address in `ALIASZERO_ALIASES`, separated by `;`. To give one a mailbox of its own, list it in `ALIASZERO_ALIAS_INBOXES`:

```
ALIASZERO_ALIASES=Example Support <support@example.com>; Founder <founder@example.com>; Sales <sales@example.com>
ALIASZERO_OWNERS=you@proton.me
ALIASZERO_ALIAS_INBOXES=founder@example.com=you@outlook.com; sales@example.com=sales1@mail.example,sales2@mail.example
```

- Mail to an address that isn't listed goes to `ALIASZERO_FORWARD_TO`, or to the first owner.
- Only the mailboxes listed for an address can answer as it. Only `ALIASZERO_OWNERS` can answer the rest.
- A mailbox can be in one place only: `ALIASZERO_OWNERS`, or one list in `ALIASZERO_ALIAS_INBOXES`. The server refuses to start otherwise.
- Each new address needs its own Email Routing rule that points at the Worker.
- Add only your own mailboxes. Never add a customer's address, and never one on your support domain, which would make a loop.

`aliaszero addresses add` and `aliaszero domains add` do the same while the service runs.

## Optional features

Everything in this section is off until you turn it on.

### Mail shield

With `ALIASZERO_SHIELD=on`, AliasZero takes each customer mail and its attachments apart and forwards a new copy made from the harmless parts only. Scripts, macros, trackers, hidden text and programs stay behind. When something was left out, it keeps the original for 30 days and the mail says how to get it.

The shield reads each mail in a process of its own that gets no settings and no keys. On Linux 5.13 and newer that process can't open files, and from Linux 6.7 it can't open network connections either.

Start with `ALIASZERO_SHIELD=watch`, which only writes in a header what the shield would do. After a week, look at a few headers and switch to `on`. `sudo aliaszero check` cleans a small test mail and says whether the shield works on your server.

Some documents can't be made safe on the AliasZero server. An optional second machine, the scan room, opens them in throwaway gVisor containers with no network and sends back pictures of the pages. AliasZero builds a new PDF from those. It needs 4 GB of memory or more, and you set it up with `scanroom/setup.sh` and `ALIASZERO_SCANROOM_CMD`. [Mail shield](docs-src/mail-shield.md) covers both.

### Safe copy

With `ALIASZERO_SAFE_COPY=dir`, AliasZero keeps a sealed copy of mail it had in hand and could not deliver. `post` sends the copy to your own HTTPS endpoint instead, and `both` does both. Only your offline recovery key opens a copy, so you need `ALIASZERO_RECOVERY_PUBLIC_KEY` first. `aliaszero safe` lists copies, opens them and sends them again. [Safe copy](docs-src/safe-copy.md) has the steps.

### Mail hosting

With `ALIASZERO_MAILHOST=stalwart`, AliasZero hosts mailboxes such as `support@customer-domain.com` on a [Stalwart](https://stalw.art) server you run. `aliaszero mailhost customer NAME` prints a private panel link. There the customer adds a domain, proves they own it with a TXT record, and makes mailboxes once the MX, SPF, DKIM and DMARC records are right. Your own relay keeps sending as before.

Reading a hosted mailbox in Gmail or Outlook is open for testers. If you try it, please open an issue and tell us how it went. [Mail hosting with Stalwart](docs-src/mail-hosting.md) has the setup and every setting.

## Sending modes

`ALIASZERO_SEND` picks how mail leaves.

- `relay` hands the mail to an SMTP service such as Resend or Amazon SES over TLS. It works on hosts that block port 25. The service can read the mail it sends.
- `direct` signs the mail with your own DKIM key and delivers it to the receiving server on port 25, always over TLS. Nobody in between handles the mail. Your host has to allow outgoing port 25 and let you set reverse DNS. If it doesn't, a small VPS can carry port 25 for you over WireGuard or SOCKS5, and it sees only TLS it can't read.
- `auto` is the default. With both set up, it checks port 25 at each start, delivers directly when it answers and uses the relay when it doesn't.

AliasZero also knows Postmark, Mailgun, SendGrid, Brevo, Zoho ZeptoMail, Mailtrap, SMTP2GO and Mailjet by their SMTP host. For Resend, Postmark, Mailgun and SendGrid it can take delivery events, so a late bounce stops later mail to that address. [Sending mail](docs-src/sending.md) has a section for each, and [Set up on any host and sending service](docs-src/setup-any-host.md) shows how to test which ports your host lets out.

## Settings

Every setting is an environment variable in `/etc/aliaszero/env`. Restart the service after a change. This table has the ones most setups touch. [Settings](docs-src/configuration.md) lists all of them with their defaults, and `deploy/env.example` has them as a file.

| Variable | Meaning |
|---|---|
| `ALIASZERO_SECRET` | Shared with the Worker. At least 32 characters. |
| `ALIASZERO_DOMAIN` | The domain of the support and reply addresses. |
| `ALIASZERO_MORE_DOMAINS` | More domains on the same install, separated by commas. |
| `ALIASZERO_ALIASES` | Every support address, separated by `;`, each with a display name. |
| `ALIASZERO_OWNERS` | Mailboxes allowed to reply, separated by `,`. |
| `ALIASZERO_FORWARD_TO` | Where customer mail goes. Default: the first owner. |
| `ALIASZERO_ALIAS_INBOXES` | Gives a support address an inbox of its own, as `address=mailbox`, separated by `;`. See [Many support addresses](#many-support-addresses). |
| `ALIASZERO_LISTEN` | Where the server listens. Default `127.0.0.1:8090`. |
| `ALIASZERO_TRUSTED_PROXIES` | Proxies whose `X-Forwarded-For` names the client, such as `127.0.0.1` for Caddy on the same host. |
| `ALIASZERO_SEND` | `auto` (default), `relay` or `direct`. See [Sending modes](#sending-modes). |
| `ALIASZERO_SMTP_HOST`, `_SMTP_PORT`, `_SMTP_USERNAME`, `_SMTP_PASSWORD` | The SMTP relay. |
| `ALIASZERO_DKIM_KEY` | With `direct`, the key that signs outgoing mail. `aliaszero dkim-key` makes it. |
| `ALIASZERO_DKIM_KEY_NEXT`, `ALIASZERO_DKIM_SELECTOR_NEXT` | During a DKIM key rotation, the new key and its selector. Mail is signed with both keys until you switch. |
| `ALIASZERO_EHLO_NAME`, `ALIASZERO_EXIT_IP`, `ALIASZERO_SOCKS5` | The EHLO name, the IPs mail leaves from when they differ from its address, and a SOCKS5 proxy for port 25. |
| `ALIASZERO_PIPE_RESOLVER`, `ALIASZERO_DANE_RESOLVER` | Resolvers on this machine that check DNSSEC, for internal encryption and for DANE. A comma list is asked in order. |
| `ALIASZERO_SHIELD` | The mail shield: `off` (default), `watch` or `on`. |
| `ALIASZERO_SHIELD_IMAGES` | `block` (default) leaves out pictures that load from the internet. `keep` leaves out only the tiny ones that track you. |
| `ALIASZERO_SCANROOM_CMD` | The full path of the program that leads to the scan room. Needs the shield on. |
| `ALIASZERO_SAFE_COPY`, `_SAFE_DIR`, `_SAFE_DAYS`, `_SAFE_MAX_MB`, `_SAFE_URL`, `_SAFE_SECRET`, `_SAFE_URL_PRIVATE` | Safe copy: `off` (default), `dir`, `post` or `both`, and where copies go. |
| `ALIASZERO_RECOVERY_PUBLIC_KEY` | Your offline recovery key's public half. Turns on backups and the recovery copy of the key. |
| `ALIASZERO_BACKUP_DIR`, `_BACKUP_EVERY`, `_BACKUP_KEEP` | Where backups go, how often and how many to keep. |
| `ALIASZERO_DMARC_ACTION` | Customer mail whose From domain failed DMARC: `label` (default) marks it `Unverified:`, `hold` keeps it and sends you a note, `reject` refuses it. |
| `ALIASZERO_SPAM_URL` | Your own rspamd, such as `http://127.0.0.1:11333`, to score customer mail. |
| `ALIASZERO_RATE_PER_HOUR`, `ALIASZERO_DOMAIN_RATE_PER_HOUR`, `ALIASZERO_DMARC_FAIL_RATE_PER_HOUR`, `ALIASZERO_DAILY_SEND_LIMIT` | Limits per customer, per sender domain, for mail that proved no domain, and for all mail in a day. `0` turns one off. Keep the daily limit within your sending service's allowance. Mail over a limit waits at the sender's server. |
| `ALIASZERO_KEEP_DAYS` | How long a quiet conversation is kept. Default `180`. |
| `ALIASZERO_LEAK_POLICY` | Your address in reply text: `rewrite` (default), `block` or `off`. |
| `ALIASZERO_OWNER_NAMES` | Extra names your mail apps put in quote lines, separated by `,`. The name in your reply's From is always covered. |
| `ALIASZERO_SENDER_NOTICE` | Show the sender's real address on forwards. Default `on`. |
| `ALIASZERO_REPLY_CC` | `on` sends replies to the other To and Cc addresses of the customer's mail too, when it passed DMARC. Default `off`. |
| `ALIASZERO_ALLOW_OUTLOOK` | `1` (default) accepts replies Microsoft signed, which don't sign the To header. [SECURITY.md](SECURITY.md) says what that risks. `0` refuses them. |
| `ALIASZERO_OUTLOOK_START` | Your first mail when its signature doesn't cover To. `confirm` (default) holds it until you answer a note, `refuse` refuses it. |
| `ALIASZERO_ALLOW_UNSIGNED_TO` | `1` accepts replies from any other provider that doesn't sign the To header, with the same risk. Default `0`. |
| `ALIASZERO_ENCRYPTED_REPLIES` | Your reply when it is encrypted: `refuse` (default) bounces it with the reason, `pass` sends it unchanged. |
| `ALIASZERO_PGP`, `_PGP_OWNER_KEY`, `_PGP_INBOX_KEYS`, `_PGP_WKD` | PGP. Off by default. `_PGP_INBOX_KEYS` gives each inbox its own key, as `mailbox=/full/path.asc`, separated by `;`. |
| `ALIASZERO_LINE`, `ALIASZERO_LINE_LISTEN`, `ALIASZERO_PIPE` | Line and internal encryption between AliasZero servers. On by default for sending. `ALIASZERO_LINE_LISTEN=:7443` also receives over Line. |
| `ALIASZERO_MAILHOST` | `stalwart` turns on mail hosting. Default `off`. |

## Command line

`aliaszero help` prints this list:

```
  init --domain D --alias A --owners O   print a starting settings file
  doctor [--json]                        check settings, key, database and DNS,
                                         --json prints JSON Lines
  line keygen FILE | pin FILE | status   Line keys and fallback counts
  pipe setup | rotate | check DOMAIN     internal encryption between AliasZero
                                         servers: make keys, print the records,
                                         test a domain
  mta-sts [--mode testing|enforce]       print the MTA-STS and TLS reporting
                                         records and policy for your domain
  dmarc FILE-OR-FOLDER ...               explain the DMARC reports in these files
                                         and say when a stricter rule is safe
  dkim-key FILE                          make the DKIM key for direct delivery
                                         and print its DNS record
  check                                  show what the settings will do
  threads                                list conversations
  revoke ID                              close a conversation
  reopen ID                              open a closed conversation again
  revoke-customer ADDRESS                close every conversation with one customer
  suppressed                             list customer addresses that bounced or
                                         complained, which get no more replies
  unsuppress ADDRESS                     allow replies to one of them again
  held                                   list mail held because the sender's
                                         domain failed DMARC
  release ID                             forward a held mail (the service sends
                                         it within a minute)
  drop ID                                delete a held mail
  failures                               list the last sends the receiving
                                         server did not take
  queue                                  list outgoing mail waiting for another
                                         try (owners' mail is kept until it
                                         goes out)
  queue retry ID                         try a queued or stopped mail again now
  queue drop ID                          remove a queued mail, it is not sent
  domains [add|remove DOMAIN]            list, add or remove your mail domains
                                         without a restart
  addresses                              list the support addresses and whether
                                         each one is on, paused or disabled
  addresses add "Name <ADDRESS>" [--owners a@x,b@y] | remove ADDRESS
                                         add or remove a support address
                                         without a restart
  pause ADDRESS                          hold new mail to a support address for
                                         you to release or drop
  disable ADDRESS                        refuse new mail to a support address,
                                         the sender gets a bounce
  enable ADDRESS                         forward mail to the address again
  block SENDER                           drop mail from an address, or from a
                                         whole domain written as @domain
  unblock SENDER                         lift a block
  blocks                                 list blocked senders
  wkd ADDRESS                            look up the PGP key an address publishes
  relay-key [ADDRESS]                    print the relay key for an address (2.0
                                         dropped the relay key, off by default)
  key COMMAND                            move, rotate and recover the database key
                                         (aliaszero key for the list)
  safe list | open | resend | repost | drop | secret
                                         sealed copies of mail that could not
                                         be delivered (ALIASZERO_SAFE_COPY)
  backup                                 write one sealed, signed backup now
  restore --recovery-key F --signer F BACKUP FOLDER
                                         open a backup with your offline key
  release-key-new --out FILE             make a release signing key (ML-DSA-87)
  release-sign --key FILE SHA256SUMS     sign a release
  verify-release --pub FILE SHA256SUMS   check a release signature
  mailhost customer NAME | customers | ping
                                         optional mail hosting with Stalwart:
                                         make a customer's panel link, list
                                         customers, check Stalwart answers
  serve                                  run the relay
  version                                print the version
  help                                   print this list
```

Run them with `sudo`, for example `sudo aliaszero threads`. They read the database key as root and open the database as its owner, so files stay owned by the service user.

## Encryption, step by step

There are two kinds of encryption here. The person writing does the external kind: they encrypt the mail in Outlook, Proton, Apple Mail or a PGP tool, and AliasZero passes it on byte for byte without opening it. The internal kind is AliasZero's own, parts A and B below.

1. TLS on every hop. Each link between two machines uses TLS 1.2 or later.
2. A post-quantum key exchange. AliasZero offers the hybrid group X25519MLKEM768 when it opens TLS, so an attacker has to break both X25519 and ML-KEM (NIST FIPS 203). A server that doesn't support it gets the classic exchange. `ALIASZERO_SMTP_PQ=require` refuses a relay without it.
3. STARTTLS that can't be stripped. When AliasZero delivers mail itself, it requires STARTTLS and checks the certificate, with MTA-STS and DANE where the receiving domain publishes them. If TLS fails, the mail waits in the queue. It is never sent in clear.
4. A, keys you can trust through DNS. Each AliasZero server publishes its keys in a TXT record, a policy file served over HTTPS and, if the zone is signed with DNSSEC, a TLSA record. The sender trusts a key through a pin you set, DANE, or the HTTPS certificate, in that order.
5. B, the sealed envelope. The sender seals the whole mail with HPKE (RFC 9180): ML-KEM-768 with X25519 to agree on a one-time key, then AES-256-GCM. It signs the mail with Ed25519 and ML-DSA-65 (NIST FIPS 204). Only the receiving AliasZero server can open it.
6. Line, QUIC without head-of-line blocking. Each message gets its own QUIC stream, with TLS 1.3 and X25519MLKEM768 required, so a lost packet holds up only its own message.
7. Sealed storage. Addresses, names and tokens are sealed in SQLite with AES-256-GCM. Backups are sealed to an offline key with ML-KEM-1024 and P-384 and signed with ML-DSA-87.

Steps 4 to 6 work only when both sides run AliasZero, and sending that way is on by default. The receiving server opens the mail before it reaches the inbox, so this protects the path between the two servers. It isn't end-to-end encryption. Mail to and from everyone else takes the normal mail path, protected by steps 1 to 3.

[Version 2 on the docs site](https://alveeerahman.github.io/AliasZero/docs/version-2.html) explains A, B and Line with the theory behind each. [docs/ENCRYPTION.md](docs/ENCRYPTION.md) has the full hop table, and [docs/V2-OWNER-PIPE.md](docs/V2-OWNER-PIPE.md) has the setup for A and B.

## Security and the maths

AliasZero makes three promises. Nobody else can send as support, your private address never reaches a customer, and customer data stays private at rest.

- [Security](https://alveeerahman.github.io/AliasZero/docs/security.html) lists every check the code makes, with the folder that makes it and the maths behind it.
- [docs/V2-GUIDE.md](docs/V2-GUIDE.md) has the threat model, the data-flow diagram and the table of who can read mail at each hop.
- [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) maps the defences to MITRE ATT&CK and D3FEND.
- [docs/HARDENING.md](docs/HARDENING.md) covers the limits against scanners and floods.
- [SECURITY.md](SECURITY.md) says how to report a problem privately.

The [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/AlveeeRahman/AliasZero) grades how safely a project is built and kept. It runs on every push to `main`, and the badge at the top shows today's score. Some of its checks need a project history rather than code, such as the age of the repository and reviewed pull requests.

## Works with your stack

A contact form on your site can use the same relay. Your backend makes one signed HTTP call, `POST /inbound`, described in [api/openapi.yaml](api/openapi.yaml), and the clients make that call for you. The form then reaches you like any other support mail, and you answer it from your mailbox.

<p align="center"><img src="docs/images/workflow/contact-forms.png" width="900" alt="A contact form on your own website, in four lanes: visitor, your backend, your server and your mailbox. The visitor fills in the form. The contact handler checks the origin, a 64 KiB body limit and every field. The client builds the mail, signs it and posts it to POST /inbound. AliasZero checks the signature and forwards the mail to you. You press Reply and the visitor gets it from support@. A refused form gets 400 with the field errors, 422 when the relay refuses the mail, or 502 for a server problem."></p>

| Your stack | Use | What you get |
|---|---|---|
| Go (`net/http`, or any router that takes an `http.Handler`) | [`clients/go`](clients/go) | `ContactHandler`, a ready endpoint, plus `Client`, `Sign` and `VerifySignature`. Standard library only. A runnable form is in `clients/go/examples/contactform`. |
| Node, Bun, Deno, edge runtimes | [`clients/js`](clients/js) | A TypeScript client and a handler. [`examples/node`](examples/node) shows plain `node:http` and Express. |
| Browser | `clients/js` browser entry | Posts the form to your backend. It holds no secret. |
| React | [`examples/react-astryx`](examples/react-astryx) | A contact form built on Meta's Astryx design system. |
| Python and Django | [`clients/python`](clients/python) | A client and a Django app. [`examples/django_site`](examples/django_site) is a working site. |
| Anything else | [`api/openapi.yaml`](api/openapi.yaml) | Sign one POST yourself. The signature is HMAC-SHA256 over the timestamp, the envelope and a hash of the body. |

Every client signs against the same test vector and answers with the same JSON, and CI runs each one against a real dev server. [clients/README.md](clients/README.md) shows each one, with the responses and errors. For Shopify, Wix, WordPress and other platforms, see [docs/V2-BACKEND-COMPAT.md](docs/V2-BACKEND-COMPAT.md).

The Go client is the reference and the one tested with real mail. The TypeScript and Python clients pass the same checks but have not carried real mail yet. If you build with Node, React, Python or Django, try your client on a test address and [tell us how it went](https://github.com/AlveeeRahman/AliasZero/issues/new/choose).

## What it keeps

The database holds:

- conversations: the reply token, the support address, the customer's name and address (sealed), and when each one started and last moved
- message ids, so replies thread correctly
- blind indexes for limits and replay checks, never an address
- customer PGP keys, when key lookup is on

Bodies and subjects are stored only for mail that is held or waiting, and always sealed. That covers a first mail that waits for your confirmation, a customer's mail held for your decision, an original the mail shield kept, and mail in the delivery queue. Quiet conversations are deleted after `ALIASZERO_KEEP_DAYS`.

Nobody can read the database without its key. Set a recovery key, so the service keeps a sealed copy of the key and signed, sealed backups. [docs/RECOVERY.md](docs/RECOVERY.md) has the steps.

## Things people ask

<details>
<summary><b>"Can someone who knows the reply address write as me?"</b></summary>

No. A reply address only lets a message out when it comes from one of your mailboxes with that mailbox's own valid DKIM signature. A forged From fails, a second From is refused, and so is a signed reply copied into another conversation.

</details>

<details>
<summary><b>"Does my address leak somewhere anyway?"</b></summary>

Not through the headers, because AliasZero builds the outgoing message from scratch. In the quoted text it replaces your owner addresses with the support address by default. What you type yourself, like your name or a phone number in your signature, goes out as written.

</details>

<details>
<summary><b>"What happens when my server is down?"</b></summary>

By default the Worker tells the sender's server to try again later, for customer mail and your replies alike, so mail arrives late but always through the relay. With `ALIASZERO_FALLBACK=off` the Worker bounces the mail for good instead. Only `forward-unsafe` sends customer mail straight to your inbox, marked with a header, and a reply to that copy would come from your private address.

</details>

<details>
<summary><b>"Is this end-to-end encrypted?"</b></summary>

No, and no relay that rewrites mail can be. AliasZero has to read each mail to take your address out of it, so whoever runs the server can read mail while it passes. Mail the customer encrypts before sending stays closed to the relay. [docs/V2-GUIDE.md](docs/V2-GUIDE.md#what-is-encrypted-and-where) shows what is encrypted at each step.

</details>

<details>
<summary><b>"What does it cost?"</b></summary>

Nothing from us. Cloudflare Email Routing and Email Workers have free plans. Direct delivery costs nothing, and an SMTP relay such as Resend has its own plans. You pay for the server you already run it on.

</details>

## If something looks wrong

- Your reply bounced with "this address only accepts replies from the mailbox owner". The From address is not in `ALIASZERO_OWNERS`, or your provider did not sign the reply for its own domain, or something changed the message after signing. `sudo journalctl -u aliaszero` says which: `reply from a stranger refused` or `reply failed sender check`.
- Your reply bounced with "an attachment the relay can't check" or "could not be read". AliasZero can't rewrite Outlook's `winmail.dat` or an opaque S/MIME message. Send the reply again as plain mail, without that attachment or without S/MIME signing.
- You got a note "AliasZero refused a mail from your mailbox". Your provider signed the mail, but it failed a later check, and the note gives the reason. For a reason about To or Cc, put the `reply+` address in To. For "too old", write the reply again and check the device clock.
- The customer's answer started a new thread. Their mail app sent no threading headers. The mail still reaches you.
- Customer mail arrives with an `X-AliasZero-Fallback` header. The Worker couldn't reach the server. Check the log and the health check, and don't reply to that copy, because the reply would come from your private address. If it happens only when many mails arrive at once, a Cloudflare rate limiting rule is counting the Worker's posts.
- Mail lands in spam. Run `sudo aliaszero doctor`, fix its DKIM, SPF and reverse DNS lines, and check that the received headers show `dkim=pass` and `dmarc=pass` for your domain.

[Troubleshooting](https://alveeerahman.github.io/AliasZero/docs/troubleshooting.html) has the rest.

## What changed in version 2

### 2.2.4

The stable release. It fixes one fault in the mail shield. A reply written in light text, as a dark mail app sends it, could arrive empty. Its words now arrive in a readable colour. If you use the mail shield, update.

### 2.2.3

Coming from 2.1.1, the stable release before it, you get:

- The optional [mail shield](docs-src/mail-shield.md), with a scan room on a second machine for documents it can't make safe.
- Kept originals back by answering the note about them.
- Calendar invitations and mail links that always answer through the relay, with the shield on or off.
- Optional [safe copy](docs-src/safe-copy.md) of mail that could not be delivered.
- Optional [mail hosting](docs-src/mail-hosting.md) with Stalwart.
- More sending services, and delivery events from four of them.
- `aliaszero dmarc` to read your DMARC reports, and `aliaszero doctor --json` for scripts.

[Release notes](https://alveeerahman.github.io/AliasZero/docs/release-notes.html) say what to check when you update.

### 2.1

- Line and internal encryption are on by default between AliasZero servers.
- ML-DSA-65 signatures on both.
- Spamhaus lists for mail you score with rspamd.
- The JavaScript client on npm as `@aliaszero/client`.

### 2.0

- Subject start, and as many support addresses as you need.
- Encrypted customer mail passed through untouched.
- A choice of an SMTP relay or direct delivery.
- Post-quantum TLS, the database key in an encrypted credential, and post-quantum backups.
- Line and internal encryption, off by default at first.

[CHANGELOG.md](CHANGELOG.md) is the full record, and [docs/V2-FEATURES.md](docs/V2-FEATURES.md) lists every version 2 feature with its proof.

## Status and limits

AliasZero is stable and live. Each release is tested with real mail on full round trips with Gmail, Outlook.com, Proton Mail and iCloud Mail. Amazon SES and Resend have carried real mail through it. The other sending services follow their own documentation and were tested against test servers, so if you use one, please tell us how it went in a GitHub issue. Mail hosting is new and open for testers.

- DNS and incoming mail have to be on Cloudflare.
- Whoever runs the server can read mail while it passes.
- Outlook.com may put the first forward from your domain in Junk. Mark it as not junk once.
- The mail shield can't judge what a mail asks you to do, and it can't look inside encrypted mail or files with a password.
- A mailbox, Cloudflare account or server that someone takes over is out of reach. Use two-step sign-in on each.
- Support is in English only.

## Repository layout

```
cmd/aliaszero/            the server and its commands
cmd/aliaszero-devserver/  a local server with a fake mail sender
internal/                 settings, relay rules, PGP, sealing, HTTP endpoint, SMTP, storage
workers/inbound/          the Cloudflare Email Worker
api/                      OpenAPI description of the HTTP endpoint
clients/                  Go, TypeScript and Python clients
examples/                 React, Node and Django contact forms (the Go one is in clients/go/examples)
deploy/                   installer, systemd unit, settings example, Caddy block
docs/                     setup, deploy checklist, reply routing, encryption, security model, diagrams
AGENTS.md                 rules for AI agents that send mail or change the code
logo/                     the logo, mark and social preview
scripts/ci.sh             every check, in one script
repro/, provenance/       the pinned clean machine and the record of its last run
```

[CONTRIBUTING.md](CONTRIBUTING.md) explains how to build, check and send changes. [docs/REPRODUCIBILITY.md](docs/REPRODUCIBILITY.md) shows how every component builds and passes its tests on a clean machine, with the measured numbers.

## Credits and licence

AliasZero is released under the MIT licence (see [LICENSE](LICENSE)). It builds on go-msgauth for DKIM, GopenPGP for PGP and modernc.org/sqlite, each under its own licence, listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). The React example uses Meta's Astryx design system and the Figtree font, whose licences ship with its build.

Two projects were studied for ideas only, and no code was taken from either. From Mailpile came the aim of making encryption easy and optional, which is how PGP works here (see [docs/ENCRYPTION.md](docs/ENCRYPTION.md)). QTGate was looked at for private transport and turned out not to fit a mail relay, so nothing from it is used.

More about what it does and why: [AliasZero](https://buildforpeople.dev/p/aliaszero) on BuildForPeople.

Made by [Mr Pirate](https://buildforpeople.dev).

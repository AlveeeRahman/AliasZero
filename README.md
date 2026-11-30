<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="logo/aliaszero-logo-dark.svg">
    <img src="logo/aliaszero-logo-light.svg" alt="AliasZero logo: an envelope wearing a blue mask" width="360">
  </picture>
</p>

<p align="center">
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
<img src="https://img.shields.io/badge/Go-1.26-00ADD8.svg" alt="Go 1.26">
<img src="https://img.shields.io/badge/Cloudflare-Email%20Workers-F38020.svg" alt="Cloudflare Email Workers">
<img src="https://img.shields.io/badge/SMTP-465%20%7C%20587-lightgrey.svg" alt="SMTP on port 465 or 587">
</p>

AliasZero lets you answer support mail from your own mailbox while your customers only ever see your support address. Mail to `support@yourdomain` reaches your Gmail, Proton, Outlook or iCloud inbox. You press Reply as usual. The customer gets the answer from `support@yourdomain`, in the same thread, signed for your domain so it passes DMARC. Your personal address never reaches them.

It is a small Go server and a Cloudflare Email Worker. It runs on any Linux host you already have and sends through any SMTP provider on port 465 or 587, so it works where port 25 is blocked, as it is on most cloud providers. With Cloudflare Email Routing and the Resend free plan it costs nothing.

Google's help page says Gmail stops supporting "Send as" for outside addresses from January 2027. AliasZero does the same job from any mail app, without that setting.

Licence: MIT. It needs no account with us, no dashboard and no hosted service: you run it, and your mail stays between you, Cloudflare and your SMTP provider.

<details>
<summary><b>Stats for nerds</b> (how a reply is trusted)</summary>

A reply goes out only when its From address is one of your mailboxes and it carries a DKIM signature aligned with that address, so the signature itself is the proof of who wrote it. The reply must hold exactly one From, no repeated signed headers, the reply address of its own conversation and a recent date, so a signed copy can't be moved or replayed. The message the customer gets is rebuilt from scratch, keeping only the MIME headers, with threading ids mapped to ids the customer has already seen. The Worker's posts are HMAC-SHA256 over a timestamp, the envelope and the body, with a replay window. Customer addresses, names and tokens are sealed in SQLite with AES-256-GCM and found again by blind index.

</details>

## Contents

<ol type="I">
<li><a href="#what-you-get">What you get</a></li>
<li><a href="#things-people-ask">Things people ask</a></li>
<li><a href="#how-it-works">How it works</a></li>
<li><a href="#security">Security</a></li>
<li><a href="#install">Install</a>
<ol type="A">
<li><a href="#first-run">First run</a></li>
<li><a href="#settings">Settings</a></li>
<li><a href="#uninstall">Uninstall</a></li>
</ol>
</li>
<li><a href="#command-line">Command line</a></li>
<li><a href="#clients-and-contact-forms">Clients and contact forms</a></li>
<li><a href="#what-it-keeps">What it keeps</a></li>
<li><a href="#if-something-looks-wrong">If something looks wrong</a></li>
<li><a href="#limits-in-this-version">Limits in this version</a></li>
<li><a href="#repository-layout">Repository layout</a></li>
<li><a href="#credits-and-licence">Credits and licence</a></li>
</ol>

## What you get

- **One support address for every mailbox you use.** Customers write to `support@yourdomain`. You read and reply in the mail app you already have.
- **Replies that look like they came from support.** Same thread, your support name, signed for your domain. Nothing in the headers or the quoted text names you.
- **Only you can reply as support.** Your mailbox's own DKIM signature is the proof. Anyone else who writes to a reply address is refused.
- **Mail never stops for an outside check.** DNS, DMARC and key lookups only warn. If the server is down, the Worker still forwards customer mail to you, marked so you know.
- **Optional PGP.** Forwards can be encrypted to your key, and replies to customers who publish one.
- **A one-command installer** with a doctor that checks your settings, key, database and DNS records before mail flows.
- **Clients for contact forms** in TypeScript and Python, with Node, Django and React examples.
- **No web dashboard on purpose.** Conversations are listed, closed and reopened from the command line over SSH.

## Things people ask

<details>
<summary><b>"Why not just use Gmail's Send as?"</b></summary>

Google's help page says Gmail stops supporting it for outside addresses from January 2027, and it only ever worked in Gmail. AliasZero works from any mail app, because it relies on the DKIM signature every major provider already adds.

</details>

<details>
<summary><b>"Can someone who knows the reply address write as me?"</b></summary>

No. A reply address only lets a message out when it comes from one of your mailboxes with that mailbox's own valid DKIM signature. A forged From fails, a second From is refused, and a signed reply copied into another conversation is refused too.

</details>

<details>
<summary><b>"Does my address leak somewhere anyway?"</b></summary>

Not through the headers: the outgoing message is rebuilt and every header that could name you is dropped. Not through the quoted text either: your owner addresses are replaced with the support address by default. What you type yourself, like your name or a phone number in your signature, goes out as written.

</details>

<details>
<summary><b>"What happens when my server is down?"</b></summary>

Customer mail still reaches you, straight from the Worker, with a header that says the relay was skipped. A reply sent while it is down bounces back to you so you can send it again. If privacy matters more than uptime, one setting makes the Worker refuse instead, so the sender's server retries later.

</details>

<details>
<summary><b>"Where does my customers' data go?"</b></summary>

Into one SQLite file on your own server, with addresses and names sealed. No message bodies or subjects are stored, and conversations are deleted after 180 days without activity.

</details>

## How it works

<p align="center"><img src="docs/images/workflow/reply-flow.png" width="900" alt="How a reply moves. Top row: a customer writes to support@, Cloudflare Email Routing hands it to the Email Worker, the Worker sends an HMAC-signed HTTPS post to AliasZero, which opens a conversation, seals the customer's details and forwards the mail through your SMTP provider over TLS to your mailbox, from 'Jane via Support' with a reply-plus-token Reply-To. Bottom row: you press Reply, your mailbox signs it with DKIM and sends it to the reply address, Cloudflare posts it to AliasZero, which checks for one From, aligned DKIM and the right conversation, removes your address and sends it from support@ to the customer in the same thread."></p>

1. A customer writes to `support@`. The Worker posts the raw message to AliasZero with an HMAC signature.
2. AliasZero opens a conversation with a random reply token and forwards the mail to you, from your support address, with `Reply-To: reply+<token>@yourdomain`.
3. You reply. Your provider sends it to the reply address, so Cloudflare hands it back to the Worker.
4. AliasZero checks that the reply came from one of your mailboxes, with a valid DKIM signature from that mailbox's own domain.
5. It builds a new message from your support address to the customer, threaded onto the messages the customer actually has. The body and attachments go through untouched.
6. The SMTP provider signs it for your domain and sends it. The customer's next message joins the same thread.

## Security

AliasZero is built around three promises: nobody else can send as support, your private address never reaches a customer, and customer data stays private at rest.

- **Identity** comes from aligned DKIM on your reply, with strict header checks so the signature can't vouch for something else.
- **Privacy** comes from rebuilding every outgoing message and rewriting your address out of quotes and signatures.
- **Transport** is TLS on every hop, with HMAC-signed posts from the Worker and a replay window.
- **Storage** is sealed with AES-256-GCM, and logs mask addresses and tokens.
- **Supply chain**: every Action is pinned to a commit, Dependabot, CodeQL, Go fuzzing and the OpenSSF Scorecard run on the repository, and releases carry checksums and signed build provenance.

<p align="center"><img src="docs/images/workflow/trust-boundaries.png" width="900" alt="Trust boundaries. Four zones from left to right: the internet, which is untrusted, where the customer or anyone writes; Cloudflare, your account, with Email Routing doing spam checks and the DMARC result and the Email Worker posting to https only; your server, where the AliasZero relay accepts only HMAC-signed, recent posts from Cloudflare, runs header and size checks, address scrubbing and per-customer limits, and keeps a database sealed with AES-256-GCM; and your mail accounts, where the SMTP provider takes mail over TLS 1.2 or later and your mailbox, protected by two-step sign-in, signs every reply with DKIM. Your reply comes back through Cloudflare and must have one From, aligned DKIM, the right conversation and a recent date."></p>

The defences are mapped to MITRE ATT&CK and D3FEND (email spoofing, impersonation, adversary-in-the-middle, public-facing input, server-side request forgery, credentials in files, supply chain) in [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md). [SECURITY.md](SECURITY.md) says what AliasZero does and does not protect, and how to report a problem privately.

## Install

You need a domain on Cloudflare with Email Routing on, a Linux server with systemd and Go, a web server in front (Caddy in the examples), and an SMTP provider that has verified your domain. Resend's free plan works.

<p align="center"><img src="docs/images/workflow/install-deploy.png" width="900" alt="Install and deploy in eight steps. On the server: get the code, run install.sh, which builds AliasZero, makes its own user and secret and starts the service, run the doctor, where settings problems are FAIL lines and DNS results are WARN lines, and add the printed web server block that takes posts from Cloudflare's addresses only. In your Cloudflare dashboard: deploy the Email Worker with the shared secret, add one Email Routing rule for a test address, send a test and reply from your mailbox, then point the real support@ rule at the Worker."></p>

On the server, from a clean checkout:

```
git clone https://github.com/AlveeeRahman/aliaszero2.git && cd aliaszero2
sudo ./deploy/install.sh --domain example.com \
  --alias "Example Support <support@example.com>" \
  --owners "you@gmail.com, you@proton.me"
```

It builds AliasZero, creates its own user, writes `/etc/aliaszero/env` with a new shared secret, asks for the SMTP password without showing it, starts the service and runs the doctor. Then it prints what is left for you: the Caddy block, the Worker secret and the Email Routing rules. It never changes Cloudflare, DNS or your web server. Run it again later to update. It keeps your settings and database.

Add `--pgp-key owner.asc` to encrypt forwards to your PGP public key, and `--wkd` to encrypt replies to customers who publish a key. `./deploy/install.sh --help` lists every option.

- [docs/SETUP.md](docs/SETUP.md) walks through every step by hand, with the checks to run before real mail goes through.
- [docs/DEPLOY_CHECKLIST.md](docs/DEPLOY_CHECKLIST.md) lists the Cloudflare and web server settings that are yours, with safe defaults.
- [docs/ENCRYPTION.md](docs/ENCRYPTION.md) covers PGP in AliasZero and encryption in Gmail, Proton Mail and Apple Mail.

### First run

`aliaszero doctor` checks the settings, the file's permissions, the database key and the database, then looks up your MX, DMARC, MTA-STS and TLS-RPT records. Settings problems are `FAIL` lines. DNS results are only `WARN` lines and never stop mail.

```
sudo -u aliaszero aliaszero doctor
curl -s http://127.0.0.1:8090/healthz
```

Then send a test to `support@` from a mailbox that is not one of your owner addresses. It should reach your inbox from "<sender name> via <support name>". Reply from an owner mailbox, and the test mailbox should get the answer from `support@`, in the same thread.

### Settings

Every setting is an environment variable in `/etc/aliaszero/env`. `deploy/env.example` lists them all with their defaults.

| Variable | Meaning |
|---|---|
| `ALIASZERO_SECRET` | Shared with the Worker. At least 32 characters. |
| `ALIASZERO_DOMAIN` | The domain of the support and reply addresses. |
| `ALIASZERO_ALIASES` | Support addresses, separated by `;`, each with a display name. |
| `ALIASZERO_OWNERS` | Mailboxes allowed to reply, separated by `,`. |
| `ALIASZERO_FORWARD_TO` | Where customer mail goes. Default: the first owner. |
| `ALIASZERO_SMTP_HOST`, `_PORT`, `_USERNAME`, `_PASSWORD` | The outgoing SMTP provider. TLS is required. |
| `ALIASZERO_KEEP_DAYS` | How long a quiet conversation is kept. Default `180`. |
| `ALIASZERO_LEAK_POLICY` | Your address in reply text: `rewrite` (default), `block` or `off`. |
| `ALIASZERO_RATE_PER_HOUR`, `ALIASZERO_DAILY_SEND_LIMIT` | Per-customer and daily limits. Default `20` and `500`, `0` is off. |
| `ALIASZERO_SENDER_NOTICE` | Show the sender's real address on forwards. Default `on`. |
| `ALIASZERO_PGP`, `_PGP_OWNER_KEY`, `_PGP_WKD` | Optional PGP. Off by default. |

### Uninstall

Point the Email Routing rule for `support@` back at your inbox first, so no mail is lost. Then:

```
sudo systemctl disable --now aliaszero
sudo rm /etc/systemd/system/aliaszero.service /usr/local/bin/aliaszero
sudo rm -r /etc/aliaszero /var/lib/aliaszero
sudo userdel aliaszero
```

Remove the Caddy block and delete the Worker in the Cloudflare dashboard.

## Command line

```
aliaszero init ...                 print a starting settings file
aliaszero doctor                   check settings, key, database and DNS records
aliaszero check                    show what the settings will do
aliaszero threads                  list conversations, with customer addresses masked
aliaszero revoke ID                close a conversation, so its reply address stops working
aliaszero reopen ID                open it again
aliaszero revoke-customer ADDRESS  close every open conversation with one customer
aliaszero wkd ADDRESS              show the PGP key an address publishes, if any
aliaszero serve                    run the server (what systemd starts)
aliaszero version                  print the version
```

Run them as the service user, `sudo -u aliaszero aliaszero threads`, so files stay owned by it. There is no web dashboard on purpose: it would be one more login on the internet, next to every customer's mail. The server answers only the Worker's signed post and a health check on localhost.

## Clients and contact forms

The server takes one signed HTTP call, described in [api/openapi.yaml](api/openapi.yaml). The clients make that call from your backend, so a contact form on your site reaches you like any other support mail.

- `clients/js`: TypeScript, for Node, Bun, Deno and edge runtimes, with a browser entry that holds no secret.
- `clients/python`: Python, with a Django app.
- `examples/`: a React contact form, a Node backend and a Django site.

[clients/README.md](clients/README.md) shows each one.

## What it keeps

One SQLite file, `/var/lib/aliaszero/aliaszero.db`, and its key next to it:

- **Conversations**: the reply token, the support address, the customer's name and address (sealed), and when it started and last moved.
- **Message ids**: the ids each side has seen, so replies thread correctly.
- **Limits and replay checks**: blind indexes only, never an address.
- **Customer PGP keys**, when WKD is on.

No message bodies or subjects are stored. Quiet conversations are deleted once a day after `ALIASZERO_KEEP_DAYS`. Back up the key: without it the database can't be read.

## If something looks wrong

- **The reply bounced with "sender is not an owner".** The From address of your reply is not in `ALIASZERO_OWNERS`. Add it, or reply from that mailbox.
- **The reply bounced with "no valid DKIM signature".** Your provider did not sign the reply for its own domain, or something changed the message after signing. Gmail, Proton, iCloud and Outlook.com all sign by default.
- **The customer's answer started a new thread on your side.** Their mail app sent no threading headers. The mail still reaches you.
- **Customer mail arrives with an `X-AliasZero-Fallback` header.** The Worker couldn't reach the server. Check `journalctl -u aliaszero` and the health check. Don't reply to that copy, because the reply would come from your private address.
- **Mail lands in spam.** Check that your SMTP provider shows the domain as verified, and that the received headers show `dkim=pass` and `dmarc=pass` for your domain.

## Limits in this version

- A reply goes only to the customer. Cc on your reply is dropped.
- Your typed signature and your provider's footer stay in the body. Your addresses are removed.
- You can't start a new conversation from the support address yet.

## Repository layout

```
cmd/aliaszero/            the server and its commands
cmd/aliaszero-devserver/  a local server with a fake mail sender
internal/                 settings, relay rules, PGP, sealing, HTTP endpoint, SMTP, storage
workers/inbound/          the Cloudflare Email Worker
api/                      OpenAPI description of the HTTP endpoint
clients/                  TypeScript and Python clients
examples/                 React, Node and Django contact forms
deploy/                   installer, systemd unit, settings example, Caddy block
docs/                     setup, deploy checklist, encryption, security model, diagrams
logo/                     the logo, mark and social preview
scripts/ci.sh             every check, in one script
```

[CONTRIBUTING.md](CONTRIBUTING.md) explains how to build, check and send changes.

## Credits and licence

AliasZero is released under the MIT licence (see [LICENSE](LICENSE)). It builds on go-msgauth for DKIM, GopenPGP for PGP and modernc.org/sqlite, each under its own licence, listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). The React example uses Meta's Astryx design system and the Figtree font, whose licences ship with its build.

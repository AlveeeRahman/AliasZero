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
<img src="https://img.shields.io/badge/Go-1.26-00ADD8.svg" alt="Go 1.26">
<img src="https://img.shields.io/badge/clients-Go%20%7C%20TypeScript%20%7C%20Python-lightgrey.svg" alt="Clients for Go, TypeScript and Python">
<img src="https://img.shields.io/badge/Cloudflare-Email%20Workers-F38020.svg" alt="Cloudflare Email Workers">
<img src="https://img.shields.io/badge/SMTP-465%20%7C%20587-lightgrey.svg" alt="SMTP on port 465 or 587">
</p>

AliasZero lets you answer support mail from your own mailbox while your customers only ever see your support address. Mail to `support@yourdomain` reaches your Gmail, Proton, Outlook or iCloud inbox. You press Reply as usual. The customer gets the answer from `support@yourdomain`, in the same thread, signed for your domain so it passes DMARC. Your personal address never reaches them.

It is a small Go server and a Cloudflare Email Worker. It runs on any Linux host you already have and sends through any SMTP provider on port 465 or 587, so it works where port 25 is blocked, as it is on most cloud providers. With Cloudflare Email Routing and the Resend free plan it costs nothing.

[Google's help page](https://support.google.com/mail/answer/17101213) says Gmail stops supporting "Send as" for outside addresses from January 2027. AliasZero does the same job from any mail app, without that setting.

Licence: MIT. It needs no account with us, no dashboard and no hosted service: you run it, and your mail stays between you, Cloudflare and your SMTP provider.

> [!NOTE]
> AliasZero 1.5 is live. It carries the support mail for [buildforpeople.dev](https://buildforpeople.dev): a customer writes from iCloud Mail to `support@`, the mail reaches the owner's Proton inbox, and the owner's reply comes back to the customer from `support@buildforpeople.dev` in the same thread. When you set it up on your own domain, send one test mail through it before you move `support@`, and [open an issue](https://github.com/AlveeeRahman/AliasZero/issues) when something looks off.

<details>
<summary><b>Stats for nerds</b> (how a reply is trusted)</summary>

A reply goes out only when its From address is one of your mailboxes and it carries a DKIM signature aligned with that address, so the signature itself is the proof of who wrote it. It must hold exactly one From, no repeated signed headers, the reply address of its own conversation and a recent date, so a signed copy can't be moved or replayed. The message the customer gets is rebuilt from scratch, keeping only the MIME headers, with threading ids mapped to ids the customer has already seen. Each post from the Worker is signed with HMAC-SHA256 over a timestamp, the envelope and the body, and only a recent one is accepted. Customer addresses, names and tokens are sealed in SQLite with AES-256-GCM and found again by blind index.

</details>

## Contents

<ol type="I">
<li><a href="#what-you-get">What you get</a></li>
<li><a href="#things-people-ask">Things people ask</a></li>
<li><a href="#how-it-works">How it works</a></li>
<li><a href="#security-features">Security features</a>
<ol type="A">
<li><a href="#openssf-scorecard">OpenSSF Scorecard</a></li>
</ol>
</li>
<li><a href="#works-with-your-stack">Works with your stack</a>
<ol type="A">
<li><a href="#how-every-language-gets-the-same-result">How every language gets the same result</a></li>
</ol>
</li>
<li><a href="#install">Install</a>
<ol type="A">
<li><a href="#first-run">First run</a></li>
<li><a href="#settings">Settings</a></li>
<li><a href="#uninstall">Uninstall</a></li>
</ol>
</li>
<li><a href="#command-line">Command line</a></li>
<li><a href="#what-it-keeps">What it keeps</a></li>
<li><a href="#if-something-looks-wrong">If something looks wrong</a></li>
<li><a href="#status-and-limits">Status and limits</a></li>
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
- **Contact forms from any backend.** Clients for Go, TypeScript and Python, with a ready Go handler, a Django app, and Node, Express and React examples.
- **No web dashboard on purpose.** Conversations are listed, closed and reopened from the command line over SSH.

## Things people ask

<details>
<summary><b>"Why not just use Gmail's Send as?"</b></summary>

[Google's help page](https://support.google.com/mail/answer/17101213) says Gmail stops supporting it for outside addresses from January 2027, and it only ever worked in Gmail. AliasZero works from any mail app, because it relies on the DKIM signature every major provider already adds.

</details>

<details>
<summary><b>"Can someone who knows the reply address write as me?"</b></summary>

No. A reply address only lets a message out when it comes from one of your mailboxes with that mailbox's own valid DKIM signature. A forged From fails, a second From is refused, and a signed reply copied into another conversation is refused too.

</details>

<details>
<summary><b>"Does my address leak somewhere anyway?"</b></summary>

Not through the headers. The outgoing message is rebuilt, and every header that could name you is dropped. Not through the quoted text either, because your owner addresses are replaced with the support address by default. What you type yourself, like your name or a phone number in your signature, goes out as written.

</details>

<details>
<summary><b>"What happens when my server is down?"</b></summary>

Customer mail still reaches you, straight from the Worker, with a header that says the relay was skipped. A reply sent while it is down bounces back to you so you can send it again. If privacy matters more than uptime, one setting makes the Worker refuse instead, so the sender's server retries later.

</details>

<details>
<summary><b>"My website is written in Go. Can it use AliasZero?"</b></summary>

Yes. `clients/go` is its own Go module with no dependencies outside the standard library. `ContactHandler` gives you a ready `net/http` endpoint for a contact form, and `Client` sends any message you build yourself. See [Works with your stack](#works-with-your-stack).

</details>

<details>
<summary><b>"What does it cost?"</b></summary>

Nothing from us. Cloudflare Email Routing and Email Workers have free plans, and so does Resend for sending. You pay only for the server you already run it on.

</details>

<details>
<summary><b>"Where does my customers' data go?"</b></summary>

Into one SQLite file on your own server, with addresses and names sealed. No message bodies or subjects are stored, and conversations are deleted after 180 days without activity.

</details>

## How it works

<p align="center"><img src="docs/images/workflow/reply-flow.png" width="900" alt="How a reply moves, in two columns. Left, a customer writes in: the customer writes to support@, Cloudflare Email Routing and the Email Worker pass it on as a signed HTTPS post, AliasZero opens a conversation, and the mail reaches your mailbox over SMTP with TLS, from Jane via Support. Right, you press Reply: your mailbox signs the reply with DKIM, Cloudflare passes it on as a signed HTTPS post, AliasZero checks DKIM and removes your address, and the customer sees only support@."></p>

1. A customer writes to `support@`. The Worker posts the raw message to AliasZero with an HMAC signature.
2. AliasZero opens a conversation with a random reply token and forwards the mail to you, from your support address, with `Reply-To: reply+<token>@yourdomain`.
3. You reply. Your provider sends it to the reply address, so Cloudflare hands it back to the Worker.
4. AliasZero checks that the reply came from one of your mailboxes, with a valid DKIM signature from that mailbox's own domain.
5. It builds a new message from your support address to the customer, threaded onto the messages the customer already has. The body and attachments go through untouched.
6. The SMTP provider signs it for your domain and sends it. The customer's next message joins the same thread.

## Security features

AliasZero makes three promises. Nobody else can send as support, your private address never reaches a customer, and customer data stays private at rest. Each line below is something the code does, with the file that does it.

<p align="center"><img src="docs/images/workflow/trust-boundaries.png" width="900" alt="Trust boundaries, as four stacked zones. The internet, where the customer or anyone writes. Cloudflare, with Email Routing doing spam checks and DMARC, and the Email Worker posting to https only. Your server, where the AliasZero relay takes only HMAC-signed, recent posts from Cloudflare, checks headers, removes your address and keeps a sealed database. Your mail accounts, where the SMTP provider takes mail over TLS 1.2 or later and signs for your domain, and your mailbox uses two-step sign-in. Your reply goes back through Cloudflare and needs aligned DKIM and the right conversation."></p>

**Only you can send as support** (`internal/relay`)

- A reply goes out only when its From is one of your owner mailboxes and it carries a valid DKIM signature from that mailbox's own domain.
- It must have exactly one From and no repeated signed headers, so a second From can't ride on someone else's signature.
- When your provider signs the To header, the reply must be addressed to this conversation's reply address, so a signed copy can't be moved to another conversation.
- A reply older than 7 days or dated more than a day ahead is refused, and a reply already sent is never sent twice.
- Only the `Authentication-Results` header that Cloudflare adds (`mx.cloudflare.net`) is read. Any copy the sender wrote in is ignored.

**Your address stays private** (`internal/relay`)

- The message a customer gets is rebuilt from scratch. Only the MIME headers survive, and threading ids are mapped to ids the customer has already seen.
- Your owner addresses are replaced with the support address in quotes and signatures. `ALIASZERO_LEAK_POLICY=block` refuses such a reply instead.

**Every hop is checked** (`internal/server`, `workers/inbound`, `internal/smtpout`)

- The Worker signs each post with HMAC-SHA256 over a timestamp, the envelope and a hash of the body. The server accepts it only within 5 minutes and remembers each signature, so a captured post can't be sent again.
- The Worker posts only to an `https` URL with a secret of 32 characters or more. If the server can't be reached, its fallback copy is marked `X-AliasZero-Fallback`, and `ALIASZERO_FALLBACK=off` refuses instead.
- Outgoing SMTP needs TLS 1.2 or later. Oversize or malformed posts are refused before the body is read.
- Per-customer hourly limits and a daily send cap stop floods.

**Stored data is sealed** (`internal/seal`, `internal/store`, `internal/redact`)

- Customer addresses, names and tokens are sealed in SQLite with AES-256-GCM, using keys derived with HKDF, and found again by blind index.
- No message bodies or subjects are stored, and logs mask addresses and tokens.

**Contact forms are safe by default** (`clients/`)

- The secret never reaches the browser. CI builds the React example and fails if the secret shows up in the bundle.
- Every client strips line breaks and control characters from names, emails and subjects, so a form can't inject mail headers.
- Forms carry a hidden honeypot field, and the Go handler refuses posts from other sites unless you list them.

**The code itself is watched** (`.github/`, `scripts/ci.sh`)

- Every GitHub Action is pinned to a commit. Dependabot watches every module and package, and CodeQL and the OpenSSF Scorecard run on every push to `main`.
- gitleaks scans the whole git history, and Go fuzz tests cover the relay, PGP and log redaction.
- Releases carry `SHA256SUMS` and signed build provenance.

The defences are mapped to MITRE ATT&CK and D3FEND (email spoofing, impersonation, adversary-in-the-middle, public-facing input, server-side request forgery, credentials in files, supply chain) in [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md). [SECURITY.md](SECURITY.md) says what AliasZero does and does not protect, and how to report a problem privately.

### OpenSSF Scorecard

The [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/AlveeeRahman/AliasZero) grades how safely a project is built and kept. It runs on every push to `main`, and the badge at the top shows the latest score.

The first public score was 6.7 out of 10, and it is 7.3 now. Dangerous workflows, token permissions, pinned dependencies, binary artifacts, fuzzing, vulnerabilities, dependency updates, licence, security policy and signed releases score 10. Branch protection scores 3 from the ruleset on `main`, which blocks force pushes and deleting the branch. The checks still at 0 need a project history rather than code:

- **Maintained:** scored only after the repository is 90 days old.
- **Code review** and **CI tests:** counted on reviewed pull requests, so they rise as changes go through pull requests.
- **CII best practices:** scored once the project holds an OpenSSF Best Practices badge.

## Works with your stack

The server takes one signed HTTP call, `POST /inbound`, described in [api/openapi.yaml](api/openapi.yaml). The clients make that call from your backend, so a contact form on your site reaches you like any other support mail, threaded and answerable from your mailbox.

<p align="center"><img src="docs/images/workflow/contact-forms.png" width="900" alt="Your website, any language. Left, what happens to one message: the visitor's browser fills in your form and sends JSON or a form post to your backend in Go, Node, Python or Django. Your backend calls the AliasZero client, which checks the fields and builds the mail, then sends a signed HTTPS post to the AliasZero relay at POST /inbound, where the HMAC is checked. The relay sends it to your mailbox over SMTP with TLS, from Jane via Support. Right, one signed call: Go in clients/go with a net/http handler, JavaScript with TypeScript for Node, Bun and Deno, React with a form on Meta's Astryx, Python and Django with a client and a Django app, and any other language signing it per api/openapi.yaml. Every client signs the same way and gets the same JSON answers."></p>

| Your stack | Use | What you get |
|---|---|---|
| Go (`net/http`, or any router that takes an `http.Handler`) | [`clients/go`](clients/go) | `ContactHandler`, a ready endpoint, plus `Client`, `Sign` and `VerifySignature`. Standard library only. A runnable form is in `clients/go/examples/contactform`. |
| Node, Bun, Deno, edge runtimes | [`clients/js`](clients/js) | A TypeScript client and a handler. [`examples/node`](examples/node) shows plain `node:http` and Express. |
| Browser | `clients/js` browser entry | Posts the form to your backend. It holds no secret. |
| React | [`examples/react-astryx`](examples/react-astryx) | A contact form built on Meta's Astryx design system. |
| Python and Django | [`clients/python`](clients/python) | A client and a Django app. [`examples/django_site`](examples/django_site) is a working site. |
| Anything else | [`api/openapi.yaml`](api/openapi.yaml) | Sign one POST yourself. The signature is HMAC-SHA256 over the timestamp, the envelope and a hash of the body. |

[clients/README.md](clients/README.md) shows each one, with the responses and errors.

The Go client is the path the maintainer runs with real mail, because the site AliasZero was built for is written in Go. The TypeScript and Python clients pass the same signature test and the same CI run against the dev server, but nobody has run them in production yet. If you build with Node, React, Python or Django, try your client on a test address and [tell us how it went](https://github.com/AlveeeRahman/AliasZero/issues/new/choose).

### How every language gets the same result

- **One contract.** Every client speaks the one HTTP call in `api/openapi.yaml`, and CI validates that file.
- **One signature test.** The Go server, the Worker, and the Go, TypeScript and Python clients all check the same signature vector, `internal/server/testdata/signature.json`, so a client that signs differently fails its tests.
- **The same checks and answers.** Field limits, email checks, header cleaning and the honeypot match across Go, TypeScript and Python. The Go handler, the JavaScript handler and the Django view all answer with the same JSON: `ok`, `status`, and field `errors` when something is missing.
- **Tested against a real server.** `scripts/ci.sh` starts the dev server with a fake mail sender and runs every client and example against it, then reads what arrived. That run includes the Go client and its example form, the TypeScript client, the Node and Express example, the React build, the Python client and the Django site.

## Install

You need a domain on Cloudflare with Email Routing on, a Linux server with systemd and Go, a web server in front (Caddy in the examples), and an SMTP provider that has verified your domain. Resend's free plan works.

<p align="center"><img src="docs/images/workflow/install-deploy.png" width="900" alt="Install and deploy in eight steps. On your server: get the code, run install.sh to make the user, secret and service, run the doctor, where FAIL stops and WARN only warns, and add the printed web server block. In your Cloudflare dashboard: deploy the Email Worker and paste the secret, add one rule for a test address, send a test and reply from your mailbox, then point support@ at the Worker."></p>

On the server, from a clean checkout:

```
git clone https://github.com/AlveeeRahman/AliasZero.git && cd AliasZero
sudo ./deploy/install.sh --domain example.com \
  --alias "Example Support <support@example.com>" \
  --owners "you@gmail.com, you@proton.me"
```

It builds AliasZero, creates its own user, writes `/etc/aliaszero/env` with a new shared secret, asks for the SMTP password without showing it, starts the service and runs the doctor. Then it prints what is left for you: the Caddy block, the Worker secret and the Email Routing rules. It never changes Cloudflare, DNS or your web server. Run it again later to update. It keeps your settings and database.

The installer builds from `main` and stamps the binary with the release it was built from, so `aliaszero version` tells you what you run. Every release on the [releases page](https://github.com/AlveeeRahman/AliasZero/releases/latest) is built from `main` and carries Linux amd64 and arm64 binaries, `SHA256SUMS` and signed build provenance. To check a download:

```
sha256sum -c --ignore-missing SHA256SUMS
gh attestation verify aliaszero_1.0.1_linux_amd64.tar.gz -R AlveeeRahman/AliasZero
```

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

Then send a test to `support@` from a mailbox that is not one of your owner addresses. It should reach your inbox from `<sender name> via <support name>`. Reply from an owner mailbox, and the test mailbox should get the answer from `support@`, in the same thread.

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

Run them as the service user, `sudo -u aliaszero aliaszero threads`, so files stay owned by it. There's no web dashboard on purpose, because it would be one more login on the internet, next to every customer's mail. Over the network it answers only the Worker's signed post, plus a health check on localhost.

## What it keeps

One SQLite file, `/var/lib/aliaszero/aliaszero.db`, and its key next to it:

- **Conversations**: the reply token, the support address, the customer's name and address (sealed), and when it started and last moved.
- **Message ids**: the ids each side has seen, so replies thread correctly.
- **Limits and replay checks**: blind indexes only, never an address.
- **Customer PGP keys**, when WKD is on.

No message bodies or subjects are stored. Quiet conversations are deleted once a day after `ALIASZERO_KEEP_DAYS`. Back up the key: without it the database can't be read.

## If something looks wrong

- **The reply bounced with "this address only accepts replies from the mailbox owner".** The From address of your reply is not in `ALIASZERO_OWNERS`. Add it, or reply from that mailbox.
- **The reply bounced with "no valid DKIM signature".** Your provider did not sign the reply for its own domain, or something changed the message after signing. Gmail, Proton, iCloud and Outlook.com all sign by default.
- **The customer's answer started a new thread on your side.** Their mail app sent no threading headers. The mail still reaches you.
- **Customer mail arrives with an `X-AliasZero-Fallback` header.** The Worker couldn't reach the server. Check `journalctl -u aliaszero` and the health check. Don't reply to that copy, because the reply would come from your private address.
- **Mail lands in spam.** Check that your SMTP provider shows the domain as verified, and that the received headers show `dkim=pass` and `dmarc=pass` for your domain.
- **Customer mail arrives marked `X-AliasZero-Fallback` only when many arrive at once.** A Cloudflare rate-limit rule that matches every POST also counts the Worker's posts to `/aliaszero/inbound`. Leave the inbound path out of that rule, as step 3 of [docs/SETUP.md](docs/SETUP.md#3-expose-the-endpoint) shows.
- **The Message-ID on the customer's copy is not the one AliasZero set.** Some SMTP providers, Resend among them, put in their own. Threading still works, because it rests on `In-Reply-To` and `References`, which carry the customer's own message ids.
- **`aliaszero doctor` warns about DMARC, MTA-STS or TLS-RPT on a new install.** These are DNS warnings and never stop mail. Tighten them after the first week, as [docs/SETUP.md](docs/SETUP.md#7-tighten-dmarc-and-transport) says.

## Status and limits

AliasZero is live and stable from 1.5. The server and the Email Worker run in production for buildforpeople.dev's `support@`, and the mail loop was tested there with real mail: customer to `support@`, forward to the owner's inbox with a `reply+` address, and the owner's reply back to the customer from `support@` in the same thread. On a test thread, the relayed reply's headers showed `dkim=pass`, `spf=pass` and `dmarc=pass` for the domain and no owner address. The site's contact-form copies go through the Go client, which is connected there and tested against the dev server. The relay, the Worker and every client also pass the checks in `scripts/ci.sh`. Install from the [latest release](https://github.com/AlveeeRahman/AliasZero/releases/latest) or `main`, and send one test mail before you move `support@`.

The Go path is the one the maintainer checks with real mail. The TypeScript and Python clients pass the same tests against the dev server, and reports from people who run them with real mail are welcome.

What this version does not do yet:

- A reply goes only to the customer. Cc on your reply is dropped.
- Your typed signature and your provider's footer stay in the body. Your addresses are removed. Proton's own footer line, for one, stays until you turn it off in Proton's settings.
- You can't start a new conversation from the support address yet.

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
docs/                     setup, deploy checklist, encryption, security model, diagrams
logo/                     the logo, mark and social preview
scripts/ci.sh             every check, in one script
```

[CONTRIBUTING.md](CONTRIBUTING.md) explains how to build, check and send changes.

## Credits and licence

AliasZero is released under the MIT licence (see [LICENSE](LICENSE)). It builds on go-msgauth for DKIM, GopenPGP for PGP and modernc.org/sqlite, each under its own licence, listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). The React example uses Meta's Astryx design system and the Figtree font, whose licences ship with its build.

Two projects were studied for ideas only, and no code was taken from either. From Mailpile came the aim of making encryption easy and optional, which is how PGP works here (see [docs/ENCRYPTION.md](docs/ENCRYPTION.md)). QTGate was looked at for private transport and turned out not to fit a mail relay, so nothing from it is used.

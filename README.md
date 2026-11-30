<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="logo/aliaszero-logo-dark.svg">
    <img src="logo/aliaszero-logo-light.svg" alt="AliasZero logo: an envelope wearing a blue mask" width="360">
  </picture>
</p>

# AliasZero

Reply to your customers from your own mailbox, and they see your support address.

Mail to `support@yourdomain` reaches your Gmail, Proton, Outlook or iCloud inbox. You press Reply as usual. The customer gets the answer from `support@yourdomain`, in the same thread, signed for your domain so it passes DMARC. Your personal address never reaches them.

Google's help page says Gmail stops supporting "Send as" for outside addresses from January 2027. AliasZero does the same job from any mail app, without that setting.

It is a small Go server plus a Cloudflare Email Worker. It runs on any VM you already have and sends through any SMTP provider on port 465 or 587, so it works where port 25 is blocked, as it is on most cloud providers. With Cloudflare Email Routing and the Resend free plan it costs nothing. Each customer message and each reply is one send, so the Resend free plan covers about 100 a day.

## Install

You need a domain on Cloudflare with Email Routing on, a Linux server with systemd and Go, a web server in front (Caddy here), and an SMTP provider that has verified your domain. Resend's free plan works.

On the server, from a clean checkout:

```
git clone https://github.com/AlveeeRahman/aliaszero2.git && cd aliaszero2
sudo ./deploy/install.sh --domain example.com \
  --alias "Example Support <support@example.com>" \
  --owners "you@gmail.com, you@proton.me"
```

It builds AliasZero, creates its own user, writes `/etc/aliaszero/env` with a new shared secret, asks for the SMTP password without showing it, starts the service and runs the doctor. Then it prints what is left for you: the Caddy block (with Cloudflare's address ranges filled in when it can read them), the Worker secret and the Email Routing rules. It never changes Cloudflare, DNS or your Caddyfile. Run it again later to update. It keeps your settings and database.

Add `--pgp-key owner.asc` to have forwards encrypted to your PGP public key, and `--wkd` to encrypt replies to customers who publish a key. `./deploy/install.sh --help` lists every option. [docs/SETUP.md](docs/SETUP.md) walks through every step by hand, with the checks to run before you switch real mail over, and [docs/DEPLOY_CHECKLIST.md](docs/DEPLOY_CHECKLIST.md) lists the Cloudflare and Caddy settings to check.

## How it works

```
customer ──> support@yourdomain ──> Cloudflare Email Routing ──> Email Worker
                                                                     │ signed POST
                                                                     v
                         your inbox <── SMTP provider <── aliaszero server (SQLite)
   From: "Jane via Support" <support@yourdomain>
   Reply-To: reply+<token>@yourdomain

you press Reply ──> reply+<token>@yourdomain ──> Email Routing ──> Email Worker ──> aliaszero
                                                                                     │
   customer <── SMTP provider <── From: support@yourdomain, same thread, no trace of you
```

1. A customer writes to `support@`. The Worker posts the raw message to AliasZero with an HMAC signature.
2. AliasZero opens a thread with a random 20 character token, stores the customer's Message-ID and forwards the mail to you. The copy shows the customer's name, comes from your support address, and has `Reply-To: reply+<token>@yourdomain`.
3. You reply. Your provider sends it to the reply address, so Cloudflare hands it back to the Worker.
4. AliasZero checks that the reply came from one of your mailboxes and carries a valid DKIM signature from that mailbox's own domain. Anyone else who writes to a reply address is refused.
5. It builds a new message: From your support address, To the customer, a new Message-ID on your domain, and In-Reply-To and References pointing at the messages the customer actually has. Only the MIME headers of your reply are kept. Received, DKIM-Signature, X-Mailer and every other header that could name you are dropped. The body and attachments go through untouched.
6. The SMTP provider signs it for your domain and sends it. The customer's next message joins the same thread, and the cycle repeats.

If the server is down, the Worker still forwards customer mail straight to `FALLBACK_TO`, so nothing is lost. A reply sent while the server is down bounces back to you with a note to send it again.

## First run

`aliaszero doctor` reads `/etc/aliaszero/env` as plain `KEY=value` text, the way systemd does, and checks the settings, the file's permissions, the database key and the database. It then looks up your MX, DMARC, MTA-STS and TLS-RPT records. Settings problems are `FAIL` lines and exit 1. DNS results are only `WARN` lines, because they depend on outside servers and on steps you may not have done yet, and they never stop mail.

```
sudo -u aliaszero aliaszero doctor
curl -s http://127.0.0.1:8090/healthz
```

To start a settings file from scratch, `aliaszero init` prints one with a fresh shared secret:

```
aliaszero init --domain yourdomain --alias "Support <support@yourdomain>" --owners you@gmail.com > env
```

Then send a test from a mailbox you control that is not one of your owner addresses, to `support@`. It should reach your inbox from "<test sender name> via <support name>". Reply to it from an owner mailbox. The test mailbox should get the answer from `support@`, in the same thread. [docs/SETUP.md](docs/SETUP.md) lists what to look for in the headers.

## What it keeps

One SQLite file (`ALIASZERO_DB_PATH`, default `/var/lib/aliaszero/aliaszero.db`):

- `threads`: token, support address, customer name and address, when it started and when it last moved.
- `messages`: each Message-ID seen in a thread and the id the other side saw for it.

No message bodies or subjects are stored. Threads untouched for `ALIASZERO_KEEP_DAYS` (default 180) are deleted once a day. After that, a reply to an old forward is refused and the customer can simply write again.

Logs carry the outcome, the token and sizes. They never contain an email address.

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

Commands that read settings take `--env FILE` (default `/etc/aliaszero/env`). Run them as the service user, `sudo -u aliaszero aliaszero threads`, so files stay owned by it. Variables set in the environment win over the file. The commands never make a new database: if they can't find the one the service uses, they say where they looked.

There is no web dashboard on purpose. A dashboard would be one more login on the internet to protect, and it would sit next to the mail of every customer. These commands run over SSH, which you already secure with keys. The AliasZero server serves no web pages at all: only `POST /inbound` for the Worker and `GET /healthz` on localhost. The one web page in this repo is the contact form example in `examples/react-astryx`, built on Meta's Astryx design system and checked by `astryx doctor` in `scripts/ci.sh`.

Every setting is an environment variable. `deploy/env.example` lists them all with their defaults.

| Variable | Meaning |
|---|---|
| `ALIASZERO_SECRET` | Shared with the Worker. At least 32 characters. |
| `ALIASZERO_DOMAIN` | The domain of the support and reply addresses. |
| `ALIASZERO_ALIASES` | Support addresses, separated by `;`, each with a display name. |
| `ALIASZERO_OWNERS` | Mailboxes allowed to reply, separated by `,`. |
| `ALIASZERO_FORWARD_TO` | Where customer mail goes. Default: the first owner. |
| `ALIASZERO_SMTP_HOST`, `_PORT`, `_USERNAME`, `_PASSWORD` | The outgoing SMTP provider. TLS is required. |
| `ALIASZERO_LISTEN` | Default `127.0.0.1:8090`. |
| `ALIASZERO_DB_PATH` | Default `aliaszero.db` in the working directory. |
| `ALIASZERO_REPLY_PREFIX` | Default `reply+`. |
| `ALIASZERO_REQUIRE_DKIM` | Default `true`. Turn off only for testing. |
| `ALIASZERO_KEEP_DAYS` | Default `180`. |
| `ALIASZERO_PGP` | Default `off`. `on` turns on the two settings below. |
| `ALIASZERO_PGP_OWNER_KEY` | Path to your PGP public key. Forwards are encrypted to it. |
| `ALIASZERO_PGP_WKD` | Default `off`. `on` encrypts replies to customers who publish a key. |

## Uninstall

Point the Email Routing rule for `support@` back at your inbox first, so no mail is lost. Then:

```
sudo systemctl disable --now aliaszero
sudo rm /etc/systemd/system/aliaszero.service /usr/local/bin/aliaszero
sudo rm -r /etc/aliaszero /var/lib/aliaszero
sudo userdel aliaszero
```

Remove the Caddy snippet and delete the Worker in the Cloudflare dashboard.

## If something looks wrong

- **The reply bounced with "sender is not an owner".** The From address of your reply is not in `ALIASZERO_OWNERS`. Add it, or reply from that mailbox.
- **The reply bounced with "no valid DKIM signature".** Your provider did not sign the reply for its own domain, or something changed the message after signing. Gmail, Proton, iCloud and Outlook.com all sign by default. A mail client that sends through a server you run yourself may not.
- **The customer's answer started a new thread on your side.** Their client sent no In-Reply-To or References at all. AliasZero then treats it as a new message, and the mail still reaches you. An answer whose ids AliasZero does not know, for example because the SMTP provider changed a Message-ID, continues that customer's latest conversation.
- **Customer mail arrives without "via Support".** The Worker could not reach the server and used `FALLBACK_TO`. Check `journalctl -u aliaszero` and `curl http://127.0.0.1:8090/healthz`. Replies to such a copy go straight to the customer from your personal address, because the relay was not in the path.
- **Mail lands in spam.** Check that your SMTP provider shows the domain as verified, and that the received header shows `dkim=pass header.d=yourdomain` and `dmarc=pass`.

## What the checks cover

```
gofmt -l .
go vet ./...
go test ./...
node --test workers/inbound/worker.test.mjs
```

`scripts/ci.sh` runs these and the client package tests in one go, and keeps a log in `ci-logs/`. There is no hosted CI, so run it before you push.

The tests sign real messages with a test DKIM key, so the owner check, tampering, header scrubbing and threading are exercised end to end with a fake SMTP sender. A shared signature vector keeps the Go server and the JavaScript Worker in step.

## Layout

```
cmd/aliaszero/          serve, check, version
internal/config/        environment settings
internal/relay/         parsing, DKIM owner check, the forward and reply rules
internal/pgp/           optional PGP/MIME encryption and the WKD key lookup
internal/seal/          AES-256-GCM sealing of stored addresses
internal/server/        signed HTTP endpoint for the Worker
internal/smtpout/       TLS-only SMTP sender
internal/store/         SQLite threads and message ids
workers/inbound/        Cloudflare Email Worker and its tests
cmd/aliaszero-devserver/ local test server with a fake mail sender
api/                    OpenAPI description of the HTTP endpoint
clients/js/             TypeScript client for Node, edge runtimes and the browser
clients/python/         Python client and Django app
examples/               React (Astryx), Node and Django contact form examples
scripts/ci.sh           the full local CI
deploy/                 installer, systemd unit, env example, Caddy snippet
deploy/buildforpeople/  the files for one real deployment, kept as an example
docs/                   setup guide, threat model, encryption guide, audit report
```

## More

- [docs/SETUP.md](docs/SETUP.md): the full setup on Cloudflare, Resend and a VM.
- [docs/DEPLOY_CHECKLIST.md](docs/DEPLOY_CHECKLIST.md): the five settings left to you (pinned commit, Caddy rule order, Full strict TLS, Authenticated Origin Pulls, the Worker fallback), with safe defaults.
- [deploy/buildforpeople/](deploy/buildforpeople/): how the project's own support address at buildforpeople.dev is deployed, as a worked example.
- [CONTRIBUTING.md](CONTRIBUTING.md): how to build, check and send changes.
- [SECURITY.md](SECURITY.md): what AliasZero protects, what it does not, and how to report a problem privately.
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md): the attacks AliasZero plans for, mapped to MITRE ATT&CK and D3FEND, with the test behind each defence and which checks block or only warn.
- [docs/ENCRYPTION.md](docs/ENCRYPTION.md): optional encryption, by AliasZero itself with PGP, or in Gmail, Proton Mail and Apple Mail.
- [docs/security-audit/](docs/security-audit/): the security audit report and its findings.
- [clients/README.md](clients/README.md): using AliasZero from JavaScript, React, Node, Python and Django.
- Limits in this version: a reply goes only to the customer (Cc on your reply is dropped), your typed signature and your provider's footer stay in the body (your addresses are removed), and you cannot start a new conversation from the support address yet.

## License

MIT. See [LICENSE](LICENSE).

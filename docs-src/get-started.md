# Get started

This page gets your support addresses working end to end, as many as you need. The [setup guide](setup.md) has every step by hand, with the checks to run before real customers write in.

## What you need

- A domain whose DNS is on Cloudflare, with Email Routing turned on.
- A Linux server with systemd, git and Go 1.27 or newer. Any host works. A small VM you already run is enough.
- Node 22.12 or newer on the same server, to deploy the Email Worker with wrangler.
- A web server in front of AliasZero. The examples use Caddy.
- A way to send. The examples use Cloudflare Email Sending over SMTP on port 465, so cloud hosts that block port 25 are fine. Any SMTP relay that verified your domain works too. Where port 25 is open, `ALIASZERO_SEND=direct` delivers with no outside account.
- The mailboxes you reply from. Outlook.com, Microsoft 365, Proton and iCloud all work.

Cloudflare Email Routing and Email Workers are part of Cloudflare's Free plan. Cloudflare's free Workers plan sends only to addresses you have verified in Email Routing. Replies to customers go to addresses you have not verified, so they need the Workers Paid plan (3,000 mails a month included). Or skip the relay with `ALIASZERO_SEND=direct`, which needs port 25.

## Install the server

Run this on the server, from a clean checkout:

```bash
git clone https://github.com/AlveeeRahman/AliasZero.git && cd AliasZero
sudo ./deploy/install.sh --domain example.com \
  --alias "Example Support <support@example.com>" \
  --alias "Founder <founder@example.com>" \
  --alias "Sales <sales@example.com>" \
  --owners "you@example.net" \
  --inbox "founder@example.com=you@example.org"
```

`--alias` is a support address as customers see it. Give it once for each address, as many as you need. `--owners` lists the mailboxes you will reply from, separated by commas. Customer mail goes to the first one unless you add `--forward-to`. `--inbox` gives one address a mailbox of its own, here `founder@` to `you@example.org`, and only that mailbox can answer as it.

The installer then does this:

1. Builds AliasZero into `/usr/local/bin/aliaszero` and stamps it with the release it was built from.
2. Makes an `aliaszero` system user, `/etc/aliaszero` and `/var/lib/aliaszero`.
3. Asks for the SMTP password without showing it. For Cloudflare Email Sending that is an API token with Email Sending: Edit.
4. Writes `/etc/aliaszero/env` with a new shared secret. The file is readable only by root and the `aliaszero` group.
5. Checks the settings, installs the systemd service, starts it and runs the doctor. A `FAIL` line from the doctor stops the service again.
6. Prints what is left for you: the Caddy block, the Worker steps and the Email Routing rules.

It never changes Cloudflare, DNS or your web server. Run it again later to update. It keeps your settings and database. `./deploy/install.sh --help` lists every option.

```{admonition} Keep a recovery key
:class: warning
The installer makes the database key and keeps it in an encrypted system credential, away from the database. Customer addresses and names are sealed with it. Without it the database can't be read, and replies to old conversations stop working. Make a recovery key on your own computer with `aliaszero key recovery-new --out recovery.key` and run the installer with `--recovery-key recovery.key.pub`, so the service keeps signed, sealed backups.
```

## Finish the outside parts

Three things live outside the server, so you do them yourself:

1. Paste the printed Caddy block into your site, above any catch-all `handle`, and reload Caddy.
2. Deploy the Email Worker and give it the same secret as the server.
3. In Cloudflare Email Routing, send a test address to the Worker, and add that address to `ALIASZERO_ALIASES` in `/etc/aliaszero/env`. Entries there are separated by `;`. Restart the service after the change. Then turn on Subaddressing and add a `reply@` rule to the Worker, so every `reply+...@` address reaches it.

The [setup guide](setup.md) walks through each one.

## Send a test

Check the server first:

```bash
sudo aliaszero doctor
curl -s http://127.0.0.1:8090/healthz
```

The health check answers `ok`. Then, from a mailbox that is not one of your owners:

1. Write to your test support address.
2. The mail reaches your inbox from `<sender name> (<sender address>) via <support name>`.
3. Press Reply in your mailbox and send.
4. The test mailbox gets your answer from the support address, in the same thread, with none of your own addresses in it.

When that works, point the real `support@` rule at the Worker. Nothing changes for customers until you do.

## Where to go next

- [How it works](concepts.md) explains reply addresses, start addresses and the Outlook confirmation note.
- [Settings](configuration.md) lists every setting.
- [Contact form clients](clients.md) shows how a website form reaches you the same way.

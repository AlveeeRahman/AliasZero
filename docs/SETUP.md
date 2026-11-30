# Setting up AliasZero

This guide uses the setup it was built for: a domain on Cloudflare (Free plan), Cloudflare Email Routing for inbound mail, Resend (free plan) for outbound mail, and a Linux VM behind Caddy. Any SMTP provider that verifies your domain and listens on 465 or 587 works in place of Resend.

Work through the steps in order. Nothing changes for real customers until step 6, so you can stop at any point before it.

## 1. Check the sending domain

Your SMTP provider must be allowed to sign for your domain, or replies land in spam.

- In Resend, open Domains and check your domain shows Verified for DKIM and SPF.
- Make an API key with sending access only, limited to that domain. It is the SMTP password.

To check from a shell (needs `dig`):

```
dig +short TXT resend._domainkey.yourdomain   # DKIM public key
dig +short MX send.yourdomain                  # bounce domain
dig +short TXT send.yourdomain                 # SPF for the bounce domain
dig +short TXT _dmarc.yourdomain               # DMARC policy
```

Leave DMARC at `p=none` until step 7 shows passing results.

## 2. Install the server

Follow [Install](../README.md#install). In `/etc/aliaszero/env`:

- `ALIASZERO_SECRET`: `openssl rand -hex 32`. You give the same value to the Worker.
- `ALIASZERO_ALIASES`: for example `BuildForPeople Support <support@buildforpeople.dev>`.
- `ALIASZERO_OWNERS`: every mailbox you will reply from, for example your Gmail and your Proton address.
- `ALIASZERO_FORWARD_TO`: where customer mail should land.
- `ALIASZERO_SMTP_*`: `smtp.resend.com`, `465`, `resend`, the API key.
- `ALIASZERO_DB_PATH=/var/lib/aliaszero/aliaszero.db`

Then `aliaszero check`, start the service and `curl -s http://127.0.0.1:8090/healthz`. It answers `ok`.

## 3. Expose the endpoint

Paste `deploy/Caddyfile.snippet` into your site block, above the catch-all `handle`. It forwards only `/aliaszero/inbound`, and your existing `cloudflare_only` snippet keeps everyone but Cloudflare out. Then `caddy validate` and reload.

From outside, `curl -X POST https://yourdomain/aliaszero/inbound` should answer 400 (missing headers). That shows the route reaches aliaszero.

The Worker calls your own zone, and Cloudflare can apply that zone's rules to the call. Check three things:

- **Rate limiting rules.** Same-zone Worker calls count toward them. Add `not cf.worker.upstream_zone eq "yourdomain"` to the rule's expression, or exclude the path `/aliaszero/inbound`.
- **WAF custom rules.** Make sure none blocks or challenges `POST /aliaszero/inbound`. Add a skip for that one path if needed.
- **Bot Fight Mode.** No rule can skip it. If the test in step 5 shows the fallback was used and the journal shows no request, Bot Fight Mode is the likely cause, and it has to be turned off.

## 4. Deploy the Email Worker

In the Cloudflare dashboard, Workers and Pages, create a Worker named `aliaszero-inbound` and paste `workers/inbound/worker.js`. Or copy `workers/inbound/wrangler.toml.example` to `wrangler.toml` and run `npx wrangler deploy`.

Set these variables on the Worker:

| Name | Type | Value |
|---|---|---|
| `ALIASZERO_URL` | text | `https://yourdomain/aliaszero/inbound` |
| `ALIASZERO_SECRET` | secret | the same value as on the server |
| `FALLBACK_TO` | text | your inbox, already a verified destination in Email Routing |
| `REPLY_PREFIX` | text | `reply+` |

## 5. Test with an address that is not live

Before touching `support@`, add one Email Routing rule for a test address, for example `aliaszero-test@yourdomain`, with the action "Send to a Worker" and `aliaszero-inbound`. Add the test address to `ALIASZERO_ALIASES` too and restart the service.

Then let reply addresses reach the Worker. Either way works:

- **Subaddressing (narrower).** In Email Routing settings, turn on Subaddressing. Add a rule for `reply@yourdomain` with "Send to a Worker" and `aliaszero-inbound`. Cloudflare ignores the part after `+`, so `reply+<token>@yourdomain` matches it. The catch-all stays as it is.
- **Catch-all.** Set the catch-all to "Send to a Worker" and `aliaszero-inbound`. AliasZero refuses every address it does not know, so unknown addresses are still rejected. Specific rules such as `accounts@` keep working, because Cloudflare matches them first.

Now, from a mailbox you control that is not one of your owners:

1. Send a message to `aliaszero-test@yourdomain`.
2. It should reach `ALIASZERO_FORWARD_TO` from "<test sender name> via <support name>". Open the original and check `Reply-To: <reply+...@yourdomain>`.
3. Reply from an owner mailbox.
4. The test mailbox should get the reply from the support address, in the same thread. In its original, check `dkim=pass header.d=yourdomain`, `spf=pass`, `dmarc=pass`, and that no header names your personal address.
5. Reply again from the test mailbox. It should join the same thread in your inbox.
6. Send a message to the `reply+` address from the test mailbox itself. It should bounce with "sender is not an owner".

`journalctl -u aliaszero` shows one line per message with the outcome and the token, and no addresses.

## 6. Switch the support address

Change the Email Routing rule for `support@` from "Send to an email" to "Send to a Worker" with `aliaszero-inbound`. Remove the test address rule and the test alias.

From now on, reply to customer mail that came "via Support". Old forwards that came straight from the customer still reply from your personal address, so answer those by writing from scratch to the customer only if you must, or ask the customer to write to support again.

## 7. Tighten DMARC

After a week of passing reports, move the DMARC record to `p=quarantine`, then `p=reject`. Your personal replies no longer use the domain, so nothing legitimate fails.

## Rolling back

Point the `support@` rule back to "Send to an email" with your inbox, and remove the `reply@` rule or set the catch-all back to Drop. Mail flows exactly as before. The server can keep running.

# Setting up AliasZero

This guide uses one example setup: a domain on Cloudflare (Free plan), Cloudflare Email Routing for inbound mail, Resend (free plan) for outbound mail, and a Linux VM behind Caddy. Any SMTP provider that verifies your domain and listens on 465 or 587 works in place of Resend.

Work through the steps in order. Nothing changes for real customers until step 6, so you can stop at any point before it.

## Before you start: a host behind Cloudflare

The server can run on any host. What matters is that DNS and the mail edge are on Cloudflare.

- **Proxy the web record.** The DNS record for the host that serves `/aliaszero/inbound` should be proxied (orange cloud), so the Worker reaches it through Cloudflare. MX records are never proxied.
- **Only let Cloudflare in.** Either allow only Cloudflare's addresses at the host (the `cloudflare_only` snippet in Caddy does this, using the lists at https://www.cloudflare.com/ips-v4/ and https://www.cloudflare.com/ips-v6/, which change, so pull them at deploy time), or run a Cloudflare Tunnel and open no inbound port at all.
- **SSL/TLS mode: Full (strict).** In the zone's SSL/TLS settings. Then Cloudflare only talks to your host over a certificate that is valid for the hostname. Flexible would send the signed post in plain HTTP. Authenticated Origin Pulls is an optional extra on top.
- **Forwarded IP headers don't matter here.** AliasZero never reads `X-Forwarded-For` or `CF-Connecting-IP`. It trusts only the signature on each post, so a faked IP header changes nothing.
- **Mail on the same domain.** Email Routing needs Cloudflare's MX records. If the host or another provider already receives mail for the same domain, only one set of MX records can win. Use Email Routing for the domain, or put AliasZero on a subdomain that has its own MX.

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
- `ALIASZERO_ALIASES`: every support address, separated by `;`, as many as you need. For example `Example Support <support@example.com>; Founder <founder@example.com>`.
- `ALIASZERO_OWNERS`: every mailbox you will reply from, for example your Gmail and your Proton address.
- `ALIASZERO_FORWARD_TO`: where customer mail should land.
- `ALIASZERO_SMTP_*`: `smtp.resend.com`, `465`, `resend`, the API key.
- `ALIASZERO_DB_PATH=/var/lib/aliaszero/aliaszero.db`
- The installer makes the database key and keeps it away from the database, in the encrypted system credential `/etc/aliaszero/data-key.cred` (or `/etc/aliaszero/data.key` without `systemd-creds`). Without it the stored conversations can't be read. Make a recovery key on your own computer first and pass its public half with `--recovery-key`, so the service keeps signed, sealed backups and a recovery copy of the key. See [RECOVERY.md](RECOVERY.md).

To build one exact commit instead of the latest on the branch, run the installer with `ALIASZERO_COMMIT=<full 40-character commit id>`. It checks that the commit is on the branch.

Then `sudo aliaszero doctor`, start the service and `curl -s http://127.0.0.1:8090/healthz`. It answers `ok`.

## 3. Expose the endpoint

Paste `deploy/Caddyfile.snippet` into your site block, above the catch-all `handle`. It forwards only `/aliaszero/inbound`, and your existing `cloudflare_only` snippet keeps everyone but Cloudflare out. Then `caddy validate` and reload.

From outside, `curl -X POST https://yourdomain/aliaszero/inbound` should answer 400 (missing headers). That shows the route reaches aliaszero.

The Worker calls your own zone, and Cloudflare can apply that zone's rules to the call. Check three things:

- **Rate limiting rules.** Same-zone Worker calls count toward them. Add `not cf.worker.upstream_zone eq "yourdomain"` to the rule's expression, or exclude the path `/aliaszero/inbound`.
- **WAF custom rules.** Make sure none blocks or challenges `POST /aliaszero/inbound`. Add a skip for that one path if needed.
- **Bot Fight Mode.** No rule can skip it. If the test in step 5 shows the fallback was used and the journal shows no request, Bot Fight Mode is the likely cause, and it has to be turned off.

## 4. Deploy the Email Worker

In the Cloudflare dashboard, Workers and Pages, create a Worker named `aliaszero-inbound` and paste `workers/inbound/worker.js`. Or copy `workers/inbound/wrangler.toml.example` to `wrangler.toml` and run `npx wrangler@4.171.0 deploy`.

Set these variables on the Worker:

| Name | Type | Value |
|---|---|---|
| `ALIASZERO_URL` | text | `https://yourdomain/aliaszero/inbound` |
| `ALIASZERO_SECRET` | secret | the same value as on the server |
| `FALLBACK_TO` | text | your inbox, already a verified destination in Email Routing |
| `REPLY_PREFIX` | text | `reply+` |
| `ALIASZERO_FALLBACK` | text | `retry` (default), `off` or `forward-unsafe` |
| `ALIASES` | text | optional, for example `support@yourdomain`. Only these addresses can fall back to `FALLBACK_TO` |
| `ALIASZERO_TIMEOUT_MS` | text | optional, how long the Worker waits for the relay's answer, in milliseconds. `90000` by default |

When the relay is down or busy, `retry` (the default) answers with a temporary SMTP error, so the sender's server keeps the mail and delivers it again later, still through the relay. `forward-unsafe` delivers customer mail straight to `FALLBACK_TO` with an `X-AliasZero-Fallback` header that says why. Owner replies and addresses not in `ALIASES` still wait at the sender, as with `retry`. Replying to that copy would come from your personal address, so wait for the relay or write from the support address. `off` refuses the mail for good: the sender gets a bounce and does not retry. Any other value, including the old `forward`, means `retry`. Set `ALIASES` if you use a catch-all rule, so random addresses never fall back to your inbox.

The Worker bounces mail for good only when the relay itself refuses it, with status 413 (too large) or 422 (for example an unknown address or a reply that isn't yours). Any other answer, including any other 4xx from Cloudflare, Caddy or a proxy in front of the relay, a 5xx, no answer, or no answer within `ALIASZERO_TIMEOUT_MS`, is handled by `ALIASZERO_FALLBACK` as above.

## 5. Test with an address that is not live

Before touching `support@`, add one Email Routing rule for a test address, for example `aliaszero-test@yourdomain`, with the action "Send to a Worker" and `aliaszero-inbound`. Add the test address to `ALIASZERO_ALIASES` too and restart the service.

Then let reply addresses reach the Worker. Either way works:

- **Subaddressing (narrower).** In Email Routing settings, turn on Subaddressing. Add a rule for `reply@yourdomain` with "Send to a Worker" and `aliaszero-inbound`. Cloudflare ignores the part after `+`, so `reply+<token>@yourdomain` matches it. The catch-all stays as it is.
- **Catch-all.** Set the catch-all to "Send to a Worker" and `aliaszero-inbound`. AliasZero refuses every address it does not know, so unknown addresses are still rejected. Specific rules such as `accounts@` keep working, because Cloudflare matches them first.

Now, from a mailbox you control that is not one of your owners:

1. Send a message to `aliaszero-test@yourdomain`.
2. It should reach `ALIASZERO_FORWARD_TO` from `<test sender name> (<test sender address>) via <support name>`. Open the original and check `Reply-To: <reply+...@yourdomain>`.
3. Reply from an owner mailbox.
4. The test mailbox should get the reply from the support address, in the same thread. In its original, check `dkim=pass header.d=yourdomain`, `spf=pass`, `dmarc=pass`, and that no header names your personal address.
5. Reply again from the test mailbox. It should join the same thread in your inbox.
6. Send a message to the `reply+` address from the test mailbox itself. It should bounce with "this address only accepts replies from the mailbox owner".

`journalctl -u aliaszero` shows one line per message with the outcome and the token, and no addresses.

## 6. Switch the support address

Change the Email Routing rule for `support@` from "Send to an email" to "Send to a Worker" with `aliaszero-inbound`. Remove the test address rule and the test alias.

From now on, reply to customer mail that came "via Support". Old forwards that came straight from the customer still reply from your personal address, so answer those by writing from scratch to the customer only if you must, or ask the customer to write to support again.

## 7. Tighten DMARC and transport

After a week of passing reports, move the DMARC record to `p=quarantine`, then `p=reject`. Your personal replies no longer use the domain, so nothing legitimate fails, and nobody else can send mail that passes as your domain. If you later want your logo shown next to your mail (BIMI), that comes after `p=reject`. BIMI's own requirements were not checked for this guide.

Then set up MTA-STS and TLS-RPT so other servers must use TLS to reach you. `aliaszero mta-sts` prints the records and the policy file for your domain, and the steps are in [ENCRYPTION.md](ENCRYPTION.md#level-1-make-senders-use-tls-to-reach-you-mta-sts-and-tls-rpt).

## Optional: bounce and spam-complaint events

Your mail provider learns after a send that an address does not exist or that someone marked your mail as spam. Paid mail hosts stop mailing such an address at once, because mail that keeps bouncing or annoying people lowers your domain's reputation with Gmail and Outlook. AliasZero does the same when your provider tells it.

1. Add this block to your site, next to the inbound one. It forwards only `/aliaszero/events`. Your provider's servers post from addresses it does not publish, so this block has no address check. Each event is signed, and the server refuses any event without a good signature.

   ```
   @aliaszero_events path /aliaszero/events
   handle @aliaszero_events {
   	rewrite * /events
   	reverse_proxy 127.0.0.1:8090
   }
   ```

2. In Resend, open Webhooks, add the endpoint `https://yourdomain/aliaszero/events` and pick `email.bounced`, `email.complained` and `email.suppressed`. Other events are counted and otherwise ignored, so you can add them too.
3. Copy the endpoint's signing secret, which starts with `whsec_`, into `ALIASZERO_EVENTS_SECRET` in `/etc/aliaszero/env`, then `sudo systemctl restart aliaszero`.
4. Make sure no WAF rule or Bot Fight Mode challenges `POST /aliaszero/events`, the same as for the inbound path.

From outside, `curl -X POST https://yourdomain/aliaszero/events` should answer 401. That shows the route reaches aliaszero and checks signatures.

What happens on an event:

- A permanent bounce, a spam complaint or a provider suppression for a customer's address stops your replies and starts to that address. Your mail app gets the reason back. The mailbox the conversation goes to gets one short note, at most 20 a day.
- Mail from that customer still reaches you.
- A bounce from your own mailbox is only logged, so you are never cut off from your own mail.
- Temporary delays, deliveries and events for mail the relay did not send are counted or ignored.
- The provider may send an event more than once. The relay acts on each event id once.

`sudo aliaszero suppressed` lists stopped addresses. `sudo aliaszero unsuppress ADDRESS` allows mail to one again, for example after the person asks for your reply.

Any provider that signs its webhooks the Standard Webhooks way (`svix-` or `webhook-` headers) can post here, but only Resend's event body is read today.

## Optional: spam scoring with rspamd

Paid mail hosts score every incoming mail and file spam away from your inbox. AliasZero can do the same with [rspamd](https://rspamd.com), a free, open-source spam filter that runs on your own server. No mail goes to an outside service. Off by default.

1. Install rspamd on the same server, from your distribution's packages or rspamd's own. Its scanner listens on port 11333, and rspamd's own examples use `localhost:11333`. Keep it bound to this machine.
2. Set `ALIASZERO_SPAM_URL=http://127.0.0.1:11333` in `/etc/aliaszero/env`, then `sudo systemctl restart aliaszero`. Plain `http` is allowed only to `localhost`, `127.0.0.1` or `::1`, because the whole mail crosses the connection. Use `https` for a scanner on another host.
3. `sudo aliaszero check` shows whether spam scoring is on.

What happens to customer mail:

- The relay sends each customer mail to rspamd's `/checkv2` with the envelope sender and the support address, before it is forwarded.
- Mail rspamd marks as spam (`add header`, `rewrite subject`, `soft reject` or `reject`) is forwarded with `X-Spam: Yes`, an `X-AliasZero-Spam` header with the score and the rules that added most to it, and `[Spam]` before the Subject. A mail app filter on `X-Spam: Yes` can file it in a folder.
- `ALIASZERO_SPAM_ACTION=reject` refuses mail rspamd would reject, so the sender gets a bounce and you never see it. Milder spam is still labelled. The default, `label`, never refuses mail, so a wrong score costs you nothing but a folder.
- If rspamd is down, slow (over 10 seconds) or answers badly, the mail is forwarded unlabelled and the failure is logged and counted. Support mail is never held up by the scanner.
- Your replies to customers are not scored.
- By default the relay doesn't pass the sending server's IP address to rspamd, because Cloudflare's Worker doesn't hand it over. Rules that check the connecting IP, such as SPF, don't fire. Content rules, rspamd's learning and blocklist rules that read the addresses in `Received` lines still do.
- `ALIASZERO_SPAM_SENDER_IP=on` reads the address from the top `Received` line, and only when Cloudflare's own mail server (`mx.cloudflare.net`) wrote it. Lower lines are ignored, because the sender can write those. The address and the name the sender gave in HELO go to rspamd, so SPF and IP blocklist rules run. Mail without such a line is scored as before. Cloudflare doesn't document the format of this line, so look at the top `Received` line of one real mail before you turn it on. Spamhaus's lists stay off unless you also set `ALIASZERO_SPAM_SPAMHAUS=on`, as the next points say.
- The relay asks rspamd to skip its `hfilter` rules, because it never knows the sending host's name from reverse DNS, and those rules would otherwise add points to every mail. It does this with rspamd's `Settings` request header, so a settings rule of your own in rspamd is not applied to this mail.
- `ALIASZERO_SPAM_SPAMHAUS` is `off` by default. Stock rspamd asks Spamhaus about the addresses in `Received` lines (the ZEN list) and the domains in the mail (the DBL list) on every mail, even with no sender IP. While the setting is off, the relay asks rspamd to skip its `spamhaus` group, so mail that AliasZero scores sends no question to Spamhaus.
- Turn it on only if your use fits Spamhaus's terms at `https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/`. Its free public lists are for non-commercial use at non-commercial volume, and the questions must come from a DNS resolver on your own network or a public resolver that supports ECS. Spamhaus refuses questions sent through big public resolvers such as `1.1.1.1` or `8.8.8.8`, so run a local resolver such as Unbound and point rspamd at it.
- Spamhaus also gives some non-commercial users a free Data Query Service key, after a sign-up form. The key goes into rspamd's own config with Spamhaus's `rspamd-dqs` files, never into AliasZero. Keep `ALIASZERO_SPAM_SPAMHAUS=on` with those files, because some of their rules sit outside the `spamhaus` group and the setting can't switch them all off.
- When Spamhaus refuses a question, rspamd adds a `BLOCKED` symbol with no score, such as `RBL_SPAMHAUS_BLOCKED_OPENRESOLVER`. The relay then logs one warning, counts `spam-list-refused` in `/metrics`, and the mail is scored without Spamhaus's lists.

## Optional: hold mail that fails DMARC

By default a customer mail whose From domain failed DMARC still reaches you, with `Unverified:` in front of the sender's name. You can have it held or refused instead:

```
ALIASZERO_DMARC_ACTION=hold
```

`hold` keeps the mail on the server and sends you a short note from the support address. Nothing goes back to the sender. Then:

```
sudo aliaszero held
sudo aliaszero release ID
sudo aliaszero drop ID
```

A released mail is forwarded within a minute, still marked `Unverified:`. Held mail is deleted after 30 days. You get at most 20 notes a day.

`reject` refuses the mail, so the sender gets a bounce. Only a plain DMARC `fail` is held or refused. A domain with no DMARC record, or a broken one, is labelled as before. `sudo aliaszero check` shows the setting.

## Optional: pause or turn off one support address, or block a sender

Each support address, from `ALIASZERO_ALIASES` or added with `aliaszero addresses add`, can be paused or turned off without changing the settings or restarting:

```
sudo aliaszero addresses
sudo aliaszero pause support@example.com
sudo aliaszero disable support@example.com
sudo aliaszero enable support@example.com
```

- `pause` holds new mail to the address. It waits in `sudo aliaszero held` with the reason `paused`, and you release or drop it as above. A released mail is forwarded even while the address stays paused. No note is sent, since you paused it yourself.
- `disable` refuses new mail, so the sender gets a bounce saying the address no longer takes mail.
- `enable` forwards new mail again. Mail held while the address was paused stays held until you release or drop it.

These change only mail sent to the address. Replies you send from it work as before.

To stop mail from one sender, block the address, or a whole domain written as `@domain`:

```
sudo aliaszero block someone@customer.example
sudo aliaszero block @customer.example
sudo aliaszero blocks
sudo aliaszero unblock @customer.example
```

A blocked sender's mail is dropped without a bounce, so they learn nothing. The relay checks the From address, the Reply-To and the envelope sender. A domain block covers that exact domain, not its subdomains. `blocks` shows how many mails each entry dropped. Blocked addresses are sealed in the database like the others.

## Optional: replies that reach everyone the customer wrote to

A customer often writes to your support address and a colleague at once. By default your reply goes to the customer alone. Set this to keep the others:

```
ALIASZERO_REPLY_CC=on
```

- The relay keeps the other To and Cc addresses of the customer's mail, without your own addresses and without the owners in `ALIASZERO_OWNERS`. A conversation keeps at most 19 of them, so a reply goes to 20 people at most.
- They are kept only when Cloudflare reports that the customer's mail passed DMARC. A forged mail can't make your replies go to strangers.
- Each forward shows who your reply will reach in an `X-AliasZero-Cc` header. Your reply goes to the customer in To and the others in Cc, in one send. Your own Cc line is not used.
- Any of the others can write back on the same conversation, as the customer can. Their own new To and Cc addresses join too, up to the cap.
- An address that stopped taking mail (see the events section) is left out. When the provider refuses one of the others, the reply still goes to the rest, and the refused address is listed in `sudo aliaszero failures`. When it refuses the customer, the reply fails as before.
- The addresses are sealed in the database like the others, and go away with the conversation.

## Optional: more domains on one install

One install can answer for support addresses on several domains, for example `support@example.com` and `help@second.example`. List the extra domains, separated by commas:

```
ALIASZERO_MORE_DOMAINS=second.example
ALIASZERO_ALIASES=Example Support <support@example.com>; Second Help <help@second.example>
```

- Each support address in `ALIASZERO_ALIASES` may be on `ALIASZERO_DOMAIN` or on any of these domains. The owners in `ALIASZERO_OWNERS` and `ALIASZERO_FORWARD_TO` may be on none of them, because that would loop.
- A conversation stays on the domain of its support address. Its reply addresses and Message-IDs use that domain, so a customer of `second.example` never sees `example.com`.
- A start address works on each domain, and the start goes out as a support address on the domain you sent it to.
- Each extra domain needs the same mail setup as the main one: Email Routing in Cloudflare with its support addresses and a `reply@` rule sent to the same `aliaszero-inbound` Worker, Subaddressing turned on, a DMARC record, and the sending records your mail provider asks for. For MTA-STS, run `aliaszero mta-sts --domain second.example`.
- `sudo aliaszero doctor` checks the MX, DMARC, MTA-STS and TLS reporting records of every domain. It also checks SPF and DKIM for each domain. For Resend, SendGrid and Mailjet, which it knows from `ALIASZERO_SMTP_HOST`, it looks for the DKIM key and SPF record where that provider's setup page puts them. For any other provider it only checks that the domain has at most one SPF record and that it does not end in `+all`, and asks you to check DKIM in the provider's dashboard.
- The Web Key Directory answers for each domain at the host it is asked on.

Restart the service after you change `ALIASZERO_MORE_DOMAINS` or `ALIASZERO_ALIASES`.

### Adding a domain or an address without a restart

You can also add domains and support addresses while the service runs. They are kept sealed in the database, and the service picks up a change with the next message, so no restart is needed:

```
sudo aliaszero domains add second.example
sudo aliaszero addresses add "Second Help <help@second.example>"
sudo aliaszero addresses add "Billing <billing@second.example>" --owners books@mail.example
sudo aliaszero domains
sudo aliaszero addresses
```

- An address added without `--owners` forwards to the shared mailbox in `ALIASZERO_OWNERS`. With `--owners` it gets mailboxes of its own, like an entry in `ALIASZERO_ALIAS_INBOXES`. Run `addresses add` again for the same address to change its name or mailboxes.
- The same checks as for the settings file apply. A new domain may not hold an owner's mailbox, an address must be on one of your domains and must not start with the reply prefix, and a mailbox can answer for one group of addresses only.
- `sudo aliaszero addresses remove help@second.example` stops new mail to an address at once. Conversations already started keep their history in `sudo aliaszero threads`. `sudo aliaszero domains remove second.example` works once no address is left on it.
- What is in the settings file always wins. These commands can't change or remove a domain or an address from the settings file, and an address listed in both uses the settings file's name and mailboxes.
- `pause`, `disable`, `enable`, `relay-key` and `doctor` include the added domains and addresses, and so does the Web Key Directory.
- A new domain still needs its own mail setup in Cloudflare and DNS, as listed above, before mail reaches it.

## Optional: counts and failed sends

`sudo aliaszero failures` lists the last 50 sends the mail provider did not take, with the address masked and the provider's answer. They are kept 30 days.

For a dashboard, set a token and read `/metrics` in the Prometheus text format:

```
ALIASZERO_METRICS_TOKEN=$(openssl rand -hex 32)
curl -H "Authorization: Bearer $ALIASZERO_METRICS_TOKEN" http://127.0.0.1:8090/metrics
```

It shows counts only: what the relay did in the last 24 hours by kind, held mail and stopped addresses. No address or subject. Without the token `/metrics` doesn't exist.

## Optional: a guard against sending a forward twice

A forward is recorded as sent only after the mail provider takes it. If the service stops between those two steps, the sender's retry would send the owner a second copy.

When the SMTP host is `smtp.resend.com`, AliasZero closes that gap by itself. Before each forward it saves the reply address, Message-ID and Date it is about to use, and it adds a `Resend-Idempotency-Key` header. A retry of the same mail is sent exactly as before, with the same key, so Resend returns its earlier answer and does not deliver it again. Resend keeps a key for 24 hours.

```
ALIASZERO_SMTP_IDEMPOTENCY=auto   # auto (on for smtp.resend.com), on or off
```

Other providers ignore the header, so `auto` leaves it off for them. With PGP on, a retried forward is encrypted again and no longer matches, so Resend may refuse it with `invalid_idempotent_request`. AliasZero treats that answer as "already sent" and records the forward.

## Rolling back

Point the `support@` rule back to "Send to an email" with your inbox, and remove the `reply@` rule or set the catch-all back to Drop. Mail flows exactly as before. The server can keep running.

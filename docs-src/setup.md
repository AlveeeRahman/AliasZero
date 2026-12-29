# Full setup

This guide walks through every step by hand, with the checks to run before real mail goes through. [Get started](get-started.md) is the short version.

It uses one example setup: a domain on Cloudflare (the Free plan is enough), Cloudflare Email Routing for mail coming in, an SMTP relay such as Resend for mail going out, and a Linux server behind Caddy. To send without an outside service, AliasZero can deliver mail itself on port 25 instead, or through a small exit server over WireGuard where your host blocks port 25 ([Sending mail](sending.md)).

```{image} ../docs/images/workflow/install-deploy.png
:alt: Install and deploy in eight steps. On your server: get the code with a clean checkout, run install.sh to make the aliaszero user, a new secret and the systemd service, let the doctor check settings, DNS and keys, where a FAIL line stops the service and WARN lines only warn, and add the printed Caddy block. In Cloudflare: deploy the Worker and give it the same secret, route a test address to it, write to the test address and press Reply in your mailbox, then add Subaddressing and a reply@ rule and point support@ at the Worker. Optional: a resolver on your server that checks DNSSEC, for internal encryption and DANE. Install Unbound on 127.0.0.1:53 and set ALIASZERO_PIPE_RESOLVER and ALIASZERO_DANE_RESOLVER to it. To update, pin the release: fetch the tags, check out the release's tag, run install.sh with ALIASZERO_COMMIT set to that commit, then run aliaszero doctor. It keeps the settings and the database, and installs the new program and service file.
:width: 100%
```

Work through the steps in order. Nothing changes for real customers until step 6, so you can stop at any point before it.

## Before you start

The server can run on any host. What matters is that your DNS and your mail edge are on Cloudflare.

- Proxy the web record. The DNS record for the host that serves `/aliaszero/inbound` should be proxied (the orange cloud), so the Worker reaches it through Cloudflare. MX records are never proxied.
- Let only Cloudflare in. Allow only Cloudflare's addresses at the host, or run a Cloudflare Tunnel and open no port at all. The Caddy block in step 3 does the first. Cloudflare lists its addresses at <https://www.cloudflare.com/ips-v4/> and <https://www.cloudflare.com/ips-v6/>. The lists change, so read them each time you deploy.
- Set SSL/TLS to Full (strict). Then Cloudflare talks to your host only over a certificate that is valid for the hostname. Flexible would send the signed post in plain HTTP.
- Forwarded IP headers can't get mail in. AliasZero trusts only the signature on each post, so a fake IP header changes nothing about what is delivered. It reads `X-Forwarded-For` only from the proxies you list in `ALIASZERO_TRUSTED_PROXIES`, and only to tell clients apart for its limits per client. It never reads `CF-Connecting-IP`.
- Mail on the same domain. Email Routing needs Cloudflare's MX records. If another provider already receives mail for the domain, only one set of MX records can win. Use Email Routing for the domain, or put AliasZero on a subdomain with its own MX records.

## 1. Plan outgoing mail

The installer's default is an SMTP relay such as Resend. It asks for the SMTP password (for Resend, an API key with sending access), and after the install you add the DKIM and SPF records your provider shows. For another service, give `--smtp-host`, `--smtp-user` and `--smtp-port` with the values from its section in [Sending mail](sending.md#other-sending-services). `--smtp-port` takes the port your service names, such as 2525 where the host blocks 465 and 587. [Set up on any host and sending service](setup-any-host.md) shows how to test which ports your host lets out. Nothing else is needed here.

To send without an outside service, run the installer with `--send direct` and AliasZero delivers replies itself on port 25. Check now whether this host can, because most large clouds block it:

```bash
timeout 10 bash -c 'exec 3<>/dev/tcp/gmail-smtp-in.l.google.com/25 && head -c 3 <&3' && echo " port 25 is open" || echo "port 25 is blocked"
```

If it is open, own server works. If it is blocked, rent a small VPS that allows port 25 and follow "Exit server" in [Sending mail](sending.md). With `--send direct` you will add a DKIM record, an SPF record and reverse DNS for the sending IP after the install. Leave DMARC at `p=none` until step 7.

## 2. Install the server

You need a Linux server with systemd, Go 1.27 or newer, git, and Node 22.12 or newer for the Worker in step 4. On the server, from a clean checkout:

```bash
git clone https://github.com/AlveeeRahman/AliasZero.git && cd AliasZero
sudo ./deploy/install.sh --domain example.com \
  --alias "Example Support <support@example.com>" \
  --alias "Founder <founder@example.com>" \
  --alias "Sales <sales@example.com>" \
  --owners "you@example.net" \
  --inbox "founder@example.com=you@example.org"
```

With `--send direct`, the installer makes the DKIM key that signs outgoing mail, at `/etc/aliaszero/dkim.pem`, and prints its DNS record. If this host then blocks port 25, set up the exit server from [Sending mail](sending.md) first, or after: until port 25 is open, replies wait in the queue and incoming mail is not affected.

### Installer options

| Option | Meaning |
| --- | --- |
| `--domain D` | The domain of the support addresses. Needed on the first run. |
| `--alias "N <a@D>"` | A support address as customers see it. Give it once for each address, as many as you need. At least one is needed on the first run. |
| `--owners "a, b"` | The mailboxes you reply from. Needed on the first run. |
| `--inbox "a@D=m"` | Gives one support address a mailbox of its own (`a@D=m1,m2` for several). Give it once per address. Addresses without one use `--owners`. |
| `--forward-to ADDR` | Where customer mail goes. The first owner by default. |
| `--send MODE` | `relay` (the default) or `direct`, for own server or exit server. |
| `--smtp-host H` | The SMTP relay's host. `smtp.resend.com` by default. |
| `--smtp-port P` | The SMTP relay's port: 465 by default, or the port your service names, such as 587 or 2525. |
| `--smtp-user U` | The SMTP relay's user name. `resend` by default. Where the user name is itself a secret, as Postmark's token is, leave this out and set it in `/etc/aliaszero/env` after the install. |
| `--ehlo-name NAME` | The name given in EHLO, the reverse DNS name of the IP mail leaves from. The domain by default. |
| `--socks5 HOST:PORT` | Send port 25 through a SOCKS5 proxy on an exit server. Not needed with a WireGuard tunnel. |
| `--pgp-key FILE` | Your PGP public key. Forwards are encrypted to it. |
| `--wkd` | Encrypt replies to customers who publish a PGP key. |

To build one exact commit, run the installer with `ALIASZERO_COMMIT=<full 40-character commit id>`. It stops if the checkout is at another commit. See [the deploy checklist](deploy-checklist.md#1-pin-the-commit-you-deploy) for how.

### What the installer does

1. It checks that it runs as root, with systemd, Go and git, from a checkout with no local changes. It also looks for Go in `/usr/local/go/bin`, because `sudo` drops that folder from the path.
2. It prints the commit it builds and a version taken from the nearest `v` tag before that commit. A build after that tag gets a longer name. For example, 12 commits after `v2.2.3` the version reads like `2.2.3-12-gabc1234`, where the last part is the start of the commit id.
3. It builds `/usr/local/bin/aliaszero` and creates the `aliaszero` user.
4. On the first run, it writes `/etc/aliaszero/env` with a new secret. With `--send direct` it also makes the DKIM key. The settings file is owned by `root:aliaszero` with mode `0640`. On later runs it says "keeping /etc/aliaszero/env" and changes nothing in it.
5. It runs `aliaszero check`. A settings problem stops the install here.
6. It installs the systemd service, starts it and waits for the health check.
7. It runs the doctor. If the doctor prints a `FAIL` line, the installer stops the service.
8. It prints the steps left for you: the DNS records, backing up the key, the Caddy block, the Worker commands and the Email Routing rules.

The installer never changes Cloudflare, your DNS or your web server.

### Keep a recovery key

The installer keeps the database key away from the database, in the encrypted system credential `/etc/aliaszero/data-key.cred` (or `/etc/aliaszero/data.key` without `systemd-creds`). Without it the stored conversations can't be read. On your own computer, make a recovery key and give the installer its public half:

```bash
aliaszero key recovery-new --out recovery.key
sudo ./deploy/install.sh --recovery-key recovery.key.pub
```

The service then keeps a sealed copy of the key and makes signed, sealed backups. Keep `recovery.key` off the server. [Keys, backups and recovery](https://github.com/AlveeeRahman/AliasZero/blob/main/docs/RECOVERY.md) has every step.

### Check the server

```bash
sudo aliaszero doctor
curl -s http://127.0.0.1:8090/healthz
```

The health check answers `ok`. DNS warnings from the doctor are normal at this point.

## 3. Expose the endpoint

The installer printed a Caddy block with Cloudflare's current address ranges filled in. Paste it into your site's block in the Caddyfile, above any catch-all `handle`:

```text
@aliaszero path /aliaszero/inbound
handle @aliaszero {
	@not_cloudflare not remote_ip CLOUDFLARE_RANGES
	route {
		abort @not_cloudflare
		rewrite * /inbound
		reverse_proxy 127.0.0.1:8090
	}
}
```

It passes on only `/aliaszero/inbound`, and only from Cloudflare. The health check stays on localhost.

Caddy reaches AliasZero from 127.0.0.1, so every request looks as if it came from this host. Tell AliasZero that Caddy is a proxy it can trust, so its limits per client see each client's own address from Caddy's `X-Forwarded-For`:

```bash
echo 'ALIASZERO_TRUSTED_PROXIES=127.0.0.1' | sudo tee -a /etc/aliaszero/env
sudo systemctl restart aliaszero
```

Then check and reload Caddy:

```bash
sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy
```

From outside, this should answer 400 with `missing headers`, which shows the route reaches AliasZero:

```bash
curl -X POST https://example.com/aliaszero/inbound
```

### Cloudflare rules on your own zone

The Worker calls your own zone, and Cloudflare can apply that zone's rules to the call. Check three things:

- Rate limiting rules. Calls from a Worker on the same zone count toward them. Add `not cf.worker.upstream_zone eq "example.com"` to the rule's expression, or leave out the path `/aliaszero/inbound`.
- WAF custom rules. Make sure none blocks or challenges `POST /aliaszero/inbound`. Add a skip for that one path if needed.
- Bot Fight Mode. No rule can skip it. If the test in step 5 shows the fallback was used and the server log shows no request, Bot Fight Mode is the likely cause, and you have to turn it off.

## 4. Deploy the Email Worker

The Worker needs Node 22.12 or newer for wrangler 4.171.0. From the top of your checkout:

```bash
cd workers/inbound && cp wrangler.toml.example wrangler.toml
```

Set `ALIASZERO_URL` in `wrangler.toml` to `https://example.com/aliaszero/inbound`, and `FALLBACK_TO` to your own inbox. Then deploy it and give it the server's secret:

```bash
npx wrangler@4.171.0 deploy
sudo sed -n 's/^ALIASZERO_SECRET=//p' /etc/aliaszero/env | npx wrangler@4.171.0 secret put ALIASZERO_SECRET
```

You can also make a Worker named `aliaszero-inbound` in the Cloudflare dashboard, paste `workers/inbound/worker.js` into it, and set the variables under Settings, Variables and Secrets.

| Name | Type | Value |
| --- | --- | --- |
| `ALIASZERO_URL` | text | `https://example.com/aliaszero/inbound` |
| `ALIASZERO_SECRET` | secret | The same value as on the server. |
| `FALLBACK_TO` | text | Your inbox, already a verified destination in Email Routing. |
| `REPLY_PREFIX` | text | `reply+` |
| `ALIASZERO_FALLBACK` | text | `retry` (the default), `off` or `forward-unsafe`. |
| `ALIASES` | text | Optional, for example `support@example.com`. Only these addresses can fall back to `FALLBACK_TO`. |
| `ALIASZERO_TIMEOUT_MS` | text | Optional. How long the Worker waits for the relay, in milliseconds. `90000` by default. |

[Configuration](configuration.md#worker-variables) explains the three fallback modes. Set `ALIASES` if you use a catch-all rule, so random addresses never fall back to your inbox.

## 5. Test with an address that isn't live

Before you touch `support@`, add one Email Routing rule for a test address, for example `aliaszero-test@example.com`, with the action "Send to a Worker" and `aliaszero-inbound`. Add the test address to `ALIASZERO_ALIASES` in `/etc/aliaszero/env` too. Entries there are separated by `;`, for example:

```text
ALIASZERO_ALIASES=Example Support <support@example.com>;Example Support <aliaszero-test@example.com>
```

Then restart the service:

```bash
sudo systemctl restart aliaszero
```

Then let reply addresses reach the Worker. Pick one of these:

- Subaddressing, the narrower choice. In the Email Routing settings, turn on Subaddressing. Add a rule for `reply@example.com` with "Send to a Worker" and `aliaszero-inbound`. Cloudflare ignores the part after `+`, so `reply+<token>@example.com` matches it. The catch-all stays as it is.
- Catch-all. Set the catch-all to "Send to a Worker" and `aliaszero-inbound`. AliasZero refuses every address it doesn't know, so unknown addresses are still rejected. Your other rules, such as one for `accounts@`, keep working, because Cloudflare matches them first.

Now test from a mailbox you control that is not one of your owners:

1. Send a message to `aliaszero-test@example.com`.
2. It should reach your inbox from "test sender name (test sender address) via support name". Open the original and check that Reply-To is a `reply+...@example.com` address.
3. Reply from an owner mailbox.
4. The test mailbox should get your reply from the support address, in the same thread. In its original, check for `dkim=pass header.d=example.com`, `spf=pass` and `dmarc=pass`, and that no header names your personal address.
5. Reply again from the test mailbox. It should join the same thread in your inbox.
6. From the test mailbox, send a message to the `reply+` address itself. It should bounce with "this address only accepts replies from the mailbox owner".

`sudo journalctl -u aliaszero` shows at least one line per message, with the outcome and a masked token. Customer and owner addresses are masked. The support address is shown as it is.

## 6. Switch the support addresses

For each support address, change its Email Routing rule from "Send to an email" to "Send to a Worker" with `aliaszero-inbound`. Remove the rule for the test address, take the test address out of `ALIASZERO_ALIASES`, and restart the service.

From now on, reply to customer mail that came "via" your support name. Older mail that reached you straight from a customer still replies from your personal address. To answer those, or to write to someone first, write a [Subject start](concepts.md#subject-start): a new mail to your support address with the person's address and a colon in front of the Subject. You can also ask the customer to write to support again.

## 7. Tighten DMARC and transport

DMARC is a rule in your DNS that tells other mail servers what to do with mail that pretends to come from your domain. `p=none` delivers it as usual, `p=quarantine` puts it in spam and `p=reject` refuses it. The big mail providers send you a report each day about who sent mail in your name, to the `rua=` address in the record.

Save the report files to a folder and run `aliaszero dmarc FOLDER`. It lists who sent mail in your name without proof and says when the next step is safe. It asks for 14 days of reports first. Go from `p=none` to `p=quarantine`, wait, and then go to `p=reject`. Your personal replies no longer use the domain, so nothing real fails, and nobody else can send mail that passes as your domain.

Then set up MTA-STS and TLS-RPT, so other servers must use TLS to reach you. [Encryption](encryption.md#level-1-make-senders-use-tls-to-reach-you) has the steps.

## Reply from more mail apps

Only the mailboxes in `ALIASZERO_OWNERS` can reply as support. Every other sender gets a bounce. To reply from more of your own mailboxes, add them to the list, separated by commas, and restart:

```bash
sudo nano /etc/aliaszero/env
# ALIASZERO_OWNERS=you@example.net, you@example.org, me@example.net
sudo aliaszero doctor
sudo systemctl restart aliaszero
```

- Customer mail still goes to the first address on the list, or to `ALIASZERO_FORWARD_TO` if you set it. To answer from another app, reply to the forward's `reply+` address from that app. The reply address must be in To or Cc.
- Outlook.com, Hotmail, Live, MSN and Microsoft 365 work with no extra setting, because `ALIASZERO_ALLOW_OUTLOOK` is on by default. [Security](security.md#3-proving-a-reply-is-yours) says what that accepts.
- Add only your own mailboxes. Never add a customer's address, and never one on your support domain, which would make a loop.

## Many support addresses, each with its own inbox

There is no limit on support addresses. Every address in `ALIASZERO_ALIASES` shares one inbox by default. To give an address a mailbox of its own, for example `founder@` in your Outlook and `sales@` with your sales team while `support@` stays in Proton, list it in `ALIASZERO_ALIAS_INBOXES`:

```bash
sudo nano /etc/aliaszero/env
# ALIASZERO_ALIASES=Example Support <support@example.com>; Founder <founder@example.com>; Sales <sales@example.com>
# ALIASZERO_OWNERS=you@example.net
# ALIASZERO_ALIAS_INBOXES=founder@example.com=you@example.org; sales@example.com=sales1@example.org,sales2@example.org
sudo aliaszero doctor
sudo systemctl restart aliaszero
```

- Mail to `founder@` goes to `you@example.org`, mail to `sales@` to `sales1@example.org`. Mail to `support@`, and to any address not listed, still goes to `ALIASZERO_FORWARD_TO`, or the first owner.
- Only the mailboxes listed for an address can answer its conversations or start one as it, and only `ALIASZERO_OWNERS` can answer `support@`. A reply from the wrong inbox bounces.
- A mailbox can be in one place only, so no inbox can ever write as another inbox's address. Two addresses with the same list share it.
- A [start address](concepts.md#start-addresses) mail goes out as the first address your mailbox answers for. To choose another, add `=` and its local part before the `@`, for example `reply+new.jane=customer.example=sales@example.com`.
- With PGP on, give each inbox its own key in `ALIASZERO_PGP_INBOX_KEYS`. See [Encryption](encryption.md).
- Point each new address's Email Routing rule at the Worker, as for `support@`.

The installer can set this up on the first run: give `--alias` once per address and `--inbox "founder@example.com=you@example.org"` once per address with its own mailbox.

## Bounces and spam complaints

A receiving server that refuses a reply at send time (a 5xx answer) is not tried again: your mail app gets the reason back at once. A server that is down or answers "try later" leaves the reply in the queue, tried again on the usual mail server timing. A bounce that arrives later, after the receiving server first took the mail, reaches you with own server or exit server. There each reply leaves with a bounce address for its conversation and recipient, and AliasZero passes the report on to you with the report attached. A report that comes to the support address instead and quotes your reply's Message-ID is passed on the same way.

When reports to a recipient's own bounce address say the mail to that address failed for good at least a day apart, later replies to it are held back until `aliaszero unsuppress ADDRESS`. A single report, or one that came to the support address, only reaches you.

With a sending service, a late bounce goes to the service first. Amazon SES mails the report back, and AliasZero passes it on to you in the same way. Postmark, Mailgun, SendGrid and Resend report it to a webhook, and AliasZero's [delivery events](sending.md#delivery-events) endpoint, off by default, takes those reports and stops later replies to an address that bounced for good or complained. SendGrid's Forward Bounce and SMTP2GO's Bounce Notifications are optional settings that mail the report to an address you name. Name your support address, and AliasZero passes on a standard report that quotes your reply's Message-ID. With other services, late bounces stay in the service's own logs. See [Sending mail](sending.md#other-sending-services).

`sudo aliaszero suppressed` lists addresses AliasZero itself stopped, and `sudo aliaszero unsuppress ADDRESS` allows mail to one again. `sudo aliaszero queue` lists the mail waiting to go out.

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
- `ALIASZERO_SPAM_SENDER_IP=on` reads the address from the top `Received` line, and only when Cloudflare's own mail server (`mx.cloudflare.net`) wrote it. Lower lines are ignored, because the sender can write those. The address and the name the sender gave in HELO go to rspamd, so SPF and IP blocklist rules run. Mail without such a line is scored as before. Cloudflare doesn't document the format of this line, so look at the top `Received` line of one real mail before you turn it on. Spamhaus's lists run too unless you set `ALIASZERO_SPAM_SPAMHAUS=off`, as the next points say.
- The relay asks rspamd to skip its `hfilter` rules, because it never knows the sending host's name from reverse DNS, and those rules would otherwise add points to every mail. It does this with rspamd's `Settings` request header, so a settings rule of your own in rspamd is not applied to this mail.
- `ALIASZERO_SPAM_SPAMHAUS` is `on` by default. rspamd then asks Spamhaus about the addresses in `Received` lines (the ZEN list) and the domains in the mail (the DBL list) on every mail. If your use doesn't fit Spamhaus's terms, set it to `off`, and the relay asks rspamd to skip its `spamhaus` group, so mail that AliasZero scores sends no question to Spamhaus.
- Leave it on only if your use fits Spamhaus's terms at `https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/`. Its free public lists are for non-commercial use at non-commercial volume, and the questions must come from a DNS resolver on your own network or a public resolver that supports ECS. Spamhaus refuses questions sent through big public resolvers such as `1.1.1.1` or `8.8.8.8`, so run a local resolver such as Unbound and point rspamd at it.
- Spamhaus also gives some non-commercial users a free Data Query Service key, after a sign-up form. The key goes into rspamd's own config with Spamhaus's `rspamd-dqs` files, never into AliasZero. Keep `ALIASZERO_SPAM_SPAMHAUS=on` with those files, because some of their rules sit outside the `spamhaus` group and the setting can't switch them all off.
- When Spamhaus refuses a question, rspamd adds a `BLOCKED` symbol with no score, such as `RBL_SPAMHAUS_BLOCKED_OPENRESOLVER`. The relay then logs one warning, counts `spam-list-refused` in `/metrics`, and the mail is scored without Spamhaus's lists.

## Optional: hold mail that fails DMARC

By default a customer mail whose From domain failed DMARC still reaches you, with `Unverified:` in front of the sender's name. When earlier mail from the same address in that conversation was verified, the unverified one comes as a conversation of its own, marked `Unverified, earlier mail from this address was verified:`, and your answer to it goes only to that address. You can have it held or refused instead:

```
ALIASZERO_DMARC_ACTION=hold
```

`hold` keeps the mail on the server and sends you a short note from the support address. Nothing goes back to the sender. Then:

```
sudo aliaszero held
sudo aliaszero release ID
sudo aliaszero drop ID
```

A released mail is forwarded within a minute, still marked `Unverified:`. If it is refused for good on its way to you, it stays held, and the note you get says so. Held mail is deleted after 30 days. You get at most 20 notes a day.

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
- Each extra domain needs the same mail setup as the main one. In Cloudflare, turn on Email Routing and Subaddressing, and send its support addresses and a `reply@` rule to the same `aliaszero-inbound` Worker. Add a DMARC record, and the DKIM and SPF records from [Sending mail](sending.md). For MTA-STS, run `aliaszero mta-sts --domain second.example`.
- `sudo aliaszero doctor` checks the MX, DMARC, MTA-STS and TLS reporting records of every domain. It also checks that each domain publishes the DKIM key in `ALIASZERO_DKIM_KEY`, has at most one SPF record and that it does not end in `+all`.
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

`sudo aliaszero failures` lists the last 50 sends the mail provider did not take, with the address masked and the provider's answer. They are kept 30 days. A delivery report about one of your replies that your own mail provider did not take shows as `report`, with the conversation it is about, so you still learn that the reply bounced.

For a dashboard, set a token and read `/metrics` in the Prometheus text format:

```
ALIASZERO_METRICS_TOKEN=$(openssl rand -hex 32)
curl -H "Authorization: Bearer $ALIASZERO_METRICS_TOKEN" http://127.0.0.1:8090/metrics
```

It shows counts only: what the relay did in the last 24 hours by kind, held mail and stopped addresses. No address or subject. Without the token `/metrics` doesn't exist.

## Optional: a DNSSEC-validating resolver

Internal encryption and DANE checks trust DNS answers only from a resolver on this machine that checks DNSSEC. Many servers' default resolver doesn't. Unbound does once it's installed:

```bash
sudo apt-get install -y unbound bind9-dnsutils
printf 'server:\n  interface: 127.0.0.1\n  port: 53\n' | sudo tee /etc/unbound/unbound.conf.d/aliaszero.conf
sudo systemctl restart unbound
dig @127.0.0.1 isc.org +dnssec | grep flags
```

The flags line should show `ad`. Then add these two lines to `/etc/aliaszero/env`:

```
ALIASZERO_PIPE_RESOLVER=127.0.0.1:53
ALIASZERO_DANE_RESOLVER=127.0.0.1:53
```

```bash
sudo systemctl restart aliaszero
sudo aliaszero doctor
```

If something else already uses port 53 on 127.0.0.1, use another port such as 5335 in all three places.

## Update

The installer keeps `/etc/aliaszero/env` and the database, and installs the new program and service file. Fetch the release you want, check it out, then run the installer pinned to that commit:

```bash
cd AliasZero
git fetch --force --tags origin
git checkout --detach v2.2.3
sudo ALIASZERO_COMMIT="$(git rev-parse HEAD)" ./deploy/install.sh
sudo aliaszero doctor
```

Use the tag of the release you want, or a full commit id. A checkout that follows `main` can run `git pull --ff-only` in place of the two git commands. If `doctor` says a resolver answers without checking DNSSEC, set up the resolver in "Optional: a DNSSEC-validating resolver" above.

## Roll back

Point the `support@` rule back to "Send to an email" with your inbox. Remove the `reply@` rule, or set the catch-all back to Drop. Mail flows exactly as before. The server can keep running.

## Uninstall

Point the Email Routing rule for `support@` back at your inbox first, so no mail is lost. Then:

```bash
sudo systemctl disable --now aliaszero
sudo rm /etc/systemd/system/aliaszero.service /usr/local/bin/aliaszero
sudo rm -r /etc/aliaszero /var/lib/aliaszero
sudo userdel aliaszero
```

Remove the Caddy block, and delete the Worker in the Cloudflare dashboard.

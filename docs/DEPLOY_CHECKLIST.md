# Deploy checklist: the settings that are yours

These five settings live in your Cloudflare account, your Worker and your VM, so the code can't set them for you. Do them in this order. Each step says the safe default, how to check it worked and how to undo it.

Facts about Cloudflare and Caddy were read on their own docs pages on 2026-11-30. The pages are listed at the end.

## 1. Pin the commit you deploy

**Safe default:** always build one exact commit, never "whatever the branch has now".

Pick the commit on `main` you want, then build exactly that one:

```
git clone https://github.com/AlveeeRahman/AliasZero.git /opt/src/aliaszero
git -C /opt/src/aliaszero checkout --detach <full commit id>
cd /opt/src/aliaszero && sudo ALIASZERO_COMMIT=<full commit id> ./deploy/install.sh --domain ... --alias ... --owners ...
```

**Check:** the installer prints `building commit <id>` and stops if the checkout is at another commit or has local changes. It ends by running `aliaszero doctor`, and stops the service if the doctor shows a `FAIL` line. `WARN` lines about DNS don't stop mail.

**Undo:** check out the commit you ran before and run the installer again. The database and `/etc/aliaszero/env` are kept between runs.

## 2. Put the Cloudflare-only rule where Caddy runs it first

**Safe default:** the address check sits inside the same `handle` block as the proxy.

Caddy sorts directives in a fixed order, and `handle` comes before `abort`, `error` and `respond`. So if your `cloudflare_only` snippet is a top-level `abort` or `respond` with a matcher, a request to `/aliaszero/inbound` can be proxied before that check ever runs. Put the check inside the block. `deploy/Caddyfile.snippet` already has it this way, and `deploy/install.sh` prints it with the current ranges:

```
@aliaszero path /aliaszero/inbound
handle @aliaszero {
	@not_cloudflare not remote_ip <Cloudflare ranges from https://www.cloudflare.com/ips-v4/ and https://www.cloudflare.com/ips-v6/>
	route {
		abort @not_cloudflare
		rewrite * /inbound
		reverse_proxy 127.0.0.1:8090
	}
}
```

If your Caddyfile already has a `cloudflare_only` snippet, use the same address list. `route { }` keeps the three lines in the order written, so the check always runs before the proxy.

**Check:** `caddy validate --config /etc/caddy/Caddyfile`, then reload. From any machine that isn't Cloudflare, `curl -i --resolve <your domain>:443:<your VM's own IP> https://<your domain>/aliaszero/inbound` should get no answer. Through Cloudflare, the Worker's test mail should still arrive.

**Undo:** restore the Caddyfile backup and reload.

## 3. SSL/TLS mode: Full (strict)

**Safe default:** Full (strict).

Full (strict) makes Cloudflare refuse your origin unless its certificate is unexpired, issued by a public CA or by Cloudflare's Origin CA, and names the hostname. Caddy's own certificate for your domain normally meets that.

1. In the zone, open SSL/TLS > Overview and pick **Full (strict)**.
2. Load the site and send a test mail to the test address from SETUP.md.

**Check:** the site loads and the test mail arrives. A 526 error means Cloudflare refused the origin certificate.

**Undo:** set the mode back to Full while you fix the certificate. Never use Flexible, because the signed post would then travel unencrypted between Cloudflare and your VM.

## 4. Authenticated Origin Pulls (optional, after step 3 works)

**Safe default:** zone-level, with your own certificate. Cloudflare's page says global AOP uses "a Cloudflare-provided certificate shared across all accounts", so any Cloudflare customer's traffic could pass it. Zone-level uses a certificate only your zone presents. It needs Full or higher, so do step 3 first.

1. Make a CA and a leaf certificate with OpenSSL, as Cloudflare's zone-level page shows.
2. Upload the **leaf** certificate and its key in SSL/TLS > Origin Server > Authenticated Origin Pulls > Zone-level. A root CA upload fails.
3. Copy the CA certificate (not its key) to the VM, for example `/etc/caddy/aop-ca.pem`.
4. Tell Caddy to check the certificate when one is given, without requiring it yet. In the site's `tls` block:
   ```
   client_auth {
   	mode verify_if_given
   	trust_pool file /etc/caddy/aop-ca.pem
   }
   ```
   Reload Caddy.
5. Turn the zone-level toggle **On** in Cloudflare.
6. Once the site and a test mail still work, change the mode to `require_and_verify` and reload. That is Cloudflare's step 5, "enforce the authentication".

**Check:** after step 6, the curl from step 2 is refused at the TLS handshake, and the site and test mail still work.

**Undo:** set the mode back to `verify_if_given` (or remove `client_auth`) and reload first, then turn the toggle off. In that order, nothing is refused while you change it. Cloudflare sends expiry alerts 30 and 14 days before the certificate runs out.

## 5. The Worker's ALIASES and fallback

**Safe default:** `ALIASES` set to your support addresses, and `ALIASZERO_FALLBACK = "retry"`.

- **ALIASES.** With it set, only mail to those addresses can ever skip the relay and go to `FALLBACK_TO`. Leave it empty only if no catch-all rule routes other addresses to the Worker. For example: `ALIASES = "support@example.com"`.
- **ALIASZERO_FALLBACK.** `retry` (the default, and what `forward` now means) tells the sender's server to try again later when the relay is down or busy, so mail arrives late through the relay instead of raw in your inbox. `off` refuses the mail with a permanent error. `forward-unsafe` keeps the old raw forward to your private inbox with an `X-AliasZero-Fallback` header. Don't reply to such a copy, because the reply would come from your private address. Owner replies are never forwarded in any mode. Only the relay's own refusals (413 and 422) bounce for good. Any other 4xx, which could come from Caddy or a proxy, a 5xx, or no answer within `ALIASZERO_TIMEOUT_MS` (90 seconds by default) is handled by this setting.

Set both in Worker > Settings > Variables and Secrets, or in `wrangler.toml` and `npx wrangler@4.171.0 deploy`.

**Check:** send a test mail to the test address while the relay runs, then once with the service stopped (`sudo systemctl stop aliaszero`). With `retry` the second copy waits at the sender and arrives through the relay once you start the service again. With `forward-unsafe` it arrives with the fallback header, and with `off` it bounces. Start the service again.

**Undo:** change the variable back and deploy.

## After all five

Run `sudo -u aliaszero aliaszero doctor` once more. It checks the settings file, the database and key, and warns on MX, DMARC (p=reject), MTA-STS and TLS-RPT.

## Pages read

- Zone-level AOP: https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/set-up/zone-level/
- Full (strict): https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/full-strict/
- Caddy directive order: https://caddyserver.com/docs/caddyfile/directives
- Caddy tls and client_auth: https://caddyserver.com/docs/caddyfile/directives/tls

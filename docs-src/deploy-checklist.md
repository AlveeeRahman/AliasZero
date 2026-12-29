# Deploy checklist

These five settings live in your Cloudflare account, your Worker and your server, so the code can't set them for you. Do them in this order. Each step gives the safe default, how to check it worked and how to undo it.

The facts about Cloudflare and Caddy here come from their own documentation pages, read on 30 November 2026. The pages are listed at the end.

## 1. Pin the commit you deploy

Safe default: always build one exact commit, never whatever the branch holds right now.

Pick the commit on `main` you want, then build exactly that one:

```bash
git clone https://github.com/AlveeeRahman/AliasZero.git aliaszero-src
git -C aliaszero-src checkout --detach <full commit id>
cd aliaszero-src && sudo ALIASZERO_COMMIT=<full commit id> ./deploy/install.sh \
  --domain example.com \
  --alias "Example Support <support@example.com>" \
  --alias "Founder <founder@example.com>" \
  --owners "you@example.net" \
  --inbox "founder@example.com=you@example.org"
```

Give `--alias` once for each support address and `--inbox` once for each address with a mailbox of its own.

Check: the installer prints `building commit <id>`. It stops if the checkout is at another commit or has local changes. It ends by running the doctor, and stops the service on a `FAIL` line. `WARN` lines about DNS don't stop mail.

Undo: check out the commit you ran before and run the installer again. It keeps the database and `/etc/aliaszero/env` between runs.

## 2. Put the Cloudflare-only check where Caddy runs it first

Safe default: the address check sits inside the same `handle` block as the proxy.

Caddy sorts directives in a fixed order, and `handle` comes before `abort`, `error` and `respond`. So if your Cloudflare-only rule is a top-level `abort` or `respond` with a matcher, a request to `/aliaszero/inbound` can reach the proxy before the check runs. Put the check inside the block. The block the installer prints already does this:

```text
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

`route` keeps its three lines in the order written, so the check always runs before the proxy. If your Caddyfile already has a list of Cloudflare addresses, use the same list.

Check: run `sudo caddy validate --config /etc/caddy/Caddyfile`, then reload Caddy. From any machine that isn't Cloudflare, this should get no answer. Put your server's own IP address in place of `SERVER_IP`:

```bash
curl -i --resolve example.com:443:SERVER_IP https://example.com/aliaszero/inbound
```

Through Cloudflare, a test mail should still arrive.

Undo: restore your Caddyfile backup and reload.

## 3. SSL/TLS mode: Full (strict)

Safe default: Full (strict).

In this mode Cloudflare refuses your server unless its certificate is unexpired, names the hostname and comes from a public certificate authority or Cloudflare's Origin CA. Caddy's own certificate for your domain normally meets that.

1. In the zone, open SSL/TLS, then Overview, and pick Full (strict).
2. Load your site and send a test mail to the test address from [step 5 of the setup guide](setup.md#5-test-with-an-address-that-isnt-live).

Check: the site loads and the test mail arrives. A 526 error means Cloudflare refused your server's certificate.

Undo: set the mode back to Full while you fix the certificate. Never use Flexible, because the signed post would then travel unencrypted between Cloudflare and your server.

## 4. Authenticated Origin Pulls (optional, after step 3 works)

Safe default: zone-level, with your own certificate.

Cloudflare's page says global Authenticated Origin Pulls uses "a Cloudflare-provided certificate shared across all accounts", so traffic from any Cloudflare customer could pass it. The zone-level kind uses a certificate that only your zone presents. It needs Full or higher, so do step 3 first.

1. Make a certificate authority and a leaf certificate with OpenSSL, as Cloudflare's zone-level page shows.
2. Upload the leaf certificate and its key under SSL/TLS, Origin Server, Authenticated Origin Pulls, Zone-level. Uploading the root certificate fails.
3. Copy the certificate authority's certificate, without its key, to your server, for example to `/etc/caddy/aop-ca.pem`.
4. Tell Caddy to check the certificate when one is given, without requiring it yet. In the site's `tls` block:

   ```text
   client_auth {
   	mode verify_if_given
   	trust_pool file /etc/caddy/aop-ca.pem
   }
   ```

   Then reload Caddy.
5. Turn the zone-level switch on in Cloudflare.
6. Once the site and a test mail still work, change the mode to `require_and_verify` and reload. Cloudflare's page calls this step "enforce the authentication".

Check: after step 6, the `curl` from section 2 is refused during the TLS handshake, and the site and the test mail still work.

Undo: set the mode back to `verify_if_given`, or remove `client_auth`, and reload. Then turn the switch off. In that order nothing is refused while you change it. Cloudflare sends expiry alerts 30 and 14 days before the certificate runs out.

## 5. The Worker's ALIASES and fallback

Safe default: `ALIASES` set to your support addresses, and `ALIASZERO_FALLBACK` set to `retry`.

- `ALIASES`: with it set, only mail to those addresses can ever skip the relay and go to `FALLBACK_TO`. Leave it empty only if no catch-all rule sends other addresses to the Worker. For example, `ALIASES = "support@example.com"`.
- `ALIASZERO_FALLBACK`: `retry` is the default, and the old value `forward` now means the same. It tells the sender's server to try again later when the relay is down or busy, so the mail arrives late through the relay, not raw in your inbox. `off` refuses the mail with a permanent error, so a mail sent while the server is down, restarting or busy bounces back to its sender instead of waiting. `forward-unsafe` sends a raw copy to your private inbox with an `X-AliasZero-Fallback` header. Don't reply to such a copy, because the reply would come from your private address.

Owner replies are never forwarded in any mode. Only the relay's own refusals, 413 and 422, bounce for good. Any other answer is handled by this setting. That covers any other 4xx, which could come from Caddy or a proxy, a 5xx, and no answer within `ALIASZERO_TIMEOUT_MS` (90 seconds by default).

Set both under the Worker's Settings, Variables and Secrets. Or set them in `wrangler.toml` and run `npx wrangler@4.171.0 deploy`.

Check: send a test mail while the relay runs. Then stop the service with `sudo systemctl stop aliaszero` and send another. With `retry`, the second mail waits at the sender and arrives through the relay once you start the service again. With `forward-unsafe` it arrives with the fallback header, as long as `FALLBACK_TO` is set and the test address is in `ALIASES` or `ALIASES` is empty. Otherwise it waits at the sender. With `off` it bounces. Start the service again when you're done:

```bash
sudo systemctl start aliaszero
```

Undo: change the variable back and deploy the Worker.

## After all five

Run the doctor once more:

```bash
sudo aliaszero doctor
```

It checks the settings file, the database and its key, and warns about MX, DMARC, MTA-STS and TLS-RPT.

## Pages read

- [Zone-level Authenticated Origin Pulls](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/set-up/zone-level/)
- [Full (strict)](https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/full-strict/)
- [Caddy directive order](https://caddyserver.com/docs/caddyfile/directives)
- [Caddy tls and client_auth](https://caddyserver.com/docs/caddyfile/directives/tls)

# Set up on any host and sending service

This page takes you from a new server to a tested reply, whatever host the server runs on and whichever sending service you use. Work through the steps in order. Each one gives the command, what a pass looks like, and what a failure looks like with its fix.

[Get started](get-started.md) and the [full setup guide](setup.md) cover the parts that don't depend on the host: the installer, Caddy, the Email Worker and Email Routing. This page covers the choices that do. The examples use `support@example.com` as the support address, `you@mail.example` as your own mailbox, SendGrid as the sending service and `example.com` as the site that serves AliasZero. Put in your own.

Keep every password and key in `/etc/aliaszero/env` and nowhere else. Don't put one on a command line, because the shell keeps a history of what you typed.

## 1. Check which ports the host lets out

Many hosts block outgoing mail ports. Find out which ones yours lets out before you pick a way to send. Run this on the server AliasZero will run on. Put your service's own SMTP host in `HOST`, and in `PORTS` the ports its page lists:

```bash
HOST=smtp.sendgrid.net
PORTS="465 587 2525"
for p in $PORTS; do
  timeout 5 bash -c "exec 3<>/dev/tcp/$HOST/$p" 2>/dev/null && echo "$p open" || echo "$p blocked"
done
```

Each line connects to the port and sends nothing. The SMTP host and ports of every service AliasZero knows are in [Sending mail](sending.md#other-sending-services).

Then check port 25 to a receiving mail server, for sending mail yourself:

```bash
timeout 10 bash -c 'exec 3<>/dev/tcp/gmail-smtp-in.l.google.com/25 && head -c 3 <&3' && echo " port 25 is open" || echo "port 25 is blocked"
```

**Pass.** A port that answers prints `open`. For port 25 to Gmail you see `220 port 25 is open`.

**Failure.** `blocked` means the connection didn't get through within the time allowed. Test only against a host that listens on that port. A host that doesn't listen on a port looks the same as a blocked port, so that test proves nothing. Postmark, for example, lists only ports 25, 2525 and 587, so test those and not 465. When a port your service lists is blocked, read your host's page on outgoing mail. [Hosts that block port 25](sending.md#hosts-that-block-port-25) lists what the large hosts say and links to each page.

## 2. Pick a way to send

Go by what step 1 printed:

| Result | Way to send |
| --- | --- |
| Port 25 to Gmail is open | **Own server**: AliasZero delivers mail itself. An SMTP relay works here too. |
| Port 25 is blocked, and 465, 587 or 2525 to your service is open | **SMTP relay** through that service, on the port that is open. |
| Every port is blocked | **Exit server**: own delivery through a small VPS on another host that allows port 25, over WireGuard. Or ask your host to lift the block. |

[Sending mail](sending.md) compares the three, with who sees your mail in each. For own server or exit server, follow its steps 1 to 5 and then go on to step 4 here.

**Pass.** You have one row that fits.

**Failure.** No port is open and you can't rent a second server. Ask your host's support which ports they will open for you, then run step 1 again.

## 3. Pick the sending service and set it up

Follow your service's section in [Sending mail](sending.md#smtp-relay-the-default). It names the DNS records to publish, the host, the port, the user name and what the password is: [Amazon SES](sending.md#amazon-ses), [Postmark](sending.md#postmark), [Mailgun](sending.md#mailgun), [SendGrid](sending.md#sendgrid), [Brevo](sending.md#brevo), [Zoho ZeptoMail](sending.md#zoho-zeptomail), [Mailtrap](sending.md#mailtrap), [SMTP2GO](sending.md#smtp2go) and [Resend](sending.md#smtp-relay-the-default).

On a new install, give the installer the service's host, port and user name. It asks for the password in the terminal without showing it:

```bash
sudo ./deploy/install.sh --domain example.com \
  --alias "Example Support <support@example.com>" \
  --owners "you@mail.example" \
  --smtp-host smtp.sendgrid.net --smtp-port 2525 --smtp-user apikey
```

`--smtp-port` takes the port your service names, such as 2525. Give `--smtp-user` only when the user name is not a secret. With Postmark it is the Server API Token, so leave the option out and put both values in the settings file after the install, as below.

On an install you already have, edit the settings as root and restart:

```bash
sudo nano /etc/aliaszero/env
# ALIASZERO_SMTP_HOST=smtp.sendgrid.net
# ALIASZERO_SMTP_PORT=2525
# ALIASZERO_SMTP_USERNAME=apikey
# ALIASZERO_SMTP_PASSWORD=<the API key>
sudo systemctl restart aliaszero
```

**Pass.** The installer prints `wrote /etc/aliaszero/env`, or the restart gives no error.

**Failure.** The installer stops with `--smtp-port must be a port number such as 465, 587 or 2525`: give the number alone. It stops with `set ALIASZERO_SMTP_PASSWORD, or run in a terminal to type it`: run it in a terminal, so it can ask you for the password. On a second run the installer keeps the settings file as it is, so change the relay settings in the file instead.

## 4. Run the doctor

```bash
sudo aliaszero doctor
```

The doctor prints one line per check. A `FAIL` line means the service should not run until you fix it, and the command exits with status 1. A `WARN` line never stops mail but says what to fix. A `note` line names something the doctor can't check for you, such as DKIM records whose names the service picks, and says where to look in the service's dashboard. [Command line](command-line.md#doctor) lists every check.

For a script, `sudo aliaszero doctor --json` prints the same checks as JSON Lines, and the exit status is the same.

**Pass.** The last line is `No blocking problems. WARN lines do not stop mail.`, and a line that starts with `ok` or `WARN` names `SMTP relay smtp.sendgrid.net` and the TLS it agreed. `WARN` there only means the relay agreed on no post-quantum key exchange.

**Failure.** Fix each `FAIL` line, then run the doctor again. The lines you are most likely to see at this step, and their fixes:

- `WARN could not check TLS to the SMTP relay ...`: the doctor still passes, but the relay can't be reached. The port is blocked or the host or port is wrong. Run step 1 again with the values from the settings file.
- `no DKIM key for ... at ...` or `no SPF record at ...`: publish the record your service's dashboard shows, then wait for DNS and run the doctor again.
- `cannot tell where ... keeps the DKIM key`: AliasZero doesn't know this host. Mail still goes out over TLS. Check in the service's dashboard that your domain shows as verified.
- DMARC, MTA-STS and TLS-RPT warnings are expected on a new install. Tighten them after the first week, as [step 7 of the setup guide](setup.md#7-tighten-dmarc-and-transport) says.

The doctor checks TLS to the relay but doesn't sign in, so a wrong password shows up only in step 6.

## 5. Delivery events (optional)

Postmark, Mailgun, SendGrid and Resend report a bounce that comes after they took a mail to a webhook, a web address they post each event to. AliasZero can take those events, so a customer's address that bounced for good or complained gets no more replies, and you get a short note about it. It is off by default. Skip this step for Amazon SES, which mails bounces back, and for services AliasZero takes no events from.

1. Pick the service and find its signing key. `ALIASZERO_EVENTS_SERVICE` is `resend`, `postmark`, `mailgun` or `sendgrid`. `ALIASZERO_EVENTS_SIGNING_KEY` is the key the service signs its events with:

   | Service | `ALIASZERO_EVENTS_SIGNING_KEY` |
   | --- | --- |
   | `resend` | The webhook's signing secret, which starts with `whsec_`. |
   | `postmark` | Empty. Postmark signs nothing, so the password is the only check. |
   | `mailgun` | The HTTP webhook signing key from Mailgun's API security settings. Not the API key. |
   | `sendgrid` | The verification key the Event Webhook shows once you turn on signature verification. |

   Then make a password of at least 32 random characters and add the settings. Don't restart the service until all of them are in, because the doctor fails while only some are set. The first command writes the password straight into the settings file without showing it:

   ```bash
   sudo sh -c 'printf "ALIASZERO_EVENTS_PASSWORD=%s\n" "$(openssl rand -hex 32)" >> /etc/aliaszero/env'
   sudo nano /etc/aliaszero/env
   # ALIASZERO_EVENTS_SERVICE=sendgrid
   # ALIASZERO_EVENTS_SIGNING_KEY=<the verification key SendGrid shows>
   # ALIASZERO_TRUSTED_PROXIES=127.0.0.1
   sudo aliaszero doctor
   sudo aliaszero check | grep 'delivery events'
   ```

   `ALIASZERO_TRUSTED_PROXIES=127.0.0.1` is for Caddy on the same host, as in the next step: it lets the limit on failed requests see each sender's address and not Caddy's. The doctor warns when events are on without it. `check` should print `provider delivery events: POST /events/sendgrid with Basic auth`.

2. Add this block to your site in the Caddyfile, next to the `/aliaszero/inbound` block and above any catch-all `handle`. The sending service's servers are not Cloudflare's, so this block has no Cloudflare address check. AliasZero checks the password and the signature itself.

   ```text
   @aliaszero_events path /aliaszero/events/*
   handle @aliaszero_events {
   	uri strip_prefix /aliaszero
   	reverse_proxy 127.0.0.1:8090
   }
   ```

   Then reload Caddy and restart AliasZero:

   ```bash
   sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy
   sudo systemctl restart aliaszero
   ```

3. In the service's dashboard, add a webhook with this address, using the service's name at the end:

   ```text
   https://aliaszero:PASSWORD@example.com/aliaszero/events/sendgrid
   ```

   The user name is always `aliaszero`. Read the password on the server with `sudo sed -n 's/^ALIASZERO_EVENTS_PASSWORD=//p' /etc/aliaszero/env` and paste it into the dashboard only. A password from `openssl rand -hex 32` has only letters and digits, so it needs no escaping in the address. Have the webhook send the events your service's section in [Sending mail](sending.md#other-sending-services) names: bounces, spam complaints and suppressions.

**Pass.** This answers `401` with `bad credentials`, which shows the route reaches AliasZero:

```bash
curl -s -X POST https://example.com/aliaszero/events/sendgrid
```

The service's own test button, where it has one, should then get `200`.

**Failure.** The doctor prints a `FAIL settings:` line about `ALIASZERO_EVENTS_*`: it says which setting is wrong, such as a password shorter than 32 characters or a signing key in the wrong form, and the service won't start until you fix it. `404 page not found` means the endpoint is off: `ALIASZERO_EVENTS_SERVICE` is empty, or the service wasn't restarted after the change. A page from your site means the Caddy block is missing or sits below a catch-all. The service's test gets `404` with `not found`: the address names another service than `ALIASZERO_EVENTS_SERVICE`. The service's test gets `401` with `bad signature`: the signing key is wrong. `401` with `stale request`: the server's clock is off. [HTTP API](http-api.md#delivery-events) lists the answers.

## 6. Test a reply

Use a test mailbox you control that is not one of your owner mailboxes, here `test@mail2.example`. Never send test mail to a real customer.

1. From your own mailbox, write a new mail to your support address, with the test address and a colon in front of the Subject:

   ```text
   To:      support@example.com
   Subject: test@mail2.example: AliasZero test
   ```

   From Outlook, first answer the [confirmation note](concepts.md#outlook-and-start-addresses) AliasZero sends you, because the mail waits for it.

2. The test mailbox gets the mail from `support@example.com` with the Subject `AliasZero test`. Reply to it from the test mailbox.
3. The reply reaches your own mailbox through the support address. Press Reply and send.
4. The test mailbox gets your answer from `support@example.com`, in the same thread.

Then read the log:

```bash
sudo journalctl -u aliaszero -n 50 --no-pager
```

**Pass.** The log shows `subject start` for step 1, `forwarded` for step 2 and `replied` for step 3. In the test mailbox, the original of your answer shows `dkim=pass` and `dmarc=pass` for your domain, and no header names your own address. Its Message-ID ends in `@example.com`, so the service kept AliasZero's id and the thread holds. Amazon SES always puts its own Message-ID on a mail, so there an id on SES's domain is expected.

**Failure.**

- The log shows `the sending service refused the relay`: the user name or password is wrong, or the service doesn't let this account send yet. Copy them again from the service's dashboard into `/etc/aliaszero/env` and restart. The mail waits and is sent again on its own.
- The test mailbox gets nothing and the log shows no `subject start`: the mail didn't come from an owner mailbox, or the Subject has no address and colon in front. Check `ALIASZERO_OWNERS`.
- `dkim=fail` or `dmarc=fail` in the original: the service's DKIM record is missing or not verified for your domain. Run step 4 again.
- The answer arrives outside the thread, or its Message-ID ends in the service's own domain and the service is not Amazon SES: the service replaced the Message-ID. Please report it in a [GitHub issue](https://github.com/AlveeeRahman/AliasZero/issues) with the service and port.
- [Troubleshooting](troubleshooting.md) says what each bounce means.

When the test passes, point your real `support@` rule at the Worker, as in [step 6 of the setup guide](setup.md#6-switch-the-support-addresses).

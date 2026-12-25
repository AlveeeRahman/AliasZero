# Notes for AI agents

These rules are for an agent that drafts or sends mail for someone who runs AliasZero, and for an agent that changes this repository. The addresses are placeholders: `support@example.com` is the support address and `you@mail.example` is the owner's own mailbox.

## Sending mail for the owner

The owner's own address must never reach a customer. Every answer leaves from the support address, through AliasZero.

1. **Never send from the owner's address to a customer.** That includes a reply in a thread the customer started at the owner's address. AliasZero can't see that mail, so it can't hide the address.
2. **Mail that came through `support@`:** reply to it as it is. Its To is a `reply+<token>@example.com` address. Don't change To, don't add Cc, and don't copy the customer's own address in.
3. **Mail that came to the owner's address directly, or a first mail:** send it from the owner's mailbox To the support address with the customer's address and a colon at the front of the Subject (`jane@customer.example: Your subject`), or To the customer's start address. Nothing else goes in To, and the customer never goes in To or Cc. The clients build the Subject with `SubjectStart` in Go, `subjectStart` in TypeScript and `subject_start` in Python.
4. **Build a start address** from the customer's address: lowercase it, keep the part before `@`, add `=`, add the domain, put `reply+new.` in front and `@` plus the support domain after. `Jane.Doe@Customer.example` on `example.com` gives `reply+new.jane.doe=customer.example@example.com`. The clients have a helper: `StartAddress` in Go, `startAddress` in TypeScript and `start_address` in Python.
5. **Check every draft before it goes.** To must be a `reply+` address or a support address on the support domain, and Cc and Bcc must be empty. If To is the customer's own address, stop and fix it.
6. **Check after sending.** The server log should say `replied` for a reply, `started` for a start address or `subject start` for a Subject start. If the owner can read the customer's copy, its From must be the support address. A bounce with "this address only accepts replies from the mailbox owner" means the mail did not come from an owner mailbox.
7. **Don't use these routes for mass mail.** A start address counts toward the daily send limit and is for answering people one by one.

## Setting AliasZero up

These steps are for an agent that sets AliasZero up on a server for the owner. They follow [Set up on any host and sending service](docs-src/setup-any-host.md), and each one ends in a check whose output decides whether you go on. Stop at the first failed check, tell the owner which check failed and what it printed, and fix only what that check names.

Stop rules, for every step:

- Keep secrets in `/etc/aliaszero/env` only: the SMTP password, `ALIASZERO_SECRET` and `ALIASZERO_EVENTS_PASSWORD`. Never paste one into the chat, a file in the repository or a command line, because the shell history and the logs keep command lines. Where a step needs one typed, the owner types it at the installer's prompt or in an editor.
- Change no DNS record that the doctor or the sending service's dashboard didn't ask for. Publish only the records the owner's service shows for their domain.
- Don't turn on the events endpoint without a password of at least 32 random characters, made on the server as in step 5.
- Never send test mail to a real customer. Use a test mailbox the owner controls that is not in `ALIASZERO_OWNERS`.

1. **Check the ports.** Put the service's SMTP host and the ports its page lists in the loop:

   ```bash
   HOST=smtp.sendgrid.net
   for p in 465 587 2525; do timeout 5 bash -c "exec 3<>/dev/tcp/$HOST/$p" 2>/dev/null && echo "$p open" || echo "$p blocked"; done
   timeout 10 bash -c 'exec 3<>/dev/tcp/gmail-smtp-in.l.google.com/25 && head -c 3 <&3' && echo " port 25 is open" || echo "port 25 is blocked"
   ```

   Pass: at least one line says `open`. Test only ports the service lists, because a port the host doesn't listen on also says `blocked`.

2. **Pick the way to send.** Port 25 open: own server or SMTP relay. Port 25 blocked and a service port open: SMTP relay on that port. Everything blocked: exit server on another host, which the owner rents. Pass: one way fits. If none fits, stop and tell the owner.

3. **Set the relay.** On a new install the owner runs the installer in a terminal and types the password at its prompt:

   ```bash
   sudo ./deploy/install.sh --domain example.com --alias "Example Support <support@example.com>" --owners "you@mail.example" --smtp-host smtp.sendgrid.net --smtp-port 2525 --smtp-user apikey
   ```

   On an install that exists, set `ALIASZERO_SMTP_HOST`, `ALIASZERO_SMTP_PORT` and `ALIASZERO_SMTP_USERNAME` in `/etc/aliaszero/env` from the service's section in [Sending mail](docs-src/sending.md), and have the owner put the password in with `sudo nano /etc/aliaszero/env`. Then check without printing the password:

   ```bash
   sudo grep -c '^ALIASZERO_SMTP_PASSWORD=.' /etc/aliaszero/env
   sudo stat -c '%a %U:%G' /etc/aliaszero/env
   ```

   Pass: `1`, then `640 root:aliaszero`.

4. **Run the doctor.**

   ```bash
   sudo aliaszero doctor --json > doctor.jsonl; echo "exit $?"
   tail -n 1 doctor.jsonl
   grep -E '"level":"(fail|warn|note)"' doctor.jsonl
   ```

   The doctor prints JSON Lines: one `{"level","message"}` object per check, where level is `ok`, `note`, `warn` or `fail` in lower case, and a last line `{"result":"pass"}` or `{"result":"fail"}`. It exits with status 0 when no check failed and 1 when one did. Pass: `exit 0`, `{"result":"pass"}`, and no line that contains `could not check TLS to the SMTP relay`. That line is a `warn`, so the doctor still passes, but it means the relay can't be reached: go back to step 1. Fix every `fail` line and run it again. Tell the owner each `warn` and `note` line, because a `note` names something only the service's dashboard shows, such as DKIM records with names the service picks.

5. **Turn on delivery events (optional).** Only for `resend`, `postmark`, `mailgun` or `sendgrid`, and only when the owner asks for it. Don't restart the service until the service name, the password and the signing key are all in the settings file, because the doctor fails while only some of them are set. Make the password on the server, so it is never shown:

   ```bash
   sudo sh -c 'printf "ALIASZERO_EVENTS_PASSWORD=%s\n" "$(openssl rand -hex 32)" >> /etc/aliaszero/env'
   sudo awk -F= '/^ALIASZERO_EVENTS_PASSWORD=/{print length($2)}' /etc/aliaszero/env
   ```

   Pass: `64`. Then set `ALIASZERO_EVENTS_SERVICE`, have the owner put the service's signing key in `ALIASZERO_EVENTS_SIGNING_KEY` (empty for Postmark), set `ALIASZERO_TRUSTED_PROXIES=127.0.0.1` when Caddy runs on the same host, add the Caddy block from the setup page, reload Caddy, run step 4 again and restart the service. Check:

   ```bash
   sudo aliaszero check | grep 'delivery events'
   curl -s -X POST https://example.com/aliaszero/events/sendgrid
   ```

   Pass: `provider delivery events: POST /events/sendgrid with Basic auth`, then `{"error":"bad credentials"}`. The owner adds the webhook address `https://aliaszero:PASSWORD@example.com/aliaszero/events/sendgrid` in the service's dashboard and reads the password on the server for that.

6. **Test a reply.** The owner writes from their own mailbox To `support@example.com` with the Subject `test@mail2.example: AliasZero test`, where `test@mail2.example` is their test mailbox. The test mailbox replies, and the owner answers that forward. Follow "Sending mail for the owner" above for each mail. Then check:

   ```bash
   sudo journalctl -u aliaszero -n 50 --no-pager | grep -E 'subject start|forwarded|replied|refused'
   ```

   Pass: `subject start`, `forwarded` and `replied`, in that order, and no `the sending service refused the relay`. If that line shows, the SMTP user name or password is wrong: ask the owner to copy them again into `/etc/aliaszero/env`, then restart and test again.

## Changing this repository

- Read [docs/REPLY-ROUTING.md](docs/REPLY-ROUTING.md) before touching the relay, the Worker or a client. It says which paths could leak the owner's address and how each one is closed.
- A change must keep these true: a forward's From and Reply-To are both the `reply+` address, a start address goes through the same owner checks as a reply, and the Worker never forwards raw mail unless `ALIASZERO_FALLBACK=forward-unsafe` is set.
- A change to the start address format or the Subject start format goes into the relay and all three clients, with the shared test vectors.
- Run `scripts/ci.sh` before you push. Use placeholder addresses in code, tests and docs, never real ones.

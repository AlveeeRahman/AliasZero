# Command line

AliasZero has no web dashboard on purpose. A dashboard would be one more login on the internet, next to every customer's mail. You run everything below over SSH.

| Command | What it does |
| --- | --- |
| `aliaszero init --domain D --alias A [--alias A2 ...] --owners O [--inbox A2=M ...]` | Prints a starting settings file with a fresh secret. |
| `aliaszero doctor [--json]` | Checks settings, file permissions, the database key, the database and your DNS records. `--json` prints the result for a script. |
| `aliaszero check` | Shows what the settings will do. |
| `aliaszero mta-sts [--mode testing\|enforce]` | Prints the MTA-STS and TLS reporting records and the policy file for your domain. |
| `aliaszero dmarc FILE-OR-FOLDER ...` | Reads the DMARC reports in these files, says in plain words who sent mail in your name, and when a stricter rule is safe. |
| `aliaszero dkim-key FILE` | Makes the DKIM key for direct delivery and prints its DNS record. |
| `aliaszero threads` | Lists conversations, with customer addresses masked. |
| `aliaszero revoke ID` | Closes a conversation, so its reply address stops working. |
| `aliaszero reopen ID` | Opens a closed conversation again. |
| `aliaszero revoke-customer ADDRESS` | Closes every open conversation with one customer. |
| `aliaszero suppressed` | Lists customer addresses that bounced or complained, which get no more replies. |
| `aliaszero unsuppress ADDRESS` | Allows replies and starts to one of them again. |
| `aliaszero held` | Lists mail held because the sender's domain failed DMARC. |
| `aliaszero release ID` | Forwards a held mail. The service sends it within a minute. |
| `aliaszero drop ID` | Deletes a held mail. |
| `aliaszero failures` | Lists the last sends the mail provider did not take. A bounce that comes back later reaches you as a note. |
| `aliaszero queue` | Lists outgoing mail waiting for another try. `aliaszero queue retry ID` tries one again at once, and `aliaszero queue drop ID` removes one, and it is not sent. |
| `aliaszero domains [add\|remove DOMAIN]` | Lists, adds or removes your mail domains without a restart. |
| `aliaszero addresses` | Lists the support addresses and whether each is on, paused or disabled. `addresses add "Name <ADDRESS>" [--owners a@x,b@y]` and `addresses remove ADDRESS` change them without a restart. |
| `aliaszero pause ADDRESS` | Holds new mail to a support address for you to release or drop. |
| `aliaszero disable ADDRESS` | Refuses new mail to a support address. The sender gets a bounce. |
| `aliaszero enable ADDRESS` | Forwards mail to the address again. |
| `aliaszero block SENDER` | Drops mail from an address, or from a whole domain written as `@domain`. |
| `aliaszero unblock SENDER` | Lifts a block. |
| `aliaszero blocks` | Lists blocked senders. |
| `aliaszero wkd ADDRESS` | Shows the PGP key an address publishes through WKD, if any. Goes with the PGP code that version 2 dropped. |
| `aliaszero relay-key [ADDRESS]` | Prints the relay key for a support or reply address. Version 2 dropped the relay key, and it stays off by default. |
| `aliaszero pipe setup \| rotate \| check DOMAIN` | Internal encryption between AliasZero servers: makes the keys, prints the settings and DNS records, and tests a domain. |
| `aliaszero line keygen FILE \| pin FILE \| status` | AliasZero Line keys and fallback counts. |
| `aliaszero key ...` | Makes, moves, rotates and recovers the database key. See [Keys, backups and recovery](https://github.com/AlveeeRahman/AliasZero/blob/main/docs/RECOVERY.md). |
| `aliaszero safe ...` | Lists, opens, sends again or deletes the sealed copies of mail that could not be delivered, with `ALIASZERO_SAFE_COPY` on. `aliaszero safe secret` makes the secret for the endpoint. See [Safe copy](safe-copy.md). |
| `aliaszero backup` | Makes a signed, sealed backup now. |
| `aliaszero restore` | Opens a backup with your offline recovery key. |
| `aliaszero release-key-new --out FILE` | Makes a release signing key (ML-DSA-87). |
| `aliaszero release-sign --key FILE SHA256SUMS` | Signs a release's `SHA256SUMS` and writes `SHA256SUMS.sig`. |
| `aliaszero verify-release --pub FILE SHA256SUMS` | Checks a release's `SHA256SUMS.sig`. |
| `aliaszero mailhost customer NAME` | Optional mail hosting. Makes a customer and prints the link to their panel, or gives an existing customer a new link. See [Mail hosting with Stalwart](mail-hosting.md). |
| `aliaszero mailhost customers` | Lists the mail hosting customers, their domains and what each may make. |
| `aliaszero mailhost ping` | Checks that AliasZero can reach the Stalwart server. |
| `aliaszero serve` | Runs the server. This is what systemd starts. |
| `aliaszero version` | Prints the version. |
| `aliaszero help` | Prints the list of commands. |

Commands that read settings take `--env FILE`. The default is `/etc/aliaszero/env`.

Run them with `sudo`:

```bash
sudo aliaszero threads
```

Since version 2 the database key is an encrypted system credential that only root can open. A command that opens the database reads the key as root, then switches to the owner of the database before it opens it, so files there stay owned by the service user.

## doctor

```bash
sudo aliaszero doctor
```

The doctor prints one line per check. Each line starts with `ok`, `note`, `WARN` or `FAIL`. A `FAIL` line means the service should not run until you fix it, and the command exits with status 1. A `WARN` line never stops mail. A `note` line names something the doctor can't check for you, and is not a problem. The installer runs the doctor after every install and stops the service on any `FAIL`.

It checks these, in order:

| Check | `ok` when | Otherwise |
| --- | --- | --- |
| Settings | They load. The line counts support addresses and owner mailboxes. | `FAIL` with every problem. |
| DKIM switch | `ALIASZERO_REQUIRE_DKIM` is on. | `WARN`: anyone who can forge your From could reply as support. |
| Secret length | 32 characters or more. | `FAIL`: the Worker refuses a shorter one. |
| Settings file mode | Only root and the service group can read it. | `FAIL` with the fix, `chmod 640 /etc/aliaszero/env`. |
| Database | It opens with its key. The line says whether it has conversations yet. Before the first start, `ok` says the service will make it. | `FAIL` with the reason, for example a missing key file. |
| Owner PGP key | It can encrypt (only when set). | `FAIL` if unusable. `WARN` when it runs out within 30 days. |
| WKD | On (only when set). | |
| MX | It points to Cloudflare Email Routing. | `WARN`: mail will not reach the Worker. |
| DMARC | `p=reject`. | `WARN` with no record (add one with `p=none` first), or with a weaker policy. |
| MTA-STS | A record exists at `_mta-sts`. | `WARN`: senders may fall back to plain SMTP. |
| TLS-RPT | A record exists at `_smtp._tls`. | `WARN`: you won't hear about TLS failures. |
| Delivery events | The line says whether `ALIASZERO_EVENTS_SERVICE` is on and for which service, never the password or the key. | `WARN` when events are on and `ALIASZERO_TRUSTED_PROXIES` is empty: behind Caddy or another proxy on the same host, set it to `127.0.0.1`. |
| SMTP relay's DKIM and SPF | The records are there: DKIM for Resend, SendGrid, Mailtrap and Mailjet, SPF for Resend, Mailgun and Mailjet. | `WARN` with what is missing. `note` lines for Amazon SES, Postmark, Mailgun, Brevo, Zoho ZeptoMail and SMTP2GO, whose DKIM record names the service picks, saying what to check in its dashboard. `WARN` for an SMTP host AliasZero doesn't know. |

It ends with "No blocking problems. WARN lines do not stop mail." or "Fix the FAIL lines before starting the service. WARN lines do not stop mail."

On a new install, the DMARC, MTA-STS and TLS-RPT warnings are expected. Tighten them after the first week, as [step 7 of the setup guide](setup.md#7-tighten-dmarc-and-transport) shows.

### doctor --json

```bash
sudo aliaszero doctor --json
```

For a script or an AI agent that sets AliasZero up. It runs the same checks and prints them as JSON Lines, one JSON object per line. Each check is a line with its level and its text:

```text
{"level":"ok","message":"settings load, 1 support address(es), 1 owner mailbox(es), 0 address(es) with an inbox of their own"}
{"level":"warn","message":"no MTA-STS record at _mta-sts.example.com, senders may fall back to plain SMTP. Run: aliaszero mta-sts --domain example.com"}
{"result":"pass"}
```

`level` is `ok`, `note`, `warn` or `fail`, always in lower case. `warn` and `fail` are the `WARN` and `FAIL` lines of the plain output. `--json=true` works too. The last line is `{"result":"pass"}`, or `{"result":"fail"}` when a check failed, in place of the closing sentence. The exit status is the same as without `--json`: 0 when no check failed, 1 when one did. Read `result` or the exit status to decide whether to go on, and show every `warn` and `note` line to the person who runs the server. [Set up on any host and sending service](setup-any-host.md) uses it at each step.

## check

```bash
sudo aliaszero check
```

`check` loads the settings and prints what they will do, without opening the database. It shows each support address and where its mail goes, the owner mailboxes and whether DKIM is required, how outgoing mail is sent (EHLO name and any SOCKS5 proxy), how long conversations are kept, the leak policy and limits, where the database key comes from, and the PGP state. It also says whether Outlook replies are accepted and how Outlook start mail is handled. If `ALIASZERO_ALLOW_UNSIGNED_TO` is on or `ALIASZERO_REQUIRE_DKIM` is off, it prints a `WARNING` line.

## threads, revoke and reopen

```bash
sudo aliaszero threads
```

`threads` lists up to 200 conversations, newest first, with these columns:

```text
ID  STATUS  CUSTOMER  SUPPORT ADDRESS  MESSAGES  LAST MESSAGE
```

The ID is the first 10 characters of the conversation's id, and the customer address is masked. Pass the ID, or at least its first 6 characters, to `revoke` or `reopen`. If more than one conversation starts with what you typed, the command asks for more characters.

`revoke` closes the conversation. Its reply address stops working, and new mail from that customer starts a fresh conversation. A reply to a closed conversation bounces with "this conversation was closed in AliasZero, reopen it with aliaszero reopen to answer".

`revoke-customer jane@customer.example` closes every open conversation with that customer and prints how many it closed.

## suppressed and unsuppress

An address AliasZero stopped is refused for replies and starts. `suppressed` lists stopped addresses with the reason and date, masked like `threads`. `unsuppress jane@customer.example` allows mail to that address again.

## queue

```bash
sudo aliaszero queue
sudo aliaszero queue retry 42
sudo aliaszero queue drop 42
```

`queue` lists the mail waiting to go out: its id, how many tries, the next try and the last error, with addresses masked. A reply waits there when the receiving server is down, says "try later", offers no TLS or shows a certificate that fails the checks. Tries follow the usual mail server timing: short gaps first, then longer ones (RFC 5321 section 4.5.4.1). If a reply to a customer is still waiting after some hours, the owners get a delay report, and if it never goes out it is given up with a failure report. Both are standard delivery reports (RFC 3464) sent with an empty envelope sender, so they can never bounce back and loop. Mail to your own owner mailboxes is kept until it goes out. If the owner's mail server refuses it outright, it stops trying, keeps the copy and shows "stopped" in the list. `queue retry ID` tries a waiting or stopped mail again at once. `queue drop ID` removes one mail for good. The timing can be changed with the `ALIASZERO_QUEUE_*` settings in [Configuration](configuration.md). See [Sending mail](sending.md).

## init

```bash
aliaszero init --domain example.com \
  --alias "Example Support <support@example.com>" \
  --alias "Founder <founder@example.com>" \
  --owners "you@example.net" \
  --inbox "founder@example.com=you@example.org"
```

Give `--alias` once for each support address, as many as you need, and `--inbox` once for each address that gets a mailbox of its own. init checks the result the way the service reads it, so a typo, an unknown address in `--inbox` or a mailbox listed twice stops it.

Prints a settings file to standard output with a fresh secret, your domain, support addresses, owners and inboxes, direct delivery with the DKIM key at `/etc/aliaszero/dkim.pem`, commented lines for an exit server, and the database path. The installer uses it on the first run. Save the output to `/etc/aliaszero/env` and make the key with `aliaszero dkim-key`.

## wkd

```bash
sudo aliaszero wkd jane@customer.example
```

Looks up the PGP key a customer publishes through WKD, the same way the server does before it encrypts a reply. See [Encryption](encryption.md).

## Logs

```bash
sudo journalctl -u aliaszero -n 50 --no-pager
```

The server writes at least one line per message, with its outcome and a masked token. Customer and owner addresses are masked. The support address is shown as it is. These are the outcome lines you will see most:

| Log line | Meaning |
| --- | --- |
| `forwarded` | A customer's mail went to you. |
| `replied` | Your reply went to the customer. |
| `started` | Your mail to a start address went out. |
| `start held for the owner's confirmation` | An Outlook start mail is waiting for your answer to the note. |
| `reply from a stranger refused` | A mailbox that isn't an owner wrote to a reply address. |
| `reply failed sender check` | An owner address, but the DKIM signature didn't pass. |

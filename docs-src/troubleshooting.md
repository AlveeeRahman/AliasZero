# Troubleshooting

Start with these two commands. Most problems show up in one of them.

```bash
sudo aliaszero doctor
sudo journalctl -u aliaszero -n 50 --no-pager
```

The log has at least one line per message, with the outcome and a masked token. It never shows a customer or owner address in full. [Command line](command-line.md#logs) lists the common log lines.

## Your reply bounced

When AliasZero refuses a reply, the bounce quotes its reason. Find the words of your bounce below.

### "this address only accepts replies from the mailbox owner"

One of three things happened:

- The From address of your reply is not in `ALIASZERO_OWNERS`.
- Your mail provider did not sign the reply for its own domain.
- Something changed the message after it was signed.

The bounce is the same for all three, so a stranger can't use it to test a guess of your address. The log tells you which one it was:

- `reply from a stranger refused` means the From address is not an owner. Add it to `ALIASZERO_OWNERS` and restart, or reply from a mailbox that is on the list.
- `reply failed sender check` means the address is an owner, but the DKIM signature did not pass.

Gmail, Proton, iCloud and Outlook.com sign mail by default. Microsoft 365 on your own domain signs as `onmicrosoft.com` until you turn on DKIM for your domain in Microsoft 365, and that signature doesn't align with your From. Turn it on there.

### Reasons in the note "AliasZero refused a mail from your mailbox"

When your provider signed the mail but it failed a later check, the bounce says only "this address only accepts replies from the mailbox owner", the answer anyone gets. AliasZero sends the reason to your own mailbox in a note, at most once a day for each reason. Find the words of the note below. If you didn't send the mail, someone sent on an old copy of one of yours, and nothing went out.

### "does not sign the To header"

Your provider doesn't sign the To header and isn't Microsoft, or you set `ALIASZERO_ALLOW_OUTLOOK=0`. Reply from a Proton, iCloud or Outlook mailbox. You can also set `ALIASZERO_ALLOW_UNSIGNED_TO=1` after you read [the risk](security.md#3-proving-a-reply-is-yours).

With Microsoft 365 on your own domain, the server must be able to look up your DKIM selector in DNS.

### "only in the reply's Cc header"

The `reply+` address or start address sat in a Cc header that your provider doesn't sign. iCloud doesn't sign Cc. Put that address in To and send again. Other people can stay in Cc.

### "is not in its signed To or Cc header"

The address the mail reached is in neither To nor Cc, for example because it was in Bcc or the mail was sent on from elsewhere. Reply with the `reply+` or start address in To.

### "does not cover the mail's Date and Message-ID headers"

Your provider's signature leaves out the two headers that stop a signed mail from being sent again later. Reply from another mailbox.

### "the mail is too old or dated in the future"

The server accepts a reply dated up to 7 days in the past and up to one day ahead. A DKIM signature older than 7 days is refused the same way. Write the reply again, and check the clock on the device you sent it from.

### "an attachment the relay can't check" or "could not be read"

AliasZero can't rewrite Outlook's `winmail.dat` or an opaque S/MIME message, and it never sends a part it can't decode. These checks are skipped only when `ALIASZERO_LEAK_POLICY` is `off`. Send the reply again without that attachment, without S/MIME signing, or as plain mail.

### "has your private address in it"

An attached file, or a block of encoded text such as base64 in the reply, shows your own address: in the file's text or properties, a picture's text fields, or the text a PDF prints. AliasZero can't rewrite a file without breaking it, so the reply bounces. Remove the address from the file, or send the file another way.

### "names your private address in its text"

Your reply still contained your own address, or your name in a quote line, and `ALIASZERO_LEAK_POLICY` is `block`. Remove it from the quote or the signature and send again. With the default, `rewrite`, the server swaps it for the support address instead of bouncing.

With `rewrite` or `block`, a signed reply is different. If the signed text names your address, it bounces with "the reply is signed and its signed text names your private address". If the S/MIME certificate itself names your address, it bounces with "the certificate in the signature names your private address". Send it again without signing.

### "this conversation was closed in AliasZero"

Someone ran `aliaszero revoke` on this conversation. Open it again with `aliaszero reopen ID` if you still want to answer.

### "unknown or expired conversation"

The reply address doesn't match a conversation the server knows. The conversation may have been quiet for longer than `ALIASZERO_KEEP_DAYS` and been deleted. Ask the customer to write to the support address again. Only mail that passes the checks on your own replies gets this answer. Anyone else gets "this address only accepts replies from the mailbox owner", for a real reply address or a made-up one alike, so the answer doesn't tell which conversations exist.

## A reply sent through Amazon SES bounced later and you got no note

Check these in the SES console, in the Region of your SMTP host:

- Email Feedback Forwarding is on for your domain. Without it, SES may send no bounce report by mail.
- Your own mailbox is not on the Suppression list under Configuration. SES accepts mail to an address on it but doesn't deliver it, forwards and notes included.
- The domain itself is verified, and not only your support address.

Then check that mail to `reply+` addresses reaches the Email Worker, as [the setup guide](setup.md) shows. The report comes back to an address that starts with `reply+b.`. [Amazon SES](sending.md#amazon-ses) has a test you can run.

## Forwards stopped after you moved to Amazon SES

Your own mailbox may be on the Suppression list under Configuration in the SES console. Remove it there. `sudo aliaszero failures` shows it when a bounce report named your mailbox. [Amazon SES](sending.md#amazon-ses) shows how SES can tell you directly the next time.

## You got a note "A mail to you was refused"

A customer wrote to you, and the service that sends AliasZero's mail refused to take the forward. With own server or exit server, your mailbox's own mail server refused it. The note has the answer, and says whether the sending server was told. `Illegal filename` from Amazon SES means it doesn't take the file type of an attachment. Ask the customer for a link or another file type.

## Your reply is late, or your mail app shows "421 4.3.0 Upstream error"

Your reply is not lost. The relay asked your mail provider to try again later, so the provider is holding it and sends it again on its own. With the Email Worker, Cloudflare reports this to your provider as `421 4.3.0 Upstream error`. Don't send the reply a second time.

The usual cause is the daily sending limit. The log shows `daily sending limit reached`, with `kind=owner-sent` for your replies and starts or `kind=sent` for forwards to you, and AliasZero sends you one note about it, at most once a day. Held mail goes out once the count for the last 24 hours drops below the limit. If you often need more, raise `ALIASZERO_DAILY_SEND_LIMIT` and restart. Keep it within the daily allowance of the service that sends your mail, such as your SMTP relay's plan, or that service starts refusing mail instead.

If the log has no such line, open the Worker's logs in the Cloudflare dashboard. The `aliaszero fallback` line names the relay's answer after the status, for example `503: busy`. `no response` means the Worker couldn't reach the relay at all, so run `aliaszero doctor`.

## Problems with start addresses

### "this start address does not name a valid address"

Write the start address as `reply+new.jane=customer.example@example.com`, with `=` in place of the `@` of the customer's address. See [start addresses](concepts.md#start-addresses).

### A Subject start came back to you as support mail

The Subject did not start with an address and a colon, or the mail did not come from an owner mailbox, so it was treated as ordinary support mail. Write `jane@customer.example: Your subject`, with nothing before the address.

### "send a Subject start to the support address only"

The person's address was also in To or Cc, so they got a copy straight from your mailbox. Put only the support address in To.

### "your mail provider's DKIM signature does not cover the Subject"

Your provider signed the mail without the Subject, so a Subject start can't be tied to the person. Use a start address instead.

### Your mail from Outlook didn't go out

That is expected. A Subject start or a mail to a start address from Outlook or Microsoft 365 is held until you confirm it. Look for a note from the support name with "confirmation" after it, and reply to it within 24 hours. If you set `ALIASZERO_OUTLOOK_START=refuse`, the mail bounces instead.

### "this mail was already used for another start address"

One mail starts one conversation. Write a separate mail for each person.

### "too many start mails were held for confirmation today"

You reached `ALIASZERO_CONFIRM_DAILY_LIMIT`, which is 20 notes a day by default. Try again tomorrow, or raise the limit.

### "this confirmation expired"

More than 24 hours passed before you answered the note. Write the mail again.

## Customer mail looks wrong

### It arrives with an `X-AliasZero-Fallback` header

The Worker couldn't reach the server, and `ALIASZERO_FALLBACK` is `forward-unsafe`, so it sent the mail straight to `FALLBACK_TO`. The header says why. Check the log and the health check:

```bash
curl -s http://127.0.0.1:8090/healthz
```

Don't reply to that copy. The reply would come from your private address.

If this happens only when many mails arrive at once, a Cloudflare rate limiting rule is counting the Worker's posts. Leave `/aliaszero/inbound` out of that rule, as [the setup guide](setup.md#3-expose-the-endpoint) shows.

### A customer's answer started a new thread on your side

Their mail app sent no threading headers. The mail still reaches you.

### The Message-ID on the customer's copy is not the one AliasZero set

Some receiving servers put in their own Message-ID, and so do some sending services, such as Amazon SES. Threading still works, because it rests on `In-Reply-To` and `References`, which carry the customer's own message ids.

### Mail lands in spam

Run `sudo aliaszero doctor` and fix any DKIM, SPF or reverse DNS line it flags ([Sending mail](sending.md)). Then open a delivered mail and check that the headers show `dkim=pass` and `dmarc=pass` for your domain.

## Mail doesn't reach the server

1. Check that the service is running: `systemctl status aliaszero`.
2. Check the health check on the server: `curl -s http://127.0.0.1:8090/healthz` answers `ok`.
3. From outside, `curl -X POST https://example.com/aliaszero/inbound` should answer 400 with `missing headers`. That shows the route reaches the server.
4. Open the Worker's logs in the Cloudflare dashboard.

The Worker's own messages point to the cause:

| Worker message | Fix |
| --- | --- |
| "check ALIASZERO_URL and the SSL/TLS mode" | The relay answered with a redirect. Use the full `https://` address of `/aliaszero/inbound` and set the zone's SSL/TLS mode to Full (strict). |
| "check that ALIASZERO_SECRET matches" | The relay answered 401. Put the same secret on the server and the Worker. |

If the Worker used the fallback and the server log shows no request at all, Cloudflare stopped the post before it reached you. Check your rate limiting rules, WAF custom rules and Bot Fight Mode, as in [the deploy checklist](deploy-checklist.md).

## The doctor warns about DMARC, MTA-STS or TLS-RPT

On a new install these warnings are expected. They are DNS checks and never stop mail. Tighten them after the first week, as [step 7 of the setup guide](setup.md#7-tighten-dmarc-and-transport) shows.

## The doctor says the database key is missing

The database is sealed with a key. It is kept in the encrypted system credential `/etc/aliaszero/data-key.cred`, or in `/etc/aliaszero/data.key` on a machine without `systemd-creds`. On an old install it can still be `aliaszero.key` next to the database. Without that key the stored conversations can't be read. Get it back from the recovery copy or a backup with your recovery key, as [Keys, backups and recovery](https://github.com/AlveeeRahman/AliasZero/blob/main/docs/RECOVERY.md) shows. The service never makes a new key for a database that already exists.

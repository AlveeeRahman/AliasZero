# Sending mail

AliasZero sends forwards and replies one of two ways: through an SMTP relay, or directly on port 25 from your own server or through an exit server. With `ALIASZERO_SEND=auto` (the default) it uses whichever way you set up. Set up both an SMTP relay and a DKIM key, and it delivers mail itself when port 25 answers at start, and falls back to the SMTP relay when it does not. The choice is made at each start, logged, and shown by `sudo aliaszero doctor`. A mail never changes route halfway, so the TLS rules of own delivery are never weakened by a fallback. `relay` or `direct` fixes one way.

| | SMTP relay (default) | Own server | Exit server |
| --- | --- | --- | --- |
| Set up | `ALIASZERO_SMTP_HOST` and the rest | `ALIASZERO_DKIM_KEY` | `ALIASZERO_DKIM_KEY`, plus WireGuard or `ALIASZERO_SOCKS5` |
| How mail leaves | Through an SMTP account at a sending service such as Resend or Amazon SES, as in 1.x. | AliasZero delivers each mail itself to the recipient's mail servers on port 25. | The same, through a small VPS that allows port 25. |
| When | Your host blocks port 25 and you would rather not run a second server, or you want the quickest start. | The machine can open port 25 (most small VPS hosts once asked, a home server where the ISP allows it). | The machine's host blocks port 25 (most large clouds). |
| What you need | An account with the service and its DKIM and SPF records. | A DKIM key, SPF and reverse DNS. | The same, plus the VPS and a WireGuard tunnel to it. |
| Who sees the mail | The sending service reads each mail it sends and may keep it for a time set by its own policy. | Only the recipient's server. | Only the recipient's server. The exit VPS sees which server you connect to and the EHLO greeting, and the mail passes it inside TLS. |
| If a send fails | The mail goes back to the Email Worker, which hands it to the sender's server to try again, as in 1.x. | It waits in AliasZero's own queue, tried again on the usual mail server timing. | The same. |

## SMTP relay (the default)

This is how 1.x sent mail, and a 1.x settings file works unchanged. For Resend, add your domain in Resend, publish the DKIM and SPF records it shows, make an API key with sending access, and set:

```text
ALIASZERO_SMTP_HOST=smtp.resend.com
ALIASZERO_SMTP_PORT=465
ALIASZERO_SMTP_USERNAME=resend
ALIASZERO_SMTP_PASSWORD=<the API key>
```

Any SMTP service works the same way with its own host, port, user name and password. Use the port your service names, such as 465, 587 or 2525. The relay is only used over TLS: on ports 465 and 2465, and on the other TLS ports a service below names, TLS starts with the connection. Every other port must offer STARTTLS. `ALIASZERO_SMTP_PQ=require` refuses a relay that does not agree on a post-quantum key exchange. `sudo aliaszero doctor` connects to the relay and shows the key exchange it agreed. For the services AliasZero knows it also checks your domain's records: the DKIM record for Resend, SendGrid, Mailtrap and Mailjet, and the SPF record for Resend, Mailgun and Mailjet. Amazon SES, Postmark, Mailgun, Brevo, Zoho ZeptoMail and SMTP2GO pick DKIM record names that the doctor can't look up, so for them it prints `note` lines that say what to check in the service's dashboard. For a host it doesn't know, it prints a `WARN` line and sends to it as plain SMTP over TLS.

### Amazon SES

1. **Verify your domain.** In the SES console, pick a Region and create an identity of type Domain with Easy DKIM. Add the three CNAME records it shows at your DNS provider. In Cloudflare, set them to DNS only. Verify the whole domain and not a single address, because each forward leaves from a `reply+` address on it. Do the same for every domain in `ALIASZERO_MORE_DOMAINS`.
2. **Ask for production access.** A new SES account is in a sandbox and sends only to addresses and domains you verified and to Amazon's own test addresses. That includes your own mailbox, so verify it in SES too if you want to try AliasZero in the sandbox. Mail to anyone else waits, and goes back to its sender if the approval takes too long. Get Amazon's approval before you point your support address at SES.
3. **Make SMTP credentials.** Choose **SMTP settings**, then **Create SMTP credentials**, in the same Region. This makes an IAM user for sending. Its user name and password work in that Region only, and they are not your AWS access keys. The steps here are for a host that starts with `email-smtp`, not for a Mail Manager endpoint.

```text
ALIASZERO_SMTP_HOST=email-smtp.us-east-1.amazonaws.com
ALIASZERO_SMTP_PORT=465
ALIASZERO_SMTP_USERNAME=<the SMTP user name>
ALIASZERO_SMTP_PASSWORD=<the SMTP password>
```

Put your own Region in the host name. Keep `ALIASZERO_DAILY_SEND_LIMIT` below the daily quota your SES account shows, with some room, because SES counts every person on a reply and every note to you.

**Limit what the key can do.** The SMTP user that SES makes may send as any address you verified in the account. If its password ever leaks, a policy keeps the damage small. In the IAM console, open the user, and replace its policy with this one, with your own domain:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Action": "ses:SendRawEmail",
    "Resource": "*",
    "Condition": {"StringLike": {"ses:FromAddress": "*@example.com"}}
  }]
}
```

The key can then send mail from your domain and do nothing else in your AWS account. With more than one domain, give a list: `["*@example.com", "*@second.example"]`. If the server has a fixed public address, add `"IpAddress": {"aws:SourceIp": "203.0.113.5/32"}` to the condition, and the key is worth nothing anywhere else. Send yourself a test mail right after the change. Amazon explains the condition keys on [its page on user access](https://docs.aws.amazon.com/ses/latest/dg/control-user-access.html).

**Write first with a Subject start.** This works through SES as everywhere. Write to your support address from your own mailbox and put the person's address and a colon in front of the Subject:

```text
To:      support@example.com
Subject: jane@customer.example: Your listing is live
```

Jane gets the mail from `support@example.com` with the Subject `Your listing is live`. If it bounces later, the note you get says it was your mail to `jane@customer.example`. From Outlook, first answer the [confirmation note](concepts.md#outlook-and-start-addresses) AliasZero sends you, because the mail waits for it.

**Later bounces reach you.** SES replaces the Message-ID of every mail, so a bounce can't be matched by it. That is why, with an SES host, AliasZero sends each reply and start mail with a bounce address (`reply+b.`) as the envelope sender. SES mails the report there. You get it as a note that names the person, with the report attached. The customer doesn't see the bounce address, because SES puts its own in the Return-Path. When reports a day or more apart say the same address failed for good, AliasZero stops replies to it, as described for own server below. A reply to several people still leaves as one mail, and a report on one of them reaches you without stopping that address.

Leave **Email Feedback Forwarding** on for the domain. It is on by default, and without it SES may send no report by mail. Test it with a Subject start to Amazon's own bounce address:

```text
To:      support@example.com
Subject: bounce+1@simulator.amazonses.com: Bounce test
```

From Outlook, answer the confirmation note first here too. A note named "Your mail was not delivered" should then come back to you. Use another number after the plus sign each time, because AliasZero stops an address that keeps failing.

**Keep your own mailbox off the suppression list.** SES can keep a list of addresses that bounced for good or complained, and an account that started with SES after November 25, 2019 has it on by default. SES accepts mail to an address on the list but doesn't deliver it. If your own mailbox gets on it, for example because your provider refused one forward for good, no more forwards or notes reach you until you take it off. When forwards stop, look under **Configuration**, then **Suppression list** in the SES console and remove your address. `sudo aliaszero failures` also shows it when a bounce report named your own mailbox. Leave the list itself on. Without it, SES goes by a list it shares between all its customers, and you can't take an address off that one yourself. A customer's address that bounced for good has to come off your list too before a new mail can reach them.

**Let SES write to you directly.** AliasZero's own notes go through SES as well, so a notice about your own mailbox needs another way. Amazon SNS can mail it to you. Set this up once, in the same Region:

1. In the Amazon SNS console, create a topic of type **Standard**. Add a subscription with the protocol **Email** and a mailbox you read. Use a real mailbox and not a support address, best one other than the mailbox AliasZero forwards to. Then open the confirmation link that Amazon mails there.
2. In the SES console, under **Configuration sets**, create a set. On its **Event destinations** tab add a destination for **Hard bounces**, **Complaints** and **Rejects**, with Amazon SNS as its type and your topic, and make sure **Event publishing** is enabled for it.
3. Let SES publish to the topic with the access policy that [Amazon's guide](https://docs.aws.amazon.com/ses/latest/dg/event-publishing-add-event-destination-sns.html) shows.
4. Open your domain under **Identities**. On its **Configuration set** tab, make this set the default. SES then uses it for the mail AliasZero sends from that domain. Do the same for each of your other domains, and for a single address if you verified one on its own. Don't delete the set while a domain uses it, because SES then refuses to send.

A reject means SES took a mail, found a virus in it and did not deliver it. Only this notice tells you about that. With **Email Feedback Forwarding** on as well, a customer's bounce reaches you twice, as AliasZero's note and as Amazon's notice.

**Attachments SES doesn't take.** SES refuses mail with [some file types](https://docs.aws.amazon.com/ses/latest/dg/attachments.html), such as `.exe`, `.js` and `.bat`. When a customer sends you one, the server that sent it gets the refusal with the reason, and you get a note that names the sender, the Subject and what SES said. Ask them for a link or another file type. When your own reply has such a file, your mail app gets the reason back.

**When SES refuses your account.** If Amazon pauses your sending, your domain is no longer verified or the SMTP password stops working, AliasZero does not bounce the customer's mail. The sender's server is asked to try again later, and the log says why. Amazon advises to keep bounces below 2% and complaints below 0.1%, and it can review or pause an account that stays well above that ([its page on this](https://docs.aws.amazon.com/ses/latest/dg/reputationdashboardmessages.html)).

`sudo aliaszero doctor` can't look up SES DKIM records, because their names are random. It prints a `note` line that says what to check in the SES console. A custom MAIL FROM domain is optional. If you set one up, give it a subdomain that nothing else uses.

### Delivery events

Amazon SES mails a late bounce back to AliasZero. Most other services report it only to a webhook: a web address they post each event to. Since 2.2.2 AliasZero can take those events at `POST /events/SERVICE` for one of four services, Resend, Postmark, Mailgun or SendGrid. It is off by default. Once it is on, a permanent bounce, a spam complaint or a suppression for a customer's address stops later replies and start mails to that address, and you get one short note about it. An event about your own mailbox stops nothing and is listed in `sudo aliaszero failures`. [Set up on any host and sending service](setup-any-host.md#5-delivery-events-optional) has the steps, and [HTTP API](http-api.md#delivery-events) says what the endpoint answers.

### Other sending services

AliasZero knows the services below by their SMTP host. For each one it knows which ports start with TLS and which records the doctor can check. For most of them it also knows the answers that mean the service refused your account and not the message, such as a domain that is not verified there. Then the customer's mail waits and is tried again instead of bouncing.

Add the domain your support addresses are on to the service, and every domain in `ALIASZERO_MORE_DOMAINS` too. Each forward leaves from a `reply+` address on that domain, so a single verified address is not enough. In Cloudflare, set the records the service asks for to DNS only.

Writing first works the same way through every service. Use a Subject start, as in the Amazon SES section:

```text
To:      support@example.com
Subject: jane@customer.example: Your listing is live
```

Most of these services keep a list of addresses that bounced for good or complained. Amazon SES, Postmark and SendGrid say they take mail to an address on their list over SMTP and then don't deliver it, so AliasZero sees no refusal. If your own mailbox gets on such a list, no more forwards or notes reach you. When forwards stop, look for your own mailbox on the service's list and remove it.

### Postmark

1. Add your domain in Postmark under **Sender Signatures** or **Domains**, and publish the DKIM record and the Return-Path CNAME it shows. The doctor can't look up Postmark's DKIM name, so it prints a `note` line that says to check this in Postmark.
2. Copy the **Server API Token** of the Postmark server you send with. It is both the user name and the password.

```text
ALIASZERO_SMTP_HOST=smtp.postmarkapp.com
ALIASZERO_SMTP_PORT=587
ALIASZERO_SMTP_USERNAME=<the Server API Token>
ALIASZERO_SMTP_PASSWORD=<the Server API Token>
```

Postmark lists ports 25, 2525 and 587, all with STARTTLS. Use one of those, not 465. Mail goes to the server's default transactional message stream.

**What AliasZero adds.** Postmark replaces the Message-ID of every mail sent over SMTP unless the mail carries `X-PM-KeepID: true`. AliasZero adds that header, so your replies keep their own Message-ID and stay in the customer's thread. With `ALIASZERO_EVENTS_SERVICE=postmark` it also adds `X-PM-Metadata-aliaszero-msgid` with the same Message-ID. Postmark keeps it as metadata and sends it back in its webhook events, which is how AliasZero finds the conversation an event is about.

**Later bounces.** Postmark accepts every mail over SMTP first and checks it afterwards, so a refused mail shows up only in its activity log and its webhooks. Postmark doesn't mail bounces back. To have AliasZero act on them, turn on delivery events with `ALIASZERO_EVENTS_SERVICE=postmark` and add a webhook in Postmark for bounces, spam complaints and subscription changes. Postmark signs nothing, so the password in the webhook address is the only check.

**Your own mailbox.** Postmark can mark an address inactive after a hard bounce or a spam complaint. Because Postmark accepts SMTP mail first and checks it afterwards, mail to an inactive address is accepted and not delivered. If forwards stop, look for your own mailbox among Postmark's suppressions and reactivate it.

### Mailgun

1. Add your domain in Mailgun under **Domains**, and publish the SPF record with `include:mailgun.org` and the DKIM record it shows. Mailgun picks the DKIM selector, so the doctor prints a `note` line for DKIM and checks the SPF record itself.
2. Under **Sending**, **Domain Settings**, **SMTP Credentials**, make an SMTP user for the domain and copy its password. Mailgun keeps SMTP credentials per domain.

```text
ALIASZERO_SMTP_HOST=smtp.mailgun.org
ALIASZERO_SMTP_PORT=465
ALIASZERO_SMTP_USERNAME=<the SMTP user Mailgun shows>
ALIASZERO_SMTP_PASSWORD=<its password>
```

For a domain in Mailgun's EU region, use the EU host Mailgun shows for that domain. Port 465 is TLS from the start. Ports 587 and 2525 take STARTTLS.

**What AliasZero adds.** Nothing. Mailgun's events carry the mail's From and Message-ID, which is enough to find the conversation.

**Later bounces.** Mailgun reports them only to webhooks. Turn on delivery events with `ALIASZERO_EVENTS_SERVICE=mailgun`, set `ALIASZERO_EVENTS_SIGNING_KEY` to Mailgun's HTTP webhook signing key (not the API key), and add webhooks for permanent failures and spam complaints. A temporary failure is only logged, because Mailgun tries again.

**Your own mailbox.** Mailgun keeps suppression lists for bounces, complaints and unsubscribes per domain. If forwards stop, look for your own mailbox there and remove it.

### SendGrid

1. In SendGrid, set up **Domain Authentication** for your domain and publish the records it shows. The doctor looks for the DKIM record at `s1._domainkey` or `m1._domainkey`. If you picked a custom selector in SendGrid, the doctor can't find the record and warns. Check in SendGrid that the domain shows as verified.
2. Make an API key with permission to send mail. The user name is the word `apikey` itself, and the password is the key.

```text
ALIASZERO_SMTP_HOST=smtp.sendgrid.net
ALIASZERO_SMTP_PORT=465
ALIASZERO_SMTP_USERNAME=apikey
ALIASZERO_SMTP_PASSWORD=<the API key>
```

Port 465 is TLS from the start. Ports 25, 587 and 2525 take STARTTLS.

**What AliasZero adds.** With `ALIASZERO_EVENTS_SERVICE=sendgrid`, an `X-SMTPAPI` header with a unique argument, `aliaszero_msgid`, that holds the mail's Message-ID. Without delivery events it adds nothing. SendGrid's events name no From and its own message id is not the Message-ID, so AliasZero finds the conversation an event is about by this argument. The header carries nothing about the customer.

**Later bounces.** Two ways, and you can use both:

- Delivery events. Turn them on with `ALIASZERO_EVENTS_SERVICE=sendgrid`, set `ALIASZERO_EVENTS_SIGNING_KEY` to the verification key SendGrid shows once you turn on signature verification for the Event Webhook, and have the webhook send bounces, drops and spam reports.
- **Forward Bounce**, an optional setting under SendGrid's mail settings. It mails each bounce report to an address you enter. Enter your support address. AliasZero reads that mail like any other delivery report to your support address: when it is a standard report that quotes your reply's Message-ID, you get a note about it. A report that comes to the support address never stops an address on its own.

**Your own mailbox.** SendGrid drops mail to an address on its suppression lists, such as one that bounced before. If forwards stop, look for your own mailbox under SendGrid's suppressions and remove it.

### Brevo

1. Add your domain in Brevo under **Senders, Domains and Dedicated IPs**, and publish the DKIM and Brevo code records it shows. The doctor prints a `note` line that says to check that Brevo shows the domain as authenticated.
2. On Brevo's SMTP and API settings page, copy your SMTP login and make an SMTP key. Use an SMTP key, not an API key.

```text
ALIASZERO_SMTP_HOST=smtp-relay.brevo.com
ALIASZERO_SMTP_PORT=465
ALIASZERO_SMTP_USERNAME=<the SMTP login Brevo shows>
ALIASZERO_SMTP_PASSWORD=<the SMTP key>
```

Port 465 is TLS from the start. Ports 587 and 2525 take STARTTLS.

**What AliasZero adds.** Nothing.

**Later bounces.** Brevo reports them in its logs and to webhooks of its own. AliasZero's events endpoint doesn't take Brevo's webhook, so check Brevo's logs when a customer says they got no answer.

**Your own mailbox.** Brevo keeps a list of blocked contacts. If forwards stop, look for your own mailbox there and unblock it.

### Zoho ZeptoMail

1. Add your domain in ZeptoMail under **Domains**, and publish the DKIM and bounce records it shows. The doctor prints a `note` line that says to check that both show as verified.
2. Under **Agents**, open your Mail Agent, then **SMTP/API** and the **SMTP** tab, and copy the password it shows. The user name is `emailapikey`.

```text
ALIASZERO_SMTP_HOST=smtp.zeptomail.com
ALIASZERO_SMTP_PORT=465
ALIASZERO_SMTP_USERNAME=emailapikey
ALIASZERO_SMTP_PASSWORD=<the password ZeptoMail shows>
```

Port 465 is TLS from the start. Port 587 takes STARTTLS.

**What AliasZero adds.** Nothing.

**Later bounces.** ZeptoMail reports them in its logs and to webhooks of its own. AliasZero's events endpoint doesn't take ZeptoMail's webhook, so check ZeptoMail's logs when a customer says they got no answer.

**Your own mailbox.** ZeptoMail keeps a suppression list. If forwards stop, look for your own mailbox there and remove it.

### Mailtrap

1. Add your domain in Mailtrap as a sending domain, and publish the records it shows, including the two DKIM CNAMEs at `rwmt1._domainkey` and `rwmt2._domainkey`. The doctor looks for them.
2. In **Sending Setup**, pick the transactional stream and switch to SMTP to see the credentials. The user name is `api` and the password is the API token for the domain.

```text
ALIASZERO_SMTP_HOST=live.smtp.mailtrap.io
ALIASZERO_SMTP_PORT=587
ALIASZERO_SMTP_USERNAME=api
ALIASZERO_SMTP_PASSWORD=<the API token>
```

For an account in Mailtrap's EU region, use `live.smtp.eu.mailtrap.io`. Port 587 takes STARTTLS. `sandbox.smtp.mailtrap.io` is Mailtrap's test inbox and delivers nothing to real people, so AliasZero treats it as an unknown host.

**What AliasZero adds.** Nothing.

**Later bounces.** Mailtrap reports them to webhooks of its own. AliasZero's events endpoint doesn't take Mailtrap's webhook, so check Mailtrap's logs when a customer says they got no answer.

**Your own mailbox.** Mailtrap keeps a suppressions list and refuses mail to an address on it. If forwards stop, look for your own mailbox there and remove it.

### SMTP2GO

1. Add your domain in SMTP2GO under **Sending**, **Verified Senders**, and publish the records it shows. The doctor prints a `note` line that says to check that the domain shows as verified.
2. Under **Sending**, **SMTP Users**, make an SMTP user and copy its user name and password.

```text
ALIASZERO_SMTP_HOST=mail.smtp2go.com
ALIASZERO_SMTP_PORT=465
ALIASZERO_SMTP_USERNAME=<the SMTP user name>
ALIASZERO_SMTP_PASSWORD=<its password>
```

Ports 465, 8465 and 443 are TLS from the start. Ports 25, 2525, 8025, 587 and 80 take STARTTLS.

**What AliasZero adds.** Nothing.

**Later bounces.** **Bounce Notifications**, an optional setting on the SMTP user's **Advanced** tab, mails you a notice when a mail bounces. Have it mail an address you name, and name your support address. AliasZero reads that mail like any other delivery report to your support address: when it is a standard report that quotes your reply's Message-ID, you get a note about it. A report that comes to the support address never stops an address on its own. AliasZero's events endpoint doesn't take SMTP2GO's webhook.

### Resend

Resend is the default in the installer and the [SMTP relay](#smtp-relay-the-default) section above has its settings. For later bounces, turn on delivery events with `ALIASZERO_EVENTS_SERVICE=resend`, set `ALIASZERO_EVENTS_SIGNING_KEY` to the webhook's signing secret (it starts with `whsec_`), and have the webhook send bounced, complained and suppressed events. Resend's events carry the mail's Message-ID. Resend keeps a suppression list too, so keep your own mailbox off it.

### Status of the sending services

Amazon SES and Resend have carried real mail through AliasZero. The other services here follow their own documentation and were tested against test servers. If you use one of them, please try it and tell us what worked in a [GitHub issue](https://github.com/AlveeeRahman/AliasZero/issues).

The rest of this page is for own server and exit server.

## Own server and exit server

AliasZero sends every forward and reply itself, straight to the recipient's mail servers on port 25 (RFC 5321). It signs each mail with its own DKIM key. There is no outside sending service and no account to make, so no third party keeps a copy of your mail.

- **TLS is always required.** AliasZero sends only after STARTTLS. A server that offers no STARTTLS, or a certificate that fails the check, leaves the mail in the queue to try again. Mail never goes out in plain text. The one exception is the daily TLS report to another domain's mail team: if TLS to their server fails, the report is sent again without it, as its standard allows (RFC 8460), because a broken TLS setup is what the report is about.
- **Certificates are checked.** With `ALIASZERO_DIRECT_TLS=verify` (the default) the certificate must be valid for the server's name. Where the recipient's domain publishes an MTA-STS policy (RFC 8461), the MX must match it. Where it publishes DANE TLSA records (RFC 7672) and you set `ALIASZERO_DANE_RESOLVER`, the certificate must match those records.
- **Nothing is lost while a server is down.** Mail that fails for now (a 4xx answer, no answer, no STARTTLS) waits in a queue in the database, sealed like the rest of it. It is tried again on the usual mail server timing, short gaps first and longer ones later (RFC 5321 section 4.5.4.1). If a reply never goes out, it is given up and the owner of that conversation gets a failure report, which also stops later replies to that address. The report is a standard delivery report (RFC 3464), sent from the null sender to the address the mail went out from, so it can't bounce back and it reaches the owner who wrote the reply. Mail for the owners' own mailboxes is never given up. When it passes that point the owners get a delay report once, and it keeps being tried. If the owner's server refuses it outright, it stops, keeps its copy and the owners are told once. `sudo aliaszero queue` lists the queue, `sudo aliaszero queue retry ID` tries one again and `sudo aliaszero queue drop ID` removes one mail.
- **A refusal comes back at once.** A 5xx answer to the message is not tried again. It is bounced to the person who sent it, as before. A server that refuses the connection itself (at the greeting, at EHLO or at the sender address) is skipped, and the domain's next mail server is tried.
- **Later bounces reach the owner.** A reply or start mail leaves with a bounce address made for its conversation and for the one recipient of that copy (`reply+b.`, a token of its own, and a short recipient tag), so a reply to several people goes out as one send per recipient. The customer's mail app may show that address as the Return-Path, so its token is not the reply token and can't be used to reply into the conversation. A delivery report that comes back there, or to the support address quoting the reply's Message-ID, goes on to the owner with the report attached, marked as the receiving side's claim, because anyone can write a delivery report (RFC 3464 section 4.1). Only reports on the conversation's own addresses, the customer and the people on Cc, are used, and a report counts only against the recipient whose bounce address it came to. A report to the customer's bounce address that names someone on Cc is passed on and acts on no one. One report never stops an address. AliasZero stops replies to an address only when a second report to the conversation's bounce address says it failed again at least a day after the first, as RFC 3464 appendix C recommends. A report that came to the support address is passed on but never stops an address. `aliaszero unsuppress ADDRESS` allows a stopped address again.

SPF and reverse DNS use the IP mail leaves from: this machine's for own server, the exit VPS's for exit server. Set `ALIASZERO_DKIM_KEY`, or run the installer with `--send direct`. Keep the SMTP relay lines too if you want it as the fallback.

## 1. Check port 25

Run this on the machine AliasZero runs on. It asks Gmail's mail server for its greeting and sends nothing.

```sh
timeout 10 bash -c 'exec 3<>/dev/tcp/gmail-smtp-in.l.google.com/25 && head -c 3 <&3' && echo " port 25 is open" || echo "port 25 is blocked"
```

`220 port 25 is open` means **own server** works. `port 25 is blocked` means you need an **exit server** (step 5). After setup, `aliaszero doctor` runs the same check against your own mailbox's servers, through the tunnel or proxy if you set one.

## 2. Make the DKIM key

The installer does this for you. By hand:

```sh
sudo aliaszero dkim-key /etc/aliaszero/dkim.pem
sudo chown root:aliaszero /etc/aliaszero/dkim.pem && sudo chmod 0640 /etc/aliaszero/dkim.pem
```

It prints a TXT record for `aliaszero._domainkey` on each of your domains. Add it at your DNS provider.

With an RSA key, each forward of customer mail also carries an ARC set (RFC 8617), signed with the same key. It records how the incoming mail checked out at your inbound edge (DKIM, SPF and DMARC) before AliasZero rewrote it, so your mailbox provider can see that result. Nothing extra is needed in DNS. An Ed25519 key signs DKIM only, since common ARC checkers take RSA only. Mail sent through an SMTP relay has no ARC set, because the relay signs it.

### Rotate the DKIM key

M3AAWG's DKIM key rotation practice asks for a new key at least every six months. AliasZero rotates with a second selector, so no mail goes out with a signature that nobody can check:

Rotate an RSA key to a new RSA key. A move to Ed25519 drops the ARC set from forwards, and a receiving server that can't check Ed25519 then sees no DKIM signature it can verify. `aliaszero doctor` warns about that switch.

1. Make the new key under a new selector and publish the TXT record it prints:

   ```sh
   sudo aliaszero dkim-key --selector aliaszero-202612 /etc/aliaszero/dkim-202612.pem
   sudo chown root:aliaszero /etc/aliaszero/dkim-202612.pem && sudo chmod 0640 /etc/aliaszero/dkim-202612.pem
   ```

2. Add both lines to the settings file and restart. Every mail now carries two DKIM signatures, one per key (RFC 6376 section 4.2 allows more than one), so it passes whichever record a receiving server sees:

   ```text
   ALIASZERO_DKIM_KEY_NEXT=/etc/aliaszero/dkim-202612.pem
   ALIASZERO_DKIM_SELECTOR_NEXT=aliaszero-202612
   ```

3. Run `sudo aliaszero doctor` until it says the record for `aliaszero-202612` matches on every domain.
4. Make the new key the current one: set `ALIASZERO_DKIM_KEY=/etc/aliaszero/dkim-202612.pem` and `ALIASZERO_DKIM_SELECTOR=aliaszero-202612`, remove the two `_NEXT` lines and restart.
5. Keep the old record in DNS for 7 to 30 days, since mail signed with it may still be checked. Then empty its key so it can't be used again, and keep the name: publish `v=DKIM1; p=` at `aliaszero._domainkey` (RFC 6376 section 3.6.1). Delete the old key file.

Give the next rotation a new dated selector too, such as `aliaszero-202706`, and never go back to an old name. With a reused name, a server that still has the old record cached fails new mail, and mail signed with the old key stops checking out.

## 3. Publish SPF

The SPF record of each domain must list the public IP that mail leaves from: this machine for an own server, the exit VPS for an exit server. With nothing else sending for the domain:

```text
example.com.  TXT  "v=spf1 ip4:203.0.113.10 -all"
```

If other services send for the domain too, add `ip4:` to the record you have. A domain may have only one SPF record. Start DMARC at `p=none` and raise it once reports look clean.

## 4. Set reverse DNS and the EHLO name

Large mailbox providers refuse or bury mail from an IP address without reverse DNS. Set the reverse DNS (PTR) of the sending IP to a host name such as `mail.example.com`, and add an A record that points that name back to the same IP. Most hosts set PTR in their control panel, some by a support ticket. Then tell AliasZero to use that name in EHLO:

```text
ALIASZERO_EHLO_NAME=mail.example.com
```

When mail leaves from another IP than the EHLO name's own address, such as an exit server or a NAT, list that IP too. Receiving servers look up the PTR of the IP that connects to them:

```text
ALIASZERO_EXIT_IP=203.0.113.25
```

When the machine has both IPv4 and IPv6, mail may leave over either, and each needs its own reverse DNS. `aliaszero doctor` warns about this when neither setting below is set. Either set PTR for both, or hold delivery to one family, and to one address if it has several:

```text
ALIASZERO_DIRECT_IP_FAMILY=ipv4
ALIASZERO_DIRECT_SOURCE_IP=203.0.113.10
```

Run `sudo aliaszero doctor`. It checks the DKIM record, the SPF record, port 25 and reverse DNS. For reverse DNS it checks the EHLO name's addresses, each `ALIASZERO_EXIT_IP`, and the IP the probed mail server reports seeing, when it reports one.

## 5. Exit server

AliasZero stays where it is. Only its outgoing port 25 goes through a WireGuard tunnel to a small VPS that allows port 25, and leaves from there. Incoming mail does not change.

### Pick a VPS

Any small Linux VPS works if its host allows outgoing port 25 and lets you set reverse DNS. Many low-cost hosts open port 25 on request. DartNode is one example: its help page says port 25 is "disabled until requested" on all services, IPv4 and IPv6, and opened from **SMTP Request** in its dashboard, and it recommends a matching PTR record ([DartNode's page](https://help.dartnode.com/faq/can-i-send-smtp-traffic-using-my-vps)). Ask for port 25 before you start, then do step 4 for the VPS's IP.

### The tunnel

Install WireGuard on both machines (`sudo apt install wireguard nftables`) and make a key pair on each with `wg genkey | tee private.key | wg pubkey > public.key`. The examples use `10.8.0.1` for the exit and `10.8.0.2` for the AliasZero machine. Change `eth0` to each machine's own network interface (`ip route get 1.1.1.1` shows it).

On the **exit VPS**, `/etc/wireguard/wg0.conf`. It forwards only port 25 from the tunnel and nothing else:

```ini
[Interface]
Address = 10.8.0.1/24
ListenPort = 51820
PrivateKey = <exit private key>
PostUp = sysctl -w net.ipv4.ip_forward=1
PostUp = nft -f /etc/wireguard/exit25.nft
PostDown = nft delete table inet exit25

[Peer]
PublicKey = <AliasZero machine public key>
AllowedIPs = 10.8.0.2/32
```

`/etc/wireguard/exit25.nft`:

```text
table inet exit25 {
  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state established,related accept
    iifname "wg0" oifname "eth0" tcp dport 25 accept
  }
  chain postrouting {
    type nat hook postrouting priority srcnat;
    ip saddr 10.8.0.0/24 oifname "eth0" masquerade
  }
}
```

Open UDP 51820 in the exit's firewall, then `sudo systemctl enable --now wg-quick@wg0`.

On the **AliasZero machine**, `/etc/wireguard/wg0.conf`. `Table = off` keeps all other traffic on its normal route. The rules mark outgoing port 25 and send only that through the tunnel:

```ini
[Interface]
Address = 10.8.0.2/24
PrivateKey = <AliasZero machine private key>
Table = off
PostUp = sysctl -w net.ipv4.conf.all.rp_filter=2
PostUp = nft -f /etc/wireguard/via25.nft
PostUp = ip rule add fwmark 0x25 table 125 && ip route add default dev wg0 table 125
PostDown = ip rule del fwmark 0x25 table 125; nft delete table inet via25

[Peer]
PublicKey = <exit public key>
Endpoint = <exit public IP>:51820
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
```

`/etc/wireguard/via25.nft`. If the exit has no IPv6, the last rule makes IPv6 port 25 fail at once, so AliasZero uses IPv4:

```text
table inet via25 {
  chain output {
    type route hook output priority mangle; policy accept;
    meta nfproto ipv4 tcp dport 25 meta mark set 0x25
    meta nfproto ipv6 tcp dport 25 reject with tcp reset
  }
  chain postrouting {
    type nat hook postrouting priority srcnat;
    oifname "wg0" masquerade
  }
}
```

Then `sudo systemctl enable --now wg-quick@wg0` and run the port 25 check from step 1 again. It should now say open. `sudo aliaszero doctor` should too. AliasZero needs no setting for this: the tunnel carries port 25 for it.

### Or a SOCKS5 proxy

If you can't change routing on the AliasZero machine, run a SOCKS5 proxy on the exit VPS, bound to the tunnel address only (for example Dante or microsocks listening on `10.8.0.1:1080`), and set:

```text
ALIASZERO_SOCKS5=10.8.0.1:1080
```

`socks5://user:password@host:port` works too. Only port 25 connections use the proxy. Bind it to the tunnel and never to the public IP, or anyone could send mail through it.

### Hosts that block port 25

What their own pages say:

| Host | Port 25 out | How to open it |
| --- | --- | --- |
| Microsoft Azure | Blocked on every subscription type except Enterprise Agreement and Microsoft Customer Agreement for enterprise. Enterprise Dev/Test is blocked by default. | Dev/Test can ask through Diagnose and Solve in the portal. For other types, read the page. [Microsoft's page](https://learn.microsoft.com/en-us/troubleshoot/azure/virtual-network/troubleshoot-outbound-smtp-connectivity) |
| Google Cloud | Blocked to addresses outside your network, with some projects as exceptions. | Read the page for the exceptions. [Google's page](https://docs.cloud.google.com/compute/docs/tutorials/sending-mail) |
| AWS EC2 | Blocked by default for accounts not on an allow list. | Fill in AWS's request form, one per region. [AWS's page](https://repost.aws/knowledge-center/ec2-port-25-throttle) |
| DigitalOcean | Ports 25, 465 and 587 blocked on Droplets. | Read the page for the current rule. [DigitalOcean's page](https://docs.digitalocean.com/support/why-is-smtp-blocked/) |
| Hetzner Cloud | Ports 25 and 465 blocked on all cloud servers. | After a month and the first paid invoice, send a limit request. [Hetzner's page](https://docs.hetzner.com/cloud/servers/faq/) |
| Vultr | Blocked on new instances. | Support ticket, judged case by case. [Vultr's page](https://docs.vultr.com/support/products/compute/instances/why-is-smtp-blocked) |
| DartNode | Disabled until requested, on all services, IPv4 and IPv6. | SMTP Request in the dashboard. [DartNode's page](https://help.dartnode.com/faq/can-i-send-smtp-traffic-using-my-vps) |
| Akamai (Linode) | Ports 25, 465 and 587 restricted on some accounts made after November 5, 2019. | Ask support to lift the restriction, with your use case and the domains you send from. [Akamai's page](https://techdocs.akamai.com/cloud-computing/docs/send-email) |
| Oracle Cloud | Port 25 blocked for tenancies made after June 23, 2021. | Open a service limits request for an exemption. [Oracle's note](https://docs.oracle.com/en-us/iaas/releasenotes/changes/f7e95770-9844-43db-916c-6ccbaf2cfe24) |
| OVHcloud | Blocked on Public Cloud instances. Open by default on VPS and dedicated servers, where its anti-spam system can block one IP after spam. | Read the page. [OVHcloud's page](https://docs.ovhcloud.com/en/guides/bare-metal-cloud/dedicated-servers/mail-sending-optimization) |
| IONOS | Blocked by default. | Call customer service once the server has a fixed domain name, reverse DNS that points to it and an SPF record. [IONOS's page](https://www.ionos.com/help/server-cloud-infrastructure/firewall-policies/unblocking-port-25-for-sending-emails/) |
| Scaleway | Ports 25, 465 and 587 blocked by default on Instances. | Tick **Enable SMTP** in the Instance's security group. [Scaleway's page](https://www.scaleway.com/en/docs/instances/how-to/send-emails-from-your-instance/) |
| Render | Port 25 blocked on every service. Ports 465 and 587 blocked on free web services, open on paid plans. | Use an SMTP relay on 465 or 587 from a paid plan. [Render's page](https://render.com/docs/outbound-connections) |
| Railway | SMTP only on the Pro plan and above. | Move to Pro and redeploy the service. [Railway's page](https://docs.railway.com/networking/outbound-networking) |

DigitalOcean blocks ports 465 and 587 as well as 25, so the SMTP relay on its usual ports doesn't work from a Droplet either ([DigitalOcean's note](https://docs.digitalocean.com/notes/2025/smtp-port-blocks)). Port 2525 works for some accounts and not for others, so don't count on it. Send through an exit server on another host, as in step 5. [Set up on any host and sending service](setup-any-host.md#1-check-which-ports-the-host-lets-out) shows how to test each port from your own server.

These were read in December 2026. Hosts change their rules, so check your own host's page.

## 6. DANE (optional)

Some receiving domains sign their DNS with DNSSEC and publish TLSA records for their mail servers. To check them, run a validating resolver on the AliasZero machine, such as Unbound (`sudo apt install unbound`, it validates by default), and set:

```text
ALIASZERO_DANE_RESOLVER=127.0.0.1:53
```

The resolver must be on the same machine (a loopback address), because AliasZero trusts its "validated" flag and that flag is not protected on the network (RFC 7672 section 2.1.1). Another address is refused unless `ALIASZERO_DANE_RESOLVER_REMOTE=on` says the path to it is secured.

While the resolver is down, mail to a domain that needs the DANE check waits. To keep it moving, run a second validating resolver on the same machine and list both, up to three:

```text
ALIASZERO_DANE_RESOLVER=127.0.0.1:53,127.0.0.1:5353
```

A second Unbound can listen on another port with `interface: 127.0.0.1@5353` in its own configuration file, with its own `auto-trust-anchor-file` so it validates. The next resolver is asked only when one gives no answer or SERVFAIL. An answer without the "validated" flag is final, so every resolver in the list must validate. A validating resolver answers SERVFAIL for a forged answer, so once one does, a later answer counts only when it is validated, and otherwise the mail waits. `aliaszero doctor` checks each one and fails on one that does not validate.

AliasZero then asks it for the MX and TLSA records with the DNSSEC bit set. Where the answer is validated and has usable records (DANE-EE or DANE-TA), that host's certificate must match them, and an MTA-STS policy never overrides a failed DANE check (RFC 8461 section 2). The domain's MTA-STS policy is still read: an MX host without TLSA records must pass its CA-checked certificate rule, and under `enforce` only the hosts the policy lists are tried, the way Stalwart's own delivery does it. A failed DNSSEC check is a temporary failure, so that mail waits in the queue.

## 7. TLS reports (optional)

A receiving domain can ask senders for a daily report on how their TLS connections went, through a `_smtp._tls` TXT record (SMTP TLS Reporting, RFC 8460). With own server or exit server sending, turn the reports on with:

```text
ALIASZERO_TLSRPT=on
```

AliasZero then counts each delivery to such a domain as a success or a failure with its RFC 8460 result type, such as `starttls-not-supported` or `certificate-expired`, under the MTA-STS or DANE policy it used. Once a UTC day is over, it sends that domain one report: by HTTPS POST where the record lists an `https` address, and by mail to every `mailto` address otherwise. Report mail comes from `tls-reports@` your domain, carries the DKIM signature over the `TLS-Report-Domain` and `TLS-Report-Submitter` fields, and goes out even where the receiving server's TLS fails, as RFC 8460 section 3 asks. Counts are kept sealed in the database until a report goes out, and a report that cannot be delivered is tried again on the usual timing and then dropped. Set `ALIASZERO_TLSRPT_CONTACT` to the contact you want in each report. Unset, it is the reports' own From address.

## Moving from 1.x

A 1.x settings file keeps sending through its SMTP relay, since it has no DKIM key. To add own server or exit server, do steps 1 to 5 first, then add `ALIASZERO_DKIM_KEY` and restart. With the SMTP lines kept, the relay is the fallback. Set `ALIASZERO_SEND=direct` to never use it. `ALIASZERO_SMTP_IDEMPOTENCY` and `ALIASZERO_EVENTS_SECRET` from earlier 2.0 builds are ignored, and the doctor lists them so you can remove them.

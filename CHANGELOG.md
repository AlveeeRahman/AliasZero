# Changelog

Changes that matter to someone running AliasZero. Every release is built from `main` and listed on the [releases page](https://github.com/AlveeeRahman/AliasZero/releases).

## 2.2.3 (2026-12-28)

Version 2.2.3 adds the optional mail shield, which forwards a rebuilt, clean copy of every customer mail, and hardens it against crafted mail. It also adds optional safe copy, which keeps a sealed copy of mail that could not be delivered. Both are off by default, so a 2.2.2 settings file forwards mail exactly as before. Subject start, `reply+` addresses and encrypted mail work as in 2.2.2.

- New, optional and off by default: the [mail shield](docs-src/mail-shield.md). With `ALIASZERO_SHIELD=on`, AliasZero rebuilds every customer mail and its attachments from their harmless parts and forwards the clean copy right away. It does not need to know an attack to leave it behind. When something was left out, the original is kept for 30 days and `aliaszero release` sends it to you. `watch` changes nothing and only reports. Scripts and forms in the text of a mail are left out without a note, because mail apps never run them.
- The shield reads each mail in a locked process of its own, without settings, keys, files or network. A mail that makes it crash or hang can't stop AliasZero, and you are told. `aliaszero.service` gets `OOMPolicy=continue` for this, so install the new unit file too.
- PDF files are read token by token, the way a PDF reader reads them, so words inside strings and comments, a fake end of a stream, a fake encryption entry and objects packed in object streams can't hide scripts and automatic actions. A PDF that is encrypted with an empty password opens in every reader without a question, so it is opened, checked and cleaned like any other. A PDF whose actions can't be switched off safely goes to the scan room, or is taken out.
- A file whose name opens it as a web page (HTML, SVG, XML and similar) is always rebuilt as one, or comes as a plain file of the same content. Plain XML data, such as an e-invoice, keeps its name.
- Signed mail is passed on as it came only when nothing had to change. When a picture was drawn again or anything was taken out, you get the clean copy, because anyone can label a mail as signed.
- Word, Excel and PowerPoint parts are checked by what they are, not by their names, and fields, formulas and template links are found under any namespace prefix. Old Excel 4 macro sheets are found by their type too.
- A part of a mail that can't be read is taken out with a note, and the rest of the mail arrives. A very long text comes as a plain text file.
- WEBP, BMP and TIFF pictures are drawn again here as PNG. Old Office files without macros and binary workbooks without macros arrive with a note instead of being held.
- The shield puts a note on a mail with several signs of an attack. It works from the first mail on, rarely labels ordinary mail, learns what is ordinary for you, and never holds a mail back. It learns only from mail whose sender's domain vouched for it and that needed no cleaning, a few mails a day.
- The kept originals have a space of their own. When it is full, a mail that lost a file waits at the sender's server, which tries again, and a mail that only lost parts of its text arrives clean without a kept original. Nothing harmful passes and nothing is lost. The space is shared fairly between the domains of the senders, so one of them can't use it up for everyone else.
- Held mail now counts against each sender's hourly limits, as forwarded mail does, and the folder of held mail has a size limit of its own, shared fairly between the domains of the senders. When it or a domain's share of it is full, the sender's server is asked to try again later.
- A reply is refused, and only you are told, when an attached file or a block of encoded text in it shows your private address, for example in a PDF's or Word file's author field, a picture's text fields or the text a PDF prints.
- With `ALIASZERO_LEAK_POLICY=block`, a reply whose hidden preamble or epilogue (text mail apps don't show) names your private address is now refused like any other. With the default `rewrite`, that text is still left out, as before.
- New `aliaszero dmarc FOLDER` reads your DMARC reports, says in plain words who sent mail in your name, and when a stricter rule is safe.
- The docs show how to limit an Amazon SES key to sending mail from your own domain.
- New `ALIASZERO_SCANROOM_CMD` leads to a scan room on a second machine. Documents that can't be made safe on the AliasZero server are opened there in a locked container, and a PDF with pictures of their pages follows by mail. A document that crashes the reader rings an alarm. The documents that wait together share one time limit. When it runs out, the mail stays held, you get a note, and the container is removed. When the room can't be reached, AliasZero waits longer between tries, and in the end sends you the document as it came, labelled "Not checked". `SCANROOM_BUSY_CHECK` keeps a shared scan machine on while another job runs.
- New, optional and off by default: [safe copy](docs-src/safe-copy.md). With `ALIASZERO_SAFE_COPY=dir`, mail that AliasZero had in hand and could not deliver is kept as a copy sealed to your offline recovery key and signed by the server, so you can open it and send it again later. That is a customer's mail your provider refused, a reply or start mail that was refused, and mail the delivery queue gave up on. Mail that AliasZero refused on purpose, such as spam or a blocked sender, is not kept. `both` and `post` also send each copy to your own HTTPS endpoint, such as a WordPress site or your own server, signed the way Standard Webhooks describes. `aliaszero safe` lists, opens, sends again and deletes the copies, and a copy can be sent again without bringing the recovery key to the server. A copy is removed by itself once a later try of the same mail gets through. A mail as received that is sent again goes through every check once more, so the relay does not deliver it a second time when a later try already arrived.
- `ALIASZERO_DANE_RESOLVER` and `ALIASZERO_PIPE_RESOLVER` take a list of up to three validating resolvers, asked in order, so DANE and internal encryption keep working when one of them is down. Each one must still be on this machine unless the `_REMOTE` setting allows another. Once one answers SERVFAIL, which a validating resolver gives for a forged answer, a later answer counts only when it is validated, so a resolver that does not validate can't turn a forgery into "no DANE". `aliaszero doctor` checks that each one answers and fails on one that does not validate.
- The list of sealed messages already opened is now kept in the database, so a copy that comes again after a restart is still dropped. Only mail that was forwarded, sent or held is listed, and each sender's domain may hold at most as much of the list as is still free.
- Owner replies are checked harder for your private address: in every charset, in HTML as the customer sees it, and in sub-addresses of your mailbox in Reply-To and Cc. Mail from you is recognised only after its DKIM signature is checked. Mail links that the shield rewrites never write from your own address.
- The mail shield reads more kinds of files to the end: zip, tar and gzip archives, old workbooks and Outlook items, the HTML, MHT and RTF parts that Word documents carry, and text and CSV files that would fetch or run something. A file whose name lies about its content, or that is two kinds of file at once, is rebuilt or taken out. Only real PGP/MIME and S/MIME structures pass untouched. Hidden text, look-alike characters in links and invisible characters in the Subject are found more often.
- Sender limits count by registrable domain, so many subdomains of one domain share one limit. Mail with an empty sender that is not a delivery report is refused, a mail loop from your own domain is dropped, and bounces in more formats reach you.
- A customer's mail sent twice is recognised by its sender and content, not only by its Message-ID.
- The HTTP server shares its connections fairly between sources, also behind a proxy, and limits a proxied request whose client address can't be read.
- The work that a stranger's mail can cause is bounded: DKIM checks, the attachments of one reply unpacked together, and SPF lookups.
- Mail hosting with Stalwart turns on its checks against forged mail, refuses SPF records that let anyone send, keeps hosted mailboxes from saving filter scripts, and checks again that a domain is still yours.
- The clients keep the size limits of RFC 5321, refuse a sender on your support domain and compare addresses the same way as the server.
- The database gets six new tables. Versions 2.2.1 and 2.2.2 can still read it, so you can go back.
- Internal encryption (designs A and B) is stricter. A domain's kept policy now also holds through DNS trouble, also right after a restart, so a failed or faked DNS answer no longer sends mail unsealed. DANE counts only when the record that names the other server is DNSSEC-signed too, and when DANE and the policy disagree or the signed zone gives a bad answer, mail waits instead of going unsealed. Sealed mail from a domain that publishes a key must be signed. A copy of a sealed message that was already opened is dropped, the sealed part is padded, and each message's ML-DSA signature uses fresh randomness. Sealing keys now last 30 days, with a new one made 10 days ahead, so a copied key opens less recorded mail. Keys made by older versions keep working until they expire.
- Mail that a Line peer hands over must carry a From address in that peer's own domain, as its envelope sender already does.
- Designs A and B work only when both sides run AliasZero. Mail to everyone else takes the normal path, as before.
- The Python, PHP, Ruby, Go, JavaScript and WordPress clients read 2.2.3. Their helpers for the Subject start and the start address refuse an address longer than mail allows before they check it.

## 2.2.2 (2026-12-25)

Version 2.2.2 makes AliasZero work with more sending services and adds an optional endpoint for their delivery events. A 2.2.1 settings file and database work unchanged, and the Email Worker stays as it is. Amazon SES, Resend and SMTP hosts AliasZero doesn't know are sent to exactly as in 2.2.1.

- AliasZero now knows Postmark, Mailgun, SendGrid, Brevo, Zoho ZeptoMail, Mailtrap and SMTP2GO by their SMTP host, as well as Amazon SES, Resend and Mailjet. For each one it knows which ports start with TLS, which DNS records `aliaszero doctor` can check and, for most of them, which refusals are about your account. Each fact comes from the service's own documentation.
- With Postmark, replies keep their Message-ID. Postmark replaces the Message-ID of every mail sent over SMTP unless the mail carries `X-PM-KeepID: true`, and AliasZero now adds that header, so replies stay in the customer's thread.
- Mail through Postmark and SendGrid carries AliasZero's own id in a field the service sends back in its delivery events: `X-PM-Metadata-aliaszero-msgid` for Postmark and the unique argument `aliaszero_msgid` in `X-SMTPAPI` for SendGrid. It holds the mail's Message-ID and nothing about the customer, and it is added only when `ALIASZERO_EVENTS_SERVICE` names that same service and the Message-ID is a plain one, so a 2.2.1 settings file sends no new header.
- New, optional and off by default: delivery events. With `ALIASZERO_EVENTS_SERVICE` set to `resend`, `postmark`, `mailgun` or `sendgrid`, AliasZero takes that service's webhook at `POST /events/SERVICE`. Every request needs HTTP Basic auth with a password of at least 32 characters, and for Resend, Mailgun and SendGrid the service's own signature too. A permanent bounce, a spam complaint or a suppression for a customer's address stops later replies and start mails to that address, and you get one short note about it. An event about your own mailbox stops nothing and is listed in `aliaszero failures`, and an event about a mail that went to several people in one transaction stops no one. An event seen before is ignored, and one that could not be recorded is taken again when the service retries it. Behind a proxy on the same host, set `ALIASZERO_TRUSTED_PROXIES` too, and `aliaszero doctor` warns when it is missing. `ALIASZERO_EVENTS_SECRET` from earlier 2.0 builds still turns nothing on. See [Delivery events](docs-src/http-api.md#delivery-events).
- When SendGrid, Mailgun, Brevo, Zoho ZeptoMail, Mailtrap or SMTP2GO refuses a mail because of your account or your sending domain, for example a domain that is not verified there, the customer's mail now waits and is tried again instead of bouncing. A 552 answer that a service's own text calls a used-up allowance is no longer read as a mail that is too large. These rules follow the SMTP host alone, so they apply to a 2.2.1 settings file too, with no new setting.
- SMTP2GO's ports 8465 and 443, where TLS starts with the connection, now work.
- `aliaszero doctor --json` prints its checks as JSON Lines, one `{"level","message"}` object per check and a last `{"result":"pass"}` or `{"result":"fail"}`, for a script or an AI agent. The exit status is the same as without it.
- `install.sh --smtp-port` takes any port your service names, such as 2525, where before it took only 465 or 587.
- The docs have a new page, [Set up on any host and sending service](docs-src/setup-any-host.md), that tests which ports your host lets out and checks each step. [Sending mail](docs-src/sending.md) has a section for each service with its settings, DNS records and how late bounces reach you, more hosts in the table of hosts that block mail ports, and `AGENTS.md` has the same setup as steps for an AI agent.
- Amazon SES and Resend have carried real mail through AliasZero. The other services follow their own documentation and were tested against test servers. If you use one of them, please try 2.2.2 and tell us what worked in a GitHub issue.
- The Python, PHP, Ruby, Go, JavaScript and WordPress clients read 2.2.2. Nothing in the clients changes.

## 2.2.1 (2026-12-25)

Version 2.2.1 makes AliasZero work cleanly with Amazon SES as the SMTP relay. There are no new settings, and the database and the Email Worker stay as they are.

- With Amazon SES as the SMTP relay, a reply that bounces later now reaches you. SES puts its own Message-ID on every mail, so the report matched no conversation and was dropped. Replies and start mail sent through an SES host now leave with a bounce address, SES mails the report there, and AliasZero passes it on to you with the report attached. Answers from a mail system that are no readable report, such as a plain text bounce, reach you the same way.
- When Amazon SES pauses your account or your domain is no longer verified there, a customer's mail now waits and is tried again. Before, it bounced for good.
- When a customer's mail is refused for good on its way to you, you now get a note with the sender, the Subject and the answer. Amazon SES does this for file types such as `.exe` and `.js`. The server that sent the mail is told as before, and now also hears when SES refused it for an attachment.
- A held mail that you release and that is then refused for good stays held instead of being deleted.
- A bounce note that is refused because of what is attached now comes without the attachment instead of not at all.
- `aliaszero failures` now lists a bounce report that names your own mailbox.
- A note about a bounce now names the address you wrote to, also when that mail was sent on to another one. If the note can't go out for a moment, the report is taken again later instead of being lost.
- A message the relay could not take for a moment is no longer answered as a duplicate when it comes again within the same second.
- Port 2465, the second TLS port of Amazon SES, now works.
- A bounce report that names an international domain in its ASCII form (`xn--`) is now matched to its conversation.
- `aliaszero doctor` knows Amazon SES. It no longer warns that it can't find the DKIM key, and prints `note` lines that say what to check in the SES console.
- The docs have [setup steps for Amazon SES](docs-src/sending.md#amazon-ses), with a way for SES to tell you directly when your own mailbox bounces, and they now present the Subject start as the standard way to write first. Its format is the same as before.
- The Python, PHP, Ruby, Go, JavaScript and WordPress clients read 2.2.1. Nothing in the clients changes.

## 2.2.0 (2026-12-17)

Version 2.2.0 adds optional mail hosting with a Stalwart backend and brings together the fixes for mail held by the daily sending limit.

- New, optional and off by default: mail hosting. With `ALIASZERO_MAILHOST=stalwart`, AliasZero drives a [Stalwart](https://stalw.art) server you run. `aliaszero mailhost customer NAME` prints a private panel link for a customer. In the panel they add a domain, prove they own it with a TXT record, and make mailboxes once the domain's MX, SPF, DKIM and DMARC records are right. A domain is added to Stalwart only after its owner is proven. The check wants one SPF record that ends in `-all` or `~all`, every DKIM key Stalwart made, and one DMARC record with `p=reject` or `p=quarantine`. MTA-STS, TLS reporting and the records mail apps use to find the server are listed as optional. `aliaszero mailhost customers` and `aliaszero mailhost ping` list customers and test the link to Stalwart. The panel runs beside the relay, and a problem with it never stops the relay. Mail hosting is new and open for testers, including reading hosted mailboxes in Gmail or Outlook. If you try it, please tell us what worked and what didn't in a GitHub issue. See [Mail hosting with Stalwart](docs-src/mail-hosting.md).
- The daily sending limit is now one total for forwards to you and your own replies and starts, so the total never passes your sending service's daily allowance. Forwards stop a little before the total, so part of it is always kept for your replies. If you set `ALIASZERO_DAILY_SEND_LIMIT` with the old separate counts in mind, the same number now covers both.
- When the daily sending limit holds back your replies or forwards, AliasZero sends you one note about it, at most once a day for each, instead of leaving only a temporary error at your mail provider. The held mail still goes out on its own once the count drops.
- The Email Worker logs the relay's own reason with the status, for example `503: sending limit reached`, so a held message can be told apart from an outage. Only the relay's short JSON reason is read, never a proxy's page.
- The default daily sending limit is lower, so a new setup stays inside the daily allowance of common free sending plans. If you set `ALIASZERO_DAILY_SEND_LIMIT` yourself, nothing changes.
- Troubleshooting covers `421 4.3.0 Upstream error` from Cloudflare, and the configuration page says to keep `ALIASZERO_DAILY_SEND_LIMIT` within your sending service's daily allowance.
- CI now runs a full reply round trip on every build: a customer's mail comes in, reaches the owner with a `reply+` address, and the owner's reply leaves from `support@` over TLS with nothing of the owner in its headers. The check fails loudly on any temporary error or a held send, and it checks that hitting the limit always sends the owner a note.
- When the sending service itself refuses the relay (its greeting, sign-in or `MAIL FROM` answer is an error), the mail is kept and tried again later instead of bouncing, and the owners get one note a day about it. Only a refusal of the recipient or the message still bounces.
- Held Outlook start mail over the confirmation-note cap now waits and is tried again later instead of bouncing.
- With own server or exit server, the delay and failure notices are standard delivery reports (RFC 3464), sent with an empty envelope sender so they can't bounce back and loop. Queue tries follow the usual mail server timing (RFC 5321 section 4.5.4.1), and three new settings, `ALIASZERO_QUEUE_FIRST_RETRY`, `ALIASZERO_QUEUE_MAX_RETRY_GAP` and `ALIASZERO_QUEUE_GIVE_UP`, change it. Mail to your own owner mailboxes that the owner's server refuses outright stops, keeps its copy and sends one notice. New `aliaszero queue retry ID` tries it again.
- With own server or exit server, a late bounce of an owner's reply now reaches that owner. Each recipient's copy of a reply leaves with a bounce address of its own, so the delivery report is matched to its conversation and recipient, passed on as a short note with the report attached, and the failed address is held back from later sends.
- Duplicate checks now go by support address and Message-ID together. One message sent to both `support@` and `founder@` reaches both owners, and a repeat to the same address is still dropped.
- Mail hosting: a domain name is only reserved once its owner is proven. Two customers can claim the same name, the first to publish the ownership record wins, and an unproven claim is dropped after a while. Databases from earlier versions are updated by themselves on first start.
- Mail hosting DNS check: the mail server must have the lowest MX number on its own (a backup MX passes with a note), the DMARC policy is read wherever `p=` sits in the record, and `p=none` now passes with a note instead of holding the domain back.
- Each forward to the owner now has a Message-ID of its own, with the customer's id last in References. A mailbox that already held the customer's id, for example the same mail sent to two support addresses, no longer drops the second forward, and the owner's reply still answers the id the customer knows.
- A forward's conversation is saved before the send. A database error now stops before anything goes out, so a retried delivery is never forwarded twice, and a failed send leaves nothing behind.
- A delivery report about a forward is no longer taken for a report about the owner's own reply.
- The DMARC check follows RFC 9989, which replaced RFC 7489. A record without a valid `p=` but with a `rua=` report address counts as `p=none` and gets a note, and test mode (`t=y`) gets the same kind of note as a `pct` below 100.
- The setup guide says where a late bounce goes in each sending mode.
- A delivery report to a bounce address is still passed on when a mail system in between puts a mailer-daemon or postmaster address in place of the empty sender.
- A mail that carries more than one Authentication-Results header in Cloudflare's name counts as a DMARC fail, because a sender wrote one of them (RFC 8601 section 5).
- With your own server, a mail server that refuses the session (its greeting, EHLO or MAIL FROM) no longer stops the delivery. AliasZero tries the domain's next MX, as RFC 5321 section 5.1 says. Only a refusal of the recipient or the message itself is final. When every MX refuses the session, the mail bounces instead of waiting in the queue.
- With your own server, each mail AliasZero sends carries one Received line for its own hop, as RFC 5321 section 4.4 asks. It names only your server, not the hops before it.
- AliasZero reads the size limit a mail server names in EHLO and gives the message size in MAIL FROM (RFC 1870). A message over that limit bounces at once with 552 5.3.4, before any of it is sent, and is not retried.
- aliaszero doctor checks forward-confirmed reverse DNS for every IP mail leaves from: the EHLO name's addresses, each IP in the new `ALIASZERO_EXIT_IP`, and the IP the probed mail server reports seeing. Each must have a PTR record that names the EHLO name, and the name must resolve back to it.
- With your own server, MTA-STS policies are kept in the database until their max_age runs out (RFC 8461 sections 3.2 and 3.3), so a restart no longer forgets them. A cached policy is fetched again once a day before it runs out, as section 3.3 suggests, and a failed refresh keeps the cached one and is logged. A policy with `max_age: 0` is accepted, as section 3.2 allows, and is used for that delivery only. The domain and the policy are sealed like the rest of the database.
- Mail from one sender domain has its own hourly limit, so many made-up addresses at one domain can't get round the per-customer limit. The domain is the one DMARC proved (the From domain, when it is the domain Cloudflare checked) or SPF proved (the envelope sender's domain), and customer mail with more than one From header is refused (RFC 5322 section 3.6), so a sender can't use up another domain's hour, such as a big mail provider's, by putting that domain in its envelope. Mail that proved neither has its own lower count. `ALIASZERO_DOMAIN_RATE_PER_HOUR` and `ALIASZERO_DMARC_FAIL_RATE_PER_HOUR` set them, `0` turns either off.
- Own-server delivery seals each forward of customer mail with an ARC set (RFC 8617) that records the inbound edge's DKIM, SPF and DMARC result, signed with the RSA DKIM key and folded to lines of at most 78 characters, the signed header list included. An outside checker (dkimpy) verifies it in CI.
- DKIM key rotation with two selectors. New `ALIASZERO_DKIM_KEY_NEXT` and `ALIASZERO_DKIM_SELECTOR_NEXT` sign every mail with the new key as well as the current one until you switch, and doctor checks both records and warns when an RSA key would rotate to Ed25519, which drops ARC. The steps follow M3AAWG's rotation practice, with a new dated selector each time.
- Own-server delivery writes its own DKIM-Signature (RFC 6376) for RSA and Ed25519 (RFC 8463) keys and folds it to lines of at most 78 characters, the signed header list included, so replies that sign many headers stay within the line limit. The same outside checker (dkimpy) verifies it in CI.
- Own-server delivery checks DANE and MTA-STS per MX host. The MTA-STS policy is read even when some hosts have DANE records, so a host without them still needs a trusted certificate under an `enforce` policy (RFC 8461 sections 2 and 4.2).
- The Authentication-Results reader skips comments and quoted strings before it splits the header at ";" (RFC 8601 section 2.2), so a sender's text inside a comment can't turn the edge's `dmarc=fail` into a pass.
- Delivery notices follow RFC 3464 more closely: Diagnostic-Code is written only when the receiving server sent an SMTP reply, and a new Remote-MTA field names the mail server that failed. A connection or TLS failure is described in the notice text instead.
- The mail hosting panel shows the settings a customer types into a mail app for each verified domain: IMAP on 993 and sending on 465 with SSL/TLS, or 587 with STARTTLS, and the full address as user name. The mail hosting guide lists the same, with the SRV records that let mail apps find them.
- Mail hosting: each hosted mailbox has its own sending limit, so one mailbox can't use up the server's sending name. AliasZero keeps one throttle in Stalwart keyed on the signed-in account, which Stalwart checks at MAIL FROM for SMTP and for JMAP sends. The panel makes no mailbox until that throttle is in place. Set it with `ALIASZERO_MAILHOST_SENDS_PER_HOUR`.
- Own server and exit server sending can send SMTP TLS Reporting reports (RFC 8460), off by default. With `ALIASZERO_TLSRPT=on`, each delivery to a domain that publishes a `_smtp._tls` record is counted under its MTA-STS or DANE policy, and one report a day goes to that domain by HTTPS or DKIM-signed mail, the way Stalwart sends its own.
- A Line message the peer had already accepted could be reported as failed when the peer's stop-reading signal arrived before the client closed the stream, so the queue sent it again. The client now goes by the peer's answer once the whole message is written.
- One forged delivery report can no longer stop replies to a customer. A report is used only for the conversation's own addresses, matched by Final-Recipient or Original-Recipient. AliasZero stops an address only when a second report to the conversation's bounce address says it failed again at least a day after the first (RFC 3464 section 4.1 and appendix C), and only a few addresses a day. A report that comes back to the support address is passed on but never stops an address. The note to the owner says the report is the receiving side's claim. `aliaszero unsuppress` also forgets the recorded failures.
- Mail hosting checks the DNS records of every ready domain again once a day, because receivers look them up for each message (RFC 7208 section 4, RFC 6376 section 6.1.2, RFC 7489 section 6.6.3). When a required record has gone or changed, the customer panel marks the domain "Records missing" and names the records, and the log warns the operator. The mailboxes keep working. A DNS lookup that fails is retried later and never shown as a missing record.
- Direct sending counts a message as sent once the receiving server accepts it. A failed goodbye after that no longer makes AliasZero send the message again (RFC 5321 section 6.1).
- Each step of a direct send now waits as long as RFC 5321 section 4.5.3.2 asks. When a server goes silent after receiving the whole message, AliasZero does not try another server at once and waits longer before the next try, so the recipient gets one copy.
- With DANE on, the list of mail servers now comes from the validating resolver, so a forged MX answer can't turn DANE off (RFC 7672 section 2.2.1).
- MTA-STS policy fetches, Line policy fetches and TLS reports sent over HTTPS now connect only to public internet addresses and never follow a redirect. A recipient domain could otherwise point them at the server running AliasZero or at its private network (RFC 8460 section 5.4, RFC 8461 section 3.3).
- The owner's address and a stranger's now get the same refusal, so a refusal no longer shows which address is the owner's.
- Every Subject start whose To is not signed now waits for the owner to confirm it.
- Bounces go to a bounce address of each conversation's own, so the reply address no longer shows in Return-Path. Bounce reports sent to the old form of that address are dropped after the upgrade.
- With bounce addresses on, a reply goes to each recipient in a send of its own, and each copy's bounce address names that recipient. A report counts only against the recipient whose bounce address it came to, so a customer who sees their own Return-Path can't stop replies to the people on Cc. A report that names someone else is passed on to the owner and acts on no one.
- A late notice for queued mail goes to the address the mail went out from.
- The hourly limits no longer go by addresses the sender chooses. Mail that proves no domain is counted by the network it came from, and it gets its own smaller part of the daily limit.
- When AliasZero sends through an SMTP relay and the relay goes silent after receiving the whole message, a retry of that reply, start mail or forward waits before it is sent again, so the recipient gets one copy (RFC 5321 section 4.5.4.1).
- `ALIASZERO_DANE_RESOLVER` and `ALIASZERO_PIPE_RESOLVER` must point to a resolver on this machine, because a resolver's DNSSEC "validated" flag is not protected on the network (RFC 7672 section 2.1.1, RFC 4035 section 4.9.3). Another address is refused at start unless `ALIASZERO_DANE_RESOLVER_REMOTE=on` or `ALIASZERO_PIPE_RESOLVER_REMOTE=on` says the path to it is secured.
- The Python, PHP, Ruby, Go, JavaScript and WordPress clients read 2.2.0. Nothing in the clients changes.

## 2.1.1 (2026-12-17)

Version 2.1.1 fixes the contact form helpers. Nothing in the server changes.

- When AliasZero refused a contact form mail with 413 or 422, all seven contact helpers (Go, JavaScript, PHP, Ruby, the Django view, the Django `ContactForm` and the shared Python handler behind FastAPI and Flask) passed the relay's reason to the visitor. The PHP fix also covers the Laravel controller and the WordPress plugin, which answer through `ContactEndpoint`. Some reasons name the receiving domain and quote its mail server's reply, which can repeat the address the mail was sent to. The visitor now gets one fixed sentence: "Your message was refused and was not sent. Please contact us another way." The reason stays on the error for your own code. Python logs it to the `aliaszero` logger, Go's `OnResult` and PHP's and Ruby's result hooks get it in the error, and the JavaScript `onResult` now gets the error as a third argument. The Django `ContactForm` shows the same sentence as its form error. Found by CodeQL (`py/stack-trace-exposure`).
- Every helper has a test that a refusal reason naming a mail server never reaches the answer.
- Tested live on 2.1.1: an EXTERNAL encrypted mail sent from Outlook to `support@` reached the owner, the owner's reply from Proton Mail went out from `support@` through its `reply+` address and reached an iCloud Mail inbox, and a Subject start from an owner's Outlook mailbox for a second support address (`founder@`) reached a Gmail inbox from that address.

## 2.1.0 (2026-12-17)

Version 2.1.0 turns Line and internal encryption on by default between AliasZero servers, adds ML-DSA-65 signatures to internal encryption and the Line handshake, makes every backend in `docs/V2-BACKEND-COMPAT.md` send through one layer, turns the Spamhaus blocklists on, adds limits against scanners and floods, and puts the JavaScript client on npm as `@aliaszero/client`. Mail to anyone who doesn't run AliasZero goes out the normal way, as in 2.0. EXTERNAL encryption, where a customer encrypts mail themselves in Outlook or Proton Mail, still passes through unchanged.

- Line and internal encryption are on by default. With `ALIASZERO_LINE` and `ALIASZERO_PIPE` both unset and an absolute `ALIASZERO_DB_PATH`, as the installer and `deploy/env.example` set it, the server uses `ALIASZERO_LINE=prefer` and `ALIASZERO_PIPE=on` and makes its Line key at `line.key` next to the database on first start. If it can't make the key or start the pipe, it turns both off with a warning and sends the normal way. Set either variable to keep the 2.0 behaviour.
- The server finds another AliasZero server through DNS (`_aliaszero` TXT, `_aliaszero-line._udp` SRV and the policy file), sends over Line when it answers, and falls back to the normal path, still sealed, when it doesn't. A receiver that doesn't run AliasZero gets normal mail.
- Receiving over Line stays a choice: set `ALIASZERO_LINE_LISTEN=:7443`, open UDP port 7443 in every firewall in front of the server, and publish the records `aliaszero pipe setup` prints.
- Internal encryption signs with Ed25519 and ML-DSA-65 (FIPS 204). The policy file carries both keys and both signatures, the sealed envelope (design B) carries both signatures, and a receiver that knows the ML-DSA-65 key refuses Ed25519-signed mail without a valid ML-DSA-65 signature. Unsigned sealed mail is judged by DMARC, as before. A 2.0 reader ignores the new lines.
- The Line handshake uses ML-DSA-65 when the sender knows the receiver's ML-DSA-65 key from its signed policy. The client then asks only for `aliaszero-line/2`, so a server without the key is a handshake failure and falls back, never a quiet downgrade. Senders that pin only the Ed25519 key, such as 2.0 servers and static peers, still get the Ed25519 certificate.
- Mail over Line is sealed too, so a peer gets design B on every path, not only on the SMTP fallback.
- Fixed: a Line listener that couldn't match a key found through DNS answered 550, and the sender turned that into a bounce, so the mail was lost. The sender now falls back to the normal path, or waits and tries again with `ALIASZERO_LINE=require`.
- `ALIASZERO_SPAM_SPAMHAUS` is on by default. Spamhaus's free lists are for non-commercial, low-volume use, so set it to `off` if your use doesn't fit.
- Limits against scanners and floods: failed signatures, key directory lookups and Line connections are limited per client, header blocks and MIME part counts are bounded, and the HTTP server sets idle and header limits. New `ALIASZERO_TRUSTED_PROXIES` reads the client from `X-Forwarded-For` behind a proxy you list, such as Caddy on 127.0.0.1. `docs/HARDENING.md` lists every limit.
- New Go fuzz tests for MIME fixing, Line frames, the pipe policy and header writing. Two header-writing faults they found are fixed.
- One layer for every backend: a site on its own server, a VPS, WordPress or a hosted platform posts its form to `aliaszero serve` through a client or the mail route, and the server sends with `ALIASZERO_SEND=auto`. With both an SMTP relay such as Resend and a DKIM key set up, it picks at start: direct delivery when port 25 answers, the relay when it doesn't.
- New ready contact handlers for FastAPI and Flask in the Python client, WPForms and Gravity Forms switches in the WordPress plugin, and new Next.js and Netlify Functions examples built in local CI.
- Tested for real: Next.js 16.5.3 with `next build` and `next start`, Laravel with its CSRF cookie flow and route rate limit, Rails 8.1 on Puma with rack-attack, and the Netlify Function under Netlify CLI. Shopify is tested by replay.
- The JavaScript client is ready for npm as `@aliaszero/client`, and `.github/workflows/npm-publish.yml` publishes it with provenance once the package has a trusted publisher. The Python, PHP, Ruby, Go and WordPress clients read 2.1.0. The Go client has no 2.1.0 module tag, because a Go module tag of v2 or later needs a `/v2` module path.
- What 2.1.0 can't do: DKIM signatures stay RSA or Ed25519, because mail standards have no post-quantum DKIM yet. Line's client certificate stays Ed25519, and every message over Line still carries an ML-DSA-65 signature the receiver checks.

## 2.0 (2026-12-17)

Version 2.0 adds Subject start, several support addresses with their own mailboxes, a choice of sending through an SMTP relay or delivering mail yourself, post-quantum TLS, a sealed database key with post-quantum backups, and two optional features that are off by default: internal encryption between AliasZero servers and AliasZero Line over QUIC.

- Tested live: mail from Gmail to a support address reached the owner's Outlook.com inbox, the owner's reply went back from the support address with no owner address in it, and a Subject start sent from Outlook went out with the prefix removed. Outlook.com put the first forward from the domain in Junk. The SMTP relay was the sending mode in this test.
- The downloads are built from the tagged commit with the settings in `.goreleaser.yaml` and carry `SHA256SUMS` and its ML-DSA-87 signature `SHA256SUMS.sig`, checked with `aliaszero verify-release --pub release-signing.pub SHA256SUMS`. There is no signed build provenance. Go module tags need three numbers, so the Go client installs from `main`, and the JavaScript package reads `2.0.0` because npm needs three numbers too.
- **Breaking:** an encrypted reply the relay can't open, such as S/MIME or PGP encrypted to the customer's own key, is now refused and bounced back to you with the reason, because the relay can't check it for your private address. `ALIASZERO_ENCRYPTED_REPLIES=pass` sends such replies on unchanged, as 1.7 did. This applies with PGP on or off.
- Fixed before the 2.0 downloads were rebuilt: with the relay key on, a Subject start or a mail to a start address that was encrypted to the relay key, as Proton Mail does once it finds the key, went on still encrypted. An SMTP relay such as Resend refused it with `550 Missing html or text field`, so you got a bounce, and with `direct` the person would have got mail only the relay could read. Start mail is now opened and cleaned like a reply, and goes to the person encrypted to their key when it is known, plain otherwise. Start mail the relay can't open (encrypted to another key, S/MIME, or sent while the relay key is off) is refused with the reason before anything is held or sent, in every sending mode, or passed on unchanged with `ALIASZERO_ENCRYPTED_REPLIES=pass`. Tests: `encrypted_start_test.go`. Tested live: a Subject start sent from Proton Mail, which Proton encrypted to the relay key, was opened and went out with no bounce.
- Fixed before the 2.0 downloads were rebuilt: a hidden Subject shown as `[...]`, the placeholder RFC 9788 uses, is now read from the encrypted part like `...`. The rebuilt downloads are signed with a new release key, and `release-signing.pub` holds its public half.
- Dropped: the relay key. `ALIASZERO_PGP_RELAY_KEY` stays off by default, and the code, `aliaszero relay-key`, the installer's `--relay-key` flag and the doctor's checks stay for anyone who turns it on. With `ALIASZERO_PGP_RELAY_KEY=on` the relay has its own OpenPGP key. The server publishes it in a Web Key Directory for each support address and reply address, and adds it as an Autocrypt header to forwards and replies. Mail encrypted to it is opened, cleaned like any other mail, and passed on: to the customer encrypted to their key and signed by the relay when their key is known, to you encrypted to your key when `ALIASZERO_PGP_OWNER_KEY` is set. The relay can read this mail, so it is not end-to-end encryption. [docs/ENCRYPTION.md](docs/ENCRYPTION.md) has a table of who can read what.
- With the relay key on, its encryption subkeys change every `ALIASZERO_PGP_ROTATE_DAYS` days (10 by default). Each secret part is deleted the same number of days after its subkey runs out, so a later copy of the database can't open older mail. Database backups made before a deletion still can.
- New `ALIASZERO_SEND` picks how mail goes out. `auto`, the default, uses whichever way is set up: with both, it delivers itself when port 25 answers at start and falls back to the SMTP relay when it does not. `relay` sends through an SMTP relay such as Resend, exactly as 1.x did, so a 1.x settings file works unchanged. `direct` has AliasZero deliver each mail itself to the recipient's mail servers on port 25, signed with `ALIASZERO_DKIM_KEY`, with no outside sending service. `aliaszero dkim-key FILE` makes the key and prints the DNS record. `docs-src/sending.md` has both ways.
- Two ways to run `direct`: on a host where port 25 is open (own server), or with port 25 sent through a small exit server over WireGuard or `ALIASZERO_SOCKS5`. The exit server only passes on TLS it can't read.
- With `direct`, STARTTLS is always required, with TLS 1.2 or later and a checked certificate. MTA-STS is followed, and DANE TLSA records are checked when `ALIASZERO_DANE_RESOLVER` points to a validating resolver. The hybrid post-quantum key exchange is offered on every connection.
- With `direct`, mail that can't go out yet waits in a sealed queue on disk and is tried again on the usual mail server timing, then given up with a notice to you. Mail to your own owner mailboxes is never given up. A 5xx refusal is not retried. New commands `aliaszero queue` and `aliaszero queue drop ID`.
- New `ALIASZERO_EHLO_NAME` sets the name given in EHLO, to match reverse DNS.
- With `direct`, `aliaszero doctor` warns, and does not fail, when port 25 is blocked, because incoming mail still works and replies wait in the queue.
- Removed the Resend event path. `/events`, `ALIASZERO_EVENTS_SECRET`, `ALIASZERO_SMTP_IDEMPOTENCY` and `aliaszero resend-tls` are gone. Those settings are ignored if still set, and `aliaszero check` names them. The SMTP relay itself, `ALIASZERO_SMTP_PQ` and the doctor's relay checks stay. The installer keeps `--smtp-host`, `--smtp-port` and `--smtp-user`, and adds `--send direct`, `--ehlo-name` and `--socks5`.
- Every forward carries a Message-ID. A customer's id too long to write is replaced with a fresh one.

- A customer's Autocrypt key is kept only when Cloudflare reports that their mail passed DMARC and the header names their own From address.
- With the relay key on, `ALIASZERO_PGP_REPLY_FALLBACK=refuse` bounces a reply that reached the relay encrypted when the customer has no known key. The default, `plain`, sends it unencrypted.
- With the relay key on, `aliaszero relay-key [ADDRESS]` prints the relay's public key for a support or reply address. `aliaszero doctor` shows the relay key's state and warns when mail encrypted to the relay would reach you as plain text. The installer has a `--relay-key` flag, and `deploy/Caddyfile.snippet` has the block that sends `/.well-known/openpgpkey/` to the server.
- The database key moves away from the database. `sudo aliaszero key migrate` (the installer runs it) puts it in an encrypted system credential, `/etc/aliaszero/data-key.cred`, which systemd seals to the TPM where one is found outside a container, and to a root-only host key otherwise. Without `systemd-creds` it goes to `/etc/aliaszero/data.key`, readable by root only. `key migrate --remove-old` deletes the old `aliaszero.key` once the service runs on the new place. The service never makes a new key for a database that already exists.
- Commands that open the database now run with `sudo`. They read the key as root, then switch to the owner of the database.
- New offline recovery key, made on your own computer with `aliaszero key recovery-new`. With `ALIASZERO_RECOVERY_PUBLIC_KEY` set, the service keeps a recovery copy of the key next to the database and makes backups (`ALIASZERO_BACKUP_DIR`, `ALIASZERO_BACKUP_EVERY`, `ALIASZERO_BACKUP_KEEP`). Both are sealed to the recovery key with ML-KEM-1024 + P-384 and signed with ML-DSA-87. `aliaszero restore` and `aliaszero key recover` check the signature before they open anything. The signing key is held by the server, so a signature shows the file was made by your server and not changed since, not that the server was never broken into.
- New `aliaszero key rotate` makes a new database key and re-seals every stored value in one transaction, and `key rotate-signing` makes a new signing key. After `key rotate`, 1.7 can no longer read the database.
- New `aliaszero release-sign` and `aliaszero verify-release` sign and check a release's `SHA256SUMS` with ML-DSA-87.
- `aliaszero doctor` shows where the key is, its key ids, the recovery copy and the age of the newest backup, and warns about a key still in the 1.x place.
- New command `aliaszero mta-sts` writes the MTA-STS and TLS reporting setup for your own domain: the `_mta-sts` and `_smtp._tls` TXT records, the policy file, and the variables for a new Worker template in `workers/mta-sts/` that serves the policy. It starts in `testing` mode, and `--mode enforce` switches. `aliaszero doctor` now fetches the policy the way a sender does (HTTPS, no redirect, `text/plain`), checks that it names every MX host (a missing host is a `FAIL` in enforce mode), and shows where TLS reports go.
- A reply sent with Outlook's Encrypt or Do Not Forward (`message.rpmsg`) is refused with the reason, because the customer could not open it and it can name your Microsoft account. Mail customers send with S/MIME, Outlook's Encrypt or Proton's password protection still reaches you unchanged (inside your PGP encryption when an owner key is set), now covered by tests.
- `aliaszero mta-sts` writes one `*.` pattern, such as `*.mx.cloudflare.net`, when every MX host sits one level under the same provider name, so the policy keeps holding when the provider adds a route host. `--exact-mx` lists each host by name.
- With `ALIASZERO_LINE=prefer`, Line now falls back to SMTP only for a peer whose domain has an MTA-STS policy in `enforce` mode or DANE for every MX host. For other peers the message waits and is tried again. `ALIASZERO_LINE_FALLBACK=any` brings back the old behaviour, and `doctor` warns about it.
- [docs/ENCRYPTION.md](docs/ENCRYPTION.md) has a table of every hop: whether it is encrypted, safe from someone in the middle, and post-quantum, and who sets it.
- Built with Go 1.27.5 and golang.org/x/net 0.64.0, which fix GO-2026-7038, GO-2026-7049, GO-2026-7051 and GO-2026-7052. `govulncheck` finds no known vulnerability.
- [docs/RECOVERY.md](docs/RECOVERY.md) has the steps for keys, backups and recovery.
- The database gets one new table for the dropped relay key, used only when it is turned on. Its schema version stays 2, so 1.7 can still open it.
- The Email Worker and `POST /inbound` are unchanged. The clients gain helpers for start addresses and Subject starts (below).
- [docs/V2-ENCRYPTED-REPLIES.md](docs/V2-ENCRYPTED-REPLIES.md) has the research and the design.

### Internal encryption: sealed mail between AliasZero owners

Internal encryption is AliasZero's own encryption between servers, in two parts: A, trusted keys through DNS, and B, the sealed envelope. External encryption, which a person adds themselves with Outlook, Proton or PGP, is unchanged.

- New `ALIASZERO_PIPE=on` turns on internal encryption. It seals mail to other AliasZero servers that publish a policy, so only their server can open it, even if a server on the way could read the mail. Sealing is HPKE (RFC 9180) with ML-KEM-768 and X25519, HKDF-SHA256 and AES-256-GCM, signed with the server's Line key. Mail to everyone else is unchanged. Off by default.
- Servers find each other's keys without manual pins: a pin in `ALIASZERO_LINE_PEERS` first, then DANE (a TLSA record checked by a local DNSSEC validating resolver), then an HTTPS policy at `aliaszero.<domain>/.well-known/aliaszero.txt`, announced by a `_aliaszero.<domain>` TXT record. The service serves its own policy file.
- With the pipe on, Line also sends to and takes mail from servers that publish their Line key.
- With the pipe on, `ALIASZERO_LINE_FALLBACK=protected` also lets Line fall back to SMTP for a peer that publishes a trusted sealing key, because that fallback goes sealed. Mail to such a peer is never sent plain: if sealing fails it waits and is tried again.
- New commands `aliaszero pipe setup` (makes the keys and prints the settings and DNS records), `pipe rotate` and `pipe check DOMAIN`. The service renews the sealing key by itself 30 days before it expires. `aliaszero doctor` checks the keys, the policy file and the TXT record.
- [docs/V2-OWNER-PIPE.md](docs/V2-OWNER-PIPE.md) has the setup steps, what is and is not protected, and three points still unverified.

### Bounces and spam complaints

- New commands `aliaszero suppressed` and `aliaszero unsuppress ADDRESS`. Stopped addresses are sealed in the database like every other address, and `key rotate` re-seals them. The table is new and the schema version stays 2.

### Spam scoring

- New `ALIASZERO_SPAM_URL` points the relay at a self-hosted rspamd. Customer mail is scored before it is forwarded, and spam arrives with `X-Spam: Yes`, an `X-AliasZero-Spam` header with the score and top rules, and `[Spam]` before the Subject. `ALIASZERO_SPAM_ACTION=reject` refuses what rspamd would reject. A failed or slow check (10 second limit) forwards the mail unlabelled. Owner replies are not scored. Off by default. `aliaszero check` shows whether it is on.
- New `ALIASZERO_SPAM_SENDER_IP=on` passes the sending server's IP address and HELO name to rspamd, taken only from the `Received` line Cloudflare's mail server adds, so SPF and IP blocklist rules run. Off by default.
- New `ALIASZERO_SPAM_SPAMHAUS=on` lets rspamd's Spamhaus rules run. Off by default, and while it is off the relay asks rspamd to skip them, which stock rspamd otherwise runs on every mail. When Spamhaus refuses rspamd's questions, the relay logs one warning and counts `spam-list-refused`.

### Pause, disable and block

- New commands `aliaszero addresses`, `pause`, `disable` and `enable` set the state of one support address. A paused address holds new mail in the quarantine with the reason `paused`, and `aliaszero release` forwards it. A disabled address refuses new mail with a 5xx answer. Replies from the address are not affected.
- New commands `aliaszero block`, `unblock` and `blocks` drop mail from a sender address or a whole `@domain`, matched on From, Reply-To and the envelope sender, without a bounce. Blocked senders are sealed and keyed by a blind index, and `key rotate` re-seals them. Both tables are new and the schema version stays 2.

### Replies to everyone on the conversation

- New `ALIASZERO_REPLY_CC=on` keeps the other To and Cc addresses of a customer's mail, at most 19, when it passed DMARC. Your replies then go to the customer and to them in one send, and any of them can write back on the same conversation. Your own addresses, the owners and stopped addresses are left out. Forwards name them in an `X-AliasZero-Cc` header. A refused Cc address is listed in `aliaszero failures` and does not stop the reply. Off by default. The table is new and sealed, and the schema version stays 2.

### More domains on one install

- New `ALIASZERO_MORE_DOMAINS` lets one install answer for support addresses on several domains. Each conversation keeps the domain of its support address in its reply addresses and Message-IDs. A start address goes out from the domain it was sent to. The Web Key Directory answers per domain, and `aliaszero doctor` checks MX, DMARC, MTA-STS and TLS reporting for each one. One-domain installs are unchanged.
- New `aliaszero domains add|remove` and `aliaszero addresses add|remove` add domains and support addresses while the service runs. They are kept sealed in the database and used from the next message, with no restart. Entries in the settings file always win. `aliaszero addresses` now also shows where each address forwards to.
- `aliaszero doctor` now checks SPF and DKIM for each domain, and warns about two SPF records on one domain, an SPF record ending in `+all`, or a revoked DKIM key.

### Mail that fits every SMTP server

- Before a message goes to the mail provider, any part with a line longer than 998 characters (RFC 5322 section 2.1.1) is re-encoded, and so is any part with 8-bit bytes when the provider does not offer 8BITMIME (RFC 6152). Text parts become quoted-printable and other parts base64, with their charset and content unchanged. Signed and encrypted parts are never touched.
- A message to or from an address with non-ASCII letters is refused with `553 5.6.7` when the provider does not offer SMTPUTF8 (RFC 6531 section 3.2), instead of failing with an unclear error.

### Newsletters keep their unsubscribe button

- A forward now keeps the sender's `List-Id`, `List-Unsubscribe` and `List-Unsubscribe-Post` (RFC 2369 and RFC 8058) when a valid DKIM signature aligned with the From domain covers each one and it appears once. `List-Unsubscribe` keeps only its `https` links, because a `mailto` link would be answered from the owner's own mailbox and show the owner's address. One-click unsubscribe is kept only with such a link. Anything unsigned, added or doubled is dropped as before.

### A forward goes out once


### Counts and failed sends

- New `aliaszero failures` lists the last 50 sends the mail provider did not take: forwards, replies, starts and notes, with the address masked and the provider's answer, addresses masked too. They are sealed in the database and kept 30 days.
- New `ALIASZERO_METRICS_TOKEN` turns on `GET /metrics` in the Prometheus text format, behind that bearer token. It shows what the relay did in the last 24 hours by kind (forwards, replies, failed sends, spam, DMARC, bounces, complaints, notes), held mail and stopped addresses. Counts only. Off by default.

### Mail that fails DMARC

- New `ALIASZERO_DMARC_ACTION` decides what happens to customer mail whose From domain failed DMARC, as Cloudflare's Authentication-Results header reports it. `label`, the default, forwards it with `Unverified:` as before. `hold` keeps it sealed on the server and sends the owner a short note, at most 20 a day. `aliaszero held` lists held mail, `aliaszero release ID` has the service forward it within a minute, still marked `Unverified:`, and `aliaszero drop ID` deletes it. Held mail is deleted after 30 days. `reject` refuses it. Only a plain `fail` counts, so `none`, `temperror` and `permerror` are labelled. `aliaszero check` shows the setting.

### As many support addresses as you need

- `ALIASZERO_ALIASES` takes any number of support addresses, as before. The installer and `aliaszero init` now take them too: give `--alias` once per address. Before, they took one.
- `ALIASZERO_ALIAS_INBOXES` gives any support address an inbox of its own, for example `founder@example.com=you@mail.example`. That address's mail goes to its mailbox, and only its mailboxes may answer its conversations or start one as it. Without the setting nothing changes. The installer and `aliaszero init` take it as `--inbox`, once per address, and init checks the result the way the service reads it.
- New `ALIASZERO_PGP_INBOX_KEYS` gives each inbox its own PGP key, for example `you@mail.example=/etc/aliaszero/you.asc`. A forward is only ever encrypted to the key of the mailbox it goes to. Before, every forward was encrypted to `ALIASZERO_PGP_OWNER_KEY`, which another inbox could not open. That key now covers `ALIASZERO_FORWARD_TO` only, so with no separate inboxes nothing changes. `aliaszero doctor` checks each key and warns about an inbox that gets plain forwards.
- A start address mail goes out as the first support address the writing mailbox answers for. Without `ALIASZERO_ALIAS_INBOXES` that is still the first address, as before. To choose another, add `=` and its local part before the `@`, as in `reply+new.jane=customer.example=sales@example.com`. A mailbox can't choose an address it does not answer for. The clients build these with `StartAddressAs` in Go, a fourth argument to `startAddress` in TypeScript and `as_local` in Python.
- New Subject start: write to the support address itself, for example `founder@example.com`, and put the person's address and a colon at the front of the Subject: `jane@customer.example: Your listing is live`. AliasZero sends it to them from that support address with the Subject `Your listing is live`. No start address to build. It goes out only when the mail comes from a mailbox that answers for that support address, carries a valid DKIM signature from its provider that covers Subject, Date and Message-ID, and is recently dated. Every major provider signs Subject, Outlook included, so a copy of your mail can't be aimed at someone else, and an Outlook Subject start needs no confirmation note. Two cases still get the note: an Outlook mailbox that answers for more than one support address, because Outlook does not sign To. The person's own address must not also be in To or Cc, since they would already have a copy from your mailbox. Mail from anyone else with an address-like Subject is ordinary support mail. `reply+new.<local>@` works the same way. Start addresses keep working. The clients gain `SubjectStart` in Go, `subjectStart` in TypeScript and `subject_start` in Python.
- A customer's mail to one address no longer continues a conversation of an address with another inbox.
- `aliaszero doctor` lists every support address the relay key is published for, not only the first.

### More kinds of websites

- New PHP client, `clients/php`, for PHP 8.1 or newer with no other dependencies. It has a contact endpoint for plain PHP and a Laravel controller and service provider.
- New WordPress plugin, `integrations/wordpress`: a `[aliaszero_contact]` form, and a switch that sends Contact Form 7 forms through AliasZero, falling back to Contact Form 7's own mail when AliasZero can't be reached. `scripts/build-wp-plugin.sh` builds the zip. It is not on wordpress.org.
- New Ruby client, `clients/ruby`, for Ruby 3.0 or newer, standard library only, with a Rack app for Rails and Sinatra.
- A website's own form mail, written From the site's domain with the visitor in Reply-To (WordPress's `wordpress@` address, or a shop sending as the support address), is now forwarded to you when it is authenticated for your domain by DMARC or an aligned DKIM signature. Before, it was dropped as a loop. Unauthenticated mail From your domain, and mail from reply addresses or your own mailbox, is still dropped.
- Contact form notifications from Shopify, BigCommerce, Wix, Squarespace, Webflow and Netlify are replayed through the dev server in CI.
- [docs/V2-BACKEND-COMPAT.md](docs/V2-BACKEND-COMPAT.md) sorts websites into eight groups by how AliasZero fits, from Shopify to Rails.

## 1.7 (2026-12-10)

A copied Outlook mail can no longer start a conversation with someone you never wrote to.

- Outlook.com and Microsoft 365 sign From, Date, Subject and Message-ID but never To. In 1.6 anyone holding a recent Outlook mail of yours could change its To to a start address of their choice, and AliasZero sent it from the support address. Now such a mail is held and you get a note naming the person and the subject, and the first lines when the mail has a plain text part in UTF-8 or ASCII. A reply to the note sends your mail as written. The note's address (`reply+ok.<code>@`) holds 128 random bits, works once, for 24 hours, and only from the mailbox that wrote the held mail. An out-of-office reply doesn't count.
- One Outlook mail can be held for one start address only, and at most 20 notes go out a day (`ALIASZERO_CONFIRM_DAILY_LIMIT`). `ALIASZERO_OUTLOOK_START=refuse` refuses such mail instead of holding it. Gmail, Proton, iCloud and Apple Mail start mail goes out at once, as before, and so do replies from every provider.
- One owner mail delivered to two `reply+` addresses at the same moment could go out in both conversations. Its Message-ID is now reserved right before the send, so only one delivery sends it.
- The record that a reply or start was sent now lasts 30 days, longer than the 7 day Date window, even when `ALIASZERO_KEEP_DAYS` deletes the conversation sooner. Before, a copy of a start mail could go out again once its conversation was pruned.
- The database gets one new table for held mail. Its schema version stays 2, so 1.6 can still open it.
- The Go, TypeScript and Python clients move to 1.7, and the Go client README installs `@v1.7.0`.
- The 1.7 downloads are built from the tagged commit with the same settings as `.goreleaser.yaml` and carry `SHA256SUMS` but no signed build provenance.
- Tested live with Proton Mail and Outlook.com: mail from Outlook reached the owner, the owner's reply and a new conversation reached Outlook from `support@` with no owner address in the headers, and a start mail from an Outlook mailbox that isn't the owner's was refused.
- SECURITY.md, the README, docs/REPLY-ROUTING.md and docs/SECURITY_MODEL.md no longer say that each Outlook mail can be sent only once (copies arriving together could both go out) or that a start address only reaches someone you wrote to (anyone can type one).

## 1.6 (2026-12-06)

Your own mailbox address can no longer reach a customer by way of the support address.

- A forward's From is now the conversation's `reply+` address, the same as its Reply-To. Some mail apps answer to From rather than Reply-To, so plain Reply now goes back through AliasZero in either case. The forward still shows the customer's name and address in the display name.
- Start addresses. Write to `reply+new.jane=customer.example@example.com` from your own mailbox and AliasZero sends your message to `jane@customer.example` from the support address, with the same owner checks as a reply (your mailbox, DKIM, date window, daily cap). Use it to write first, or to move someone who mailed your own address over to the support address. Their answer comes back with a `reply+` address. The Go, TypeScript and Python clients have a `StartAddress` helper.
- New [docs/REPLY-ROUTING.md](docs/REPLY-ROUTING.md) on both routes, how an answer could still leave from your own address, and how to check routing, and [AGENTS.md](AGENTS.md) with the rules for AI agents.
- The Email Worker no longer forwards raw mail around the relay by default. When the server can't take a message, the Worker tells the sender's server to retry later, so nothing arrives in your inbox without a `reply+` address. `ALIASZERO_FALLBACK=retry` is the new default, and the old setting `forward` now means retry too. The old raw forward is still there as `forward-unsafe`, for those who would rather get the mail late than have it held.

Hidden copies of your address and your name are now rewritten too.

- Your name in quote lines ("On Monday, Your Name <...> wrote:", "Your Name wrote:", Outlook's "From: Your Name") becomes the support name, as the address beside it already did. AliasZero takes the name from your reply's own From, Sender and Reply-To. The new setting `ALIASZERO_OWNER_NAMES` adds other names your mail apps use. A name you type yourself outside a quote line goes out as written.
- Your address and name are rewritten inside attached contact cards (vCard), calendar replies and invites (`.ics`), attached emails (`message/rfc822` and `.eml` files), base64 and quoted-printable parts, folded lines, and attachment file names. Calendar and vCard lines are folded again at 75 octets.
- Signed replies (PGP/MIME and S/MIME) are no longer refused just because they quote the conversation's `reply+` address. They now go out unsigned and are cleaned like any other reply, as a later item in this list says.
- The TypeScript and Python clients and the Email Worker now send sender addresses with letters outside plain ASCII, such as `jöse@exämple.com` or `李@例え.jp`. Before, the first kind failed the signature check and the second could not be sent at all. The server already accepted both.
- A failed send to your mailbox is retried properly. Before, the retry was taken for a duplicate and the mail was dropped.
- Slow uploads can no longer use up the server's memory budget for unchecked posts, and a post that arrives too slowly is asked to retry (503) instead of refused.
- From and Reply-To must be plain addresses before they reach the mail envelope. Thread lookup reads at most 100 message ids from References.
- With `ALIASZERO_FALLBACK=forward-unsafe`, owner replies and unlisted addresses wait at the sender instead of bouncing. With `off`, the bounce text no longer promises a retry.
- The TypeScript and Python clients accept the `duplicate` status. The installer finds Go under sudo, explains an old Go, and prints the full Worker steps.
- The README explains how to reply from Gmail, iCloud (Apple Mail) or Outlook as well, by adding each mailbox to `ALIASZERO_OWNERS`. The Go client README installs `@v1.6.0`.

A captured mail of yours can no longer be sent on as support, and no customer mail is lost to a limit or a retry.

- Your provider's DKIM signature must now cover Date, Message-ID and To, and the `reply+` or start address must be in the signed To or a signed Cc. Before, someone holding a signed mail you sent them could add an unsigned Cc with a start address and have the relay send your mail from `support@` to anyone. Gmail, Proton and iCloud replies, with or without a Cc, go out as before.
- Outlook.com, Hotmail, Live, MSN and Microsoft 365 don't sign To. Their replies are accepted by default when Microsoft made the signature (a Microsoft signing domain, or a custom domain whose DKIM selector points to Microsoft), and only the address they arrived at must be in To or Cc. The new setting `ALIASZERO_ALLOW_OUTLOOK=0` refuses them. `ALIASZERO_ALLOW_UNSIGNED_TO=1` accepts other providers that don't sign To. SECURITY.md spells out the risk: anyone holding a recent signed Outlook mail of yours can send it to a reply or start address while its Date is within 7 days.
- A signature whose `t=` time is older than 7 days is refused, like an old Date. A signature without `t=`, as iCloud and Outlook send, is still accepted.
- A reply may carry Mime-Version, Content-Type and Content-Transfer-Encoding only once, so an unsigned copy added on top is never sent to the customer. At most 5 DKIM signatures are checked, and mail with more is refused.
- Bounces and read receipts that reach the support address are dropped without a bounce of their own, so a failed forward can no longer loop. Other automatic customer mail is still forwarded.
- A permanent refusal (5xx) from your SMTP provider now bounces to the sender instead of being retried for days. The customer's bounce carries only the status codes, never the provider's text, which could name your mailbox.
- The per-customer hourly limit is now temporary: the server answers 429 and the sender's server tries again later. It counts only forwarded messages, so retries during an outage no longer use it up.
- Customer mail without a Message-ID is no longer forwarded twice when it is delivered again.
- One mail of yours to two start addresses now reaches both people. Before, the second was dropped without a bounce.
- Forwards and your own replies and starts have separate daily counts, each up to `ALIASZERO_DAILY_SEND_LIMIT`, so strangers can't use up your ability to answer.
- Out-of-office replies marked with `Precedence: bulk`, `junk` or `list`, `X-Autoreply` or `X-Autorespond` are no longer sent to customers.
- Start mails keep only threading ids the customer can know. Ids from your mail provider are dropped also when your mailbox is on a domain of your own hosted by a big provider.
- The SMTP client greets with your domain instead of `localhost`, gives each command its own deadline and waits up to five minutes for the provider's answer after the message. The server no longer cuts a slow send short after 60 seconds.
- A retry that reaches the relay while a slow first send of the same message is still under way is told to try again later, instead of being sent a second time. The retry after that finds the first send recorded.
- No header line the relay writes is longer than 998 characters.
- The Worker bounces mail for good only on the relay's own refusals, 413 and 422. Before, any other 4xx, such as a 403 or 404 from Cloudflare, Caddy or a proxy in front of the relay, bounced customer mail for good. Now it goes to `ALIASZERO_FALLBACK`, which by default tells the sender's server to try again later.
- The Worker stops waiting for the relay after 90 seconds and handles that like a relay that is down. The new optional Worker setting `ALIASZERO_TIMEOUT_MS` changes the wait.

Hidden copies of your address and name are caught in more places, and a reply the relay can't check is refused instead of sent unchecked.

- Your name is rewritten in HTML quote lines, where Gmail and Apple Mail write `Name &lt;<a href="mailto:...">...</a>&gt; wrote:`, also when the name holds a no-break space or HTML entities such as `&eacute;`, and in Latin-1, Windows-1252 and UTF-16 text.
- Your address is rewritten with a sub-address (`you+tag@`), in punycode or Unicode spelling of its domain, as `&commat;`, `&#064;` or `&#x0040;`, right after a percent escape such as `mailto%3A`, and when followed by a file extension such as `.vcf`.
- File names are read whole before they are matched, also when split by RFC 2231 or written in RFC 2047 encoded words, and your name in a file name (such as `Your Name.vcf`) becomes the support name. A vCard's `N` field is rewritten as well as `FN`.
- The Subject and the file name in the top-level Content-Type and Content-Disposition are rewritten too, and a single-part reply keeps its Content-Disposition.
- In attached emails, names and addresses in encoded words are rewritten, and `Received` and `X-Originating-IP` lines, which name your computer and network, are dropped.
- A Content-ID made under your mail domain, as Thunderbird writes for inline images, and the `cid:` link to it now use the support domain.
- An address split by a `format=flowed` line break, uuencoded text and base64 without padding are read and rewritten. Five nested forwards are all checked.
- A preamble or epilogue that names you is dropped.
- A reply with a part that can't be decoded (a broken MIME structure, a missing closing line, invalid base64, an unknown transfer encoding, nesting deeper than 20 levels) is refused instead of sent unchecked. So is one with Outlook's `winmail.dat`. Each bounce says what to do.
- A signed reply (PGP/MIME, inline PGP or S/MIME with a separate signature) now goes out unsigned, with the signature, its certificate and any attached public key left out, so Proton Mail replies with signing or "Attach public key" on go through. The signature and key named your address. An opaque S/MIME message is still refused when it names your private address.
- A start address no longer tells a stranger whether a guessed address is yours. The sender is checked first, and a stranger and a failed signature get the same bounce, "this address only accepts replies from the mailbox owner".
- Log lines now mask addresses with a Unicode or quoted local part and Unicode domains too.

The 1.6 downloads were rebuilt from the tagged commit with the same build settings as `.goreleaser.yaml`. They carry `SHA256SUMS` but no signed build provenance.

Tested end to end with Proton Mail and iCloud Mail: a customer wrote to `support@`, the mail reached the owner's inbox with a `reply+` address, and the owner's reply went back to the customer from `support@` in the same thread.

## 1.5 (2026-12-02)

AliasZero is out of beta. The full loop was tested with real mail: a customer wrote to `support@`, AliasZero forwarded it to the owner's inbox with a `reply+` address, and the owner's reply reached the customer from `support@` in the same thread. On a test thread, the relayed reply's headers showed DKIM, SPF and DMARC passing for the domain and no owner address.

- Out of beta. The README, the Pages site and the status badge say live, and the beta section is now "Status and limits".
- The Go, TypeScript and Python clients move from 0.1 to 1.5 with the server, so every part of a release carries the same number.
- The installer stamps the binary with the release it was built from, so `aliaszero version` shows it.
- The README and CONTRIBUTING say which client paths are tested with real mail, and how a client change is carried to the others.
- Fixes found during setup testing: the installer's closing notes name the Worker setting `ALIASZERO_URL` (they said `ALIASZERO_ENDPOINT`), and say that reply addresses reach the Worker through Subaddressing and a `reply@` rule (they said `reply+*`, while the setup guide uses Subaddressing with a `reply@` rule). The README and setup guide quote the real refusal a stranger's reply gets, "this address only accepts replies from the mailbox owner".
- New troubleshooting notes: a Cloudflare rate-limit rule on every POST also counts the Worker's posts, some SMTP providers (Resend among them) replace the Message-ID while threading still works through `In-Reply-To` and `References`, and the doctor's DMARC, MTA-STS and TLS-RPT warnings on a new install are expected. Provider footers, Proton's among them, stay in the body until you turn them off in the provider.

## 1.0.1 (2026-11-30)

- Release binaries print their version with `aliaszero version`. The 1.0 binaries printed `dev`.

## 1.0 (2026-11-30)

First tagged release, in beta.

- A signed owner reply is bound to its own conversation and must be recently dated, and each reply is sent once.
- A reply with a second From header, a broken header line or repeated signed headers is refused.
- Customer addresses, names and tokens are sealed in the database with AES-256-GCM. An existing database is migrated on first start.
- Your owner addresses are removed from quotes and signatures by default (`ALIASZERO_LEAK_POLICY`).
- Forwards show the sender's real address and a label when Cloudflare reports a DMARC failure.
- Per-customer hourly limit and daily send cap.
- Optional PGP/MIME encryption of forwards to your key, and of replies to customers who publish a key through WKD.
- The Worker marks any copy that skipped the relay with `X-AliasZero-Fallback`, and `ALIASZERO_FALLBACK=off` refuses instead.
- New commands: `doctor`, `init`, `threads`, `revoke`, `reopen`, `revoke-customer` and `wkd`, plus a one-command installer.
- A Go client (`clients/go`, standard library only) with a ready `net/http` contact-form handler and an example form.
- TypeScript and Python clients for contact forms, with React, Node and Django examples.
- Release builds with checksums and signed build provenance, pinned workflows, Dependabot, CodeQL and Go fuzz targets.

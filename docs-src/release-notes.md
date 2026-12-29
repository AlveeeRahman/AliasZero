# Release notes

These are the changes that matter to someone running AliasZero, newest first. Every release is built from `main`. The tagged ones are on the [releases page](https://github.com/AlveeeRahman/AliasZero/releases).

## 2.2.3

Version 2.2.3 adds the optional mail shield, which forwards a rebuilt, clean copy of every customer mail, and hardens it against crafted mail. It also adds optional safe copy, which keeps a sealed copy of mail that could not be delivered. Both are off by default, so a 2.2.2 settings file forwards mail exactly as before. Subject start, `reply+` addresses and encrypted mail work as in 2.2.2.

- New, optional and off by default: the [mail shield](mail-shield.md). With `ALIASZERO_SHIELD=on`, AliasZero rebuilds every customer mail and its attachments from their harmless parts and forwards the clean copy right away. It does not need to know an attack to leave it behind. When something was left out, the original is kept for 30 days and `aliaszero release` sends it to you. `watch` changes nothing and only reports. Scripts and forms in the text of a mail are left out without a note, because mail apps never run them.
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
- New, optional and off by default: [safe copy](safe-copy.md). With `ALIASZERO_SAFE_COPY=dir`, mail that AliasZero had in hand and could not deliver is kept as a copy sealed to your offline recovery key and signed by the server, so you can open it and send it again later. That is a customer's mail your provider refused, a reply or start mail that was refused, and mail the delivery queue gave up on. Mail that AliasZero refused on purpose, such as spam or a blocked sender, is not kept. `both` and `post` also send each copy to your own HTTPS endpoint, such as a WordPress site or your own server, signed the way Standard Webhooks describes. `aliaszero safe` lists, opens, sends again and deletes the copies, and a copy can be sent again without bringing the recovery key to the server. A copy is removed by itself once a later try of the same mail gets through. A mail as received that is sent again goes through every check once more, so the relay does not deliver it a second time when a later try already arrived.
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
- The database gets new tables and columns. Versions 2.2.1 and 2.2.2 can still read it, so you can go back.
- Internal encryption (designs A and B) is stricter. A domain's kept policy now also holds through DNS trouble, also right after a restart, so a failed or faked DNS answer no longer sends mail unsealed. DANE counts only when the record that names the other server is DNSSEC-signed too, and when DANE and the policy disagree or the signed zone gives a bad answer, mail waits instead of going unsealed. Sealed mail from a domain that publishes a key must be signed. A copy of a sealed message that was already opened is dropped, the sealed part is padded, and each message's ML-DSA signature uses fresh randomness. Sealing keys now last 30 days, with a new one made 10 days ahead, so a copied key opens less recorded mail. Keys made by older versions keep working until they expire.
- Mail that a Line peer hands over must carry a From address in that peer's own domain, as its envelope sender already does.
- Designs A and B work only when both sides run AliasZero. Mail to everyone else takes the normal path, as before.
- The Python, PHP, Ruby, Go, JavaScript and WordPress clients read 2.2.3. Their helpers for the Subject start and the start address refuse an address longer than mail allows before they check it.
- Calendar invites that the mail shield forwards name the conversation's reply address as their organizer, so when you accept or decline, your answer goes through AliasZero and leaves from the support address. Your private address never reaches the person who invited you. A reminder that only shows its text stays in the invite.
- A PDF with a password is now taken out and kept, as a zip with a password is, and `aliaszero release` sends it to you. Data after the end of a PDF is left out of the clean copy.
- RTF files, and RTF inside Word files, are read field by field, so a field that runs, fetches or mails something loses its instruction and keeps the text it shows. A mail link in one goes to the start address. An RTF file whose Unicode characters are written outside their range is taken out as broken.
- Scan room: each answer now names the document it was asked for, so one mail's picture can never go with another mail. **After you update AliasZero, run `scanroom/setup.sh` again on the scan machine.** Until you do, documents that need the room are held and you get a warning; nothing goes to the wrong mail.
- A signed mail whose parts repeat a Content-Type or Content-Transfer-Encoding line gets the clean copy. Remote sections and pictures in OpenDocument files, web queries that refresh when an Excel file opens, and pictures or sounds that contact cards load from the internet are left out.
- A sender's domain that mixes scripts, or reads as a Latin name in letters of another script, is shown in its ASCII (`xn--`) form on forwards, as browsers do. Ordinary domains in one script stay as they are.
- When earlier mail from an address in a conversation was verified and a new one claiming the same address is not, the new one comes as a conversation of its own, marked as such, and your answer goes only to that address. Customers whose providers never sign their mail keep one conversation, as before.
- Mail to a reply address from anyone but you gets the same answer whether the conversation exists or not, so nobody outside can test which reply addresses are real.
- A client that holds many connections no longer keeps its neighbours on the same network from reaching the HTTP port. Each network still has its own bound.
- Safe copy counts a sender's part of the space by the domain the mail proved. Mail that proved no domain shares one part of the space, and you get one note a day when that part is full. Nothing is lost: the sender still gets the retry or bounce it got before.
- `aliaszero failures` shows a delivery report about one of your replies that your own mail provider did not take as `report`, with the conversation it is about.
- `aliaszero safe resend` signs each resend with a header of its own, so a resend right after an earlier try is never taken for that try. A mail is still sent at most once.
- `aliaszero doctor` checks `ALIASZERO_DANE_RESOLVER` whenever it is set.
- Mail hosting with Stalwart: hosted mailboxes can't share folders, calendars, address books or files with accounts on other domains, and the daily check takes back such shares made earlier, so one customer can't put mail in another customer's mail app. JMAP mail apps can no longer create or rename folders on hosted mailboxes. IMAP, CalDAV and CardDAV work as before.
- Internal encryption: when another AliasZero domain publishes DNSSEC-signed records but its key can't be learned right now, mail to it waits and is tried again instead of going unsealed, and an answer that DNSSEC did not vouch for is never kept as "no internal encryption". Mail to people who don't run AliasZero is not held. If this server's own resolver is not running, mail to domains it never met goes as before, and the log says so.
- When another AliasZero domain replaces its Line key, your server looks it up again instead of refusing its mail, and a mismatch is answered with a temporary refusal, so mail is never bounced for it. When a domain's key changes without DANE, you get a note; publishing DANE is what protects your domain if someone takes over its DNS.
- After an upgrade from 2.2.2, the first start publishes a new short-lived sealing key at once. Mail sealed to the old key still opens.

## 2.2.2

Version 2.2.2 makes AliasZero work with more sending services and adds an optional endpoint for their delivery events. A 2.2.1 settings file and database work unchanged, and the Email Worker stays as it is. Amazon SES, Resend and SMTP hosts AliasZero doesn't know are sent to exactly as in 2.2.1.

- AliasZero now knows Postmark, Mailgun, SendGrid, Brevo, Zoho ZeptoMail, Mailtrap and SMTP2GO by their SMTP host, as well as Amazon SES, Resend and Mailjet. For each one it knows which ports start with TLS, which DNS records `aliaszero doctor` can check and, for most of them, which refusals are about your account. Each fact comes from the service's own documentation.
- With Postmark, replies keep their Message-ID. Postmark replaces the Message-ID of every mail sent over SMTP unless the mail carries `X-PM-KeepID: true`, and AliasZero now adds that header, so replies stay in the customer's thread.
- Mail through Postmark and SendGrid carries AliasZero's own id in a field the service sends back in its delivery events: `X-PM-Metadata-aliaszero-msgid` for Postmark and the unique argument `aliaszero_msgid` in `X-SMTPAPI` for SendGrid. It holds the mail's Message-ID and nothing about the customer, and it is added only when `ALIASZERO_EVENTS_SERVICE` names that same service and the Message-ID is a plain one, so a 2.2.1 settings file sends no new header.
- New, optional and off by default: delivery events. With `ALIASZERO_EVENTS_SERVICE` set to `resend`, `postmark`, `mailgun` or `sendgrid`, AliasZero takes that service's webhook at `POST /events/SERVICE`. Every request needs HTTP Basic auth with a password of at least 32 characters, and for Resend, Mailgun and SendGrid the service's own signature too. A permanent bounce, a spam complaint or a suppression for a customer's address stops later replies and start mails to that address, and you get one short note about it. An event about your own mailbox stops nothing and is listed in `aliaszero failures`, and an event about a mail that went to several people in one transaction stops no one. An event seen before is ignored, and one that could not be recorded is taken again when the service retries it. Behind a proxy on the same host, set `ALIASZERO_TRUSTED_PROXIES` too, and `aliaszero doctor` warns when it is missing. `ALIASZERO_EVENTS_SECRET` from earlier 2.0 builds still turns nothing on. See [Delivery events](http-api.md#delivery-events).
- When SendGrid, Mailgun, Brevo, Zoho ZeptoMail, Mailtrap or SMTP2GO refuses a mail because of your account or your sending domain, for example a domain that is not verified there, the customer's mail now waits and is tried again instead of bouncing. A 552 answer that a service's own text calls a used-up allowance is no longer read as a mail that is too large. These rules follow the SMTP host alone, so they apply to a 2.2.1 settings file too, with no new setting.
- SMTP2GO's ports 8465 and 443, where TLS starts with the connection, now work.
- `aliaszero doctor --json` prints its checks as JSON Lines, one `{"level","message"}` object per check and a last `{"result":"pass"}` or `{"result":"fail"}`, for a script or an AI agent. The exit status is the same as without it.
- `install.sh --smtp-port` takes any port your service names, such as 2525, where before it took only 465 or 587.
- The docs have a new page, [Set up on any host and sending service](setup-any-host.md), that tests which ports your host lets out and checks each step. [Sending mail](sending.md) has a section for each service with its settings, DNS records and how late bounces reach you, more hosts in the table of hosts that block mail ports, and `AGENTS.md` has the same setup as steps for an AI agent.
- Amazon SES and Resend have carried real mail through AliasZero. The other services follow their own documentation and were tested against test servers. If you use one of them, please try 2.2.2 and tell us what worked in a GitHub issue.
- The Python, PHP, Ruby, Go, JavaScript and WordPress clients read 2.2.2. Nothing in the clients changes.

## 2.2.1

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
- The docs have [setup steps for Amazon SES](sending.md#amazon-ses), with a way for SES to tell you directly when your own mailbox bounces, and they now present the [Subject start](concepts.md#subject-start) as the standard way to write first. Its format is the same as before.
- The Python, PHP, Ruby, Go, JavaScript and WordPress clients read 2.2.1. Nothing in the clients changes.

## 2.2.0

Version 2.2.0 adds optional mail hosting with a Stalwart backend and brings together the fixes for mail held by the daily sending limit.

- New, optional and off by default: mail hosting. With `ALIASZERO_MAILHOST=stalwart`, AliasZero drives a [Stalwart](https://stalw.art) server you run. `aliaszero mailhost customer NAME` prints a private panel link for a customer. In the panel they add a domain, prove they own it with a TXT record, and make mailboxes once the domain's MX, SPF, DKIM and DMARC records are right. A domain is added to Stalwart only after its owner is proven. The check wants one SPF record that ends in `-all` or `~all`, every DKIM key Stalwart made, and one DMARC record with `p=reject` or `p=quarantine`. MTA-STS, TLS reporting and the records mail apps use to find the server are listed as optional. `aliaszero mailhost customers` and `aliaszero mailhost ping` list customers and test the link to Stalwart. The panel runs beside the relay, and a problem with it never stops the relay. Mail hosting is new and open for testers, including reading hosted mailboxes in Gmail or Outlook. If you try it, please tell us what worked and what didn't in a GitHub issue. See [Mail hosting with Stalwart](mail-hosting.md).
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

## 2.1.1

Version 2.1.1 fixes the contact form helpers. Nothing in the server changes.

- When AliasZero refused a contact form mail with 413 or 422, every contact helper passed the relay's reason to the visitor, and some reasons name the mail server that refused the message. The visitor now gets one fixed sentence, and the reason goes to your log or result hook. The JavaScript `onResult` gets the error as a third argument.
- Tested live on 2.1.1: an EXTERNAL encrypted mail sent from Outlook to `support@` reached the owner, the owner's reply from Proton Mail went out from `support@` through its `reply+` address and reached an iCloud Mail inbox, and a Subject start from an owner's Outlook mailbox for a second support address (`founder@`) reached a Gmail inbox from that address.

## 2.1.0

Version 2.1.0 turns Line and internal encryption on by default between AliasZero servers, adds ML-DSA-65 signatures to internal encryption and the Line handshake, makes every backend in [the compatibility plan](https://github.com/AlveeeRahman/AliasZero/blob/main/docs/V2-BACKEND-COMPAT.md) send through one layer, turns the Spamhaus blocklists on, adds limits against scanners and floods, and puts the JavaScript client on npm as `@aliaszero/client`. Mail to anyone who doesn't run AliasZero goes out the normal way, as in 2.0. EXTERNAL encryption, where a customer encrypts mail themselves in Outlook or Proton Mail, still passes through unchanged.

- Line and internal encryption are on by default. With `ALIASZERO_LINE` and `ALIASZERO_PIPE` both unset and an absolute `ALIASZERO_DB_PATH`, as the installer and `deploy/env.example` set it, the server uses `ALIASZERO_LINE=prefer` and `ALIASZERO_PIPE=on` and makes its Line key at `line.key` next to the database on first start. If it can't make the key or start the pipe, it turns both off with a warning and sends the normal way. Set either variable to keep the 2.0 behaviour.
- The server finds another AliasZero server through DNS (`_aliaszero` TXT, `_aliaszero-line._udp` SRV and the policy file), sends over Line when it answers, and falls back to the normal path, still sealed, when it doesn't. A receiver that doesn't run AliasZero gets normal mail.
- Receiving over Line stays a choice: set `ALIASZERO_LINE_LISTEN=:7443`, open UDP port 7443 in every firewall in front of the server, and publish the records `aliaszero pipe setup` prints.
- Internal encryption signs with Ed25519 and ML-DSA-65 (FIPS 204). The policy file carries both keys and both signatures, the sealed envelope (design B) carries both signatures, and a receiver that knows the ML-DSA-65 key refuses Ed25519-signed mail without a valid ML-DSA-65 signature. Unsigned sealed mail is judged by DMARC, as before. A 2.0 reader ignores the new lines.
- The Line handshake uses ML-DSA-65 when the sender knows the receiver's ML-DSA-65 key from its signed policy. The client then asks only for `aliaszero-line/2`, so a server without the key is a handshake failure and falls back, never a quiet downgrade. Senders that pin only the Ed25519 key, such as 2.0 servers and static peers, still get the Ed25519 certificate.
- Mail over Line is sealed too, so a peer gets design B on every path, not only on the SMTP fallback.
- Fixed: a Line listener that couldn't match a key found through DNS answered 550, and the sender turned that into a bounce, so the mail was lost. The sender now falls back to the normal path, or waits and tries again with `ALIASZERO_LINE=require`.
- `ALIASZERO_SPAM_SPAMHAUS` is on by default. Spamhaus's free lists are for non-commercial, low-volume use, so set it to `off` if your use doesn't fit.
- Limits against scanners and floods: failed signatures, key directory lookups and Line connections are limited per client, header blocks and MIME part counts are bounded, and the HTTP server sets idle and header limits. New `ALIASZERO_TRUSTED_PROXIES` reads the client from `X-Forwarded-For` behind a proxy you list, such as Caddy on 127.0.0.1. [HARDENING.md](https://github.com/AlveeeRahman/AliasZero/blob/main/docs/HARDENING.md) lists every limit.
- New Go fuzz tests for MIME fixing, Line frames, the pipe policy and header writing. Two header-writing faults they found are fixed.
- One layer for every backend: a site on its own server, a VPS, WordPress or a hosted platform posts its form to `aliaszero serve` through a client or the mail route, and the server sends with `ALIASZERO_SEND=auto`. With both an SMTP relay such as Resend and a DKIM key set up, it picks at start: direct delivery when port 25 answers, the relay when it doesn't.
- New ready contact handlers for FastAPI and Flask in the Python client, WPForms and Gravity Forms switches in the WordPress plugin, and new Next.js and Netlify Functions examples built in local CI.
- Tested for real: Next.js 16.5.3 with `next build` and `next start`, Laravel with its CSRF cookie flow and route rate limit, Rails 8.1 on Puma with rack-attack, and the Netlify Function under Netlify CLI. Shopify is tested by replay.
- The JavaScript client is ready for npm as `@aliaszero/client`, and `.github/workflows/npm-publish.yml` publishes it with provenance once the package has a trusted publisher. The Python, PHP, Ruby, Go and WordPress clients read 2.1.0. The Go client has no 2.1.0 module tag, because a Go module tag of v2 or later needs a `/v2` module path.
- What 2.1.0 can't do: DKIM signatures stay RSA or Ed25519, because mail standards have no post-quantum DKIM yet. Line's client certificate stays Ed25519, and every message over Line still carries an ML-DSA-65 signature the receiver checks.

## 2.0

Version 2.0 adds Subject start, several support addresses with their own mailboxes, a choice of sending through an SMTP relay or delivering mail yourself, post-quantum TLS, a sealed database key with post-quantum backups, and two optional features that are off by default: internal encryption between AliasZero servers and AliasZero Line over QUIC. It is built with Go 1.27.5 and golang.org/x/net 0.64.0. The downloads carry `SHA256SUMS` and its ML-DSA-87 signature `SHA256SUMS.sig`.

- Breaking: an encrypted reply the relay can't open, such as S/MIME or PGP encrypted to the customer's own key, is now refused and bounced back to you with the reason. `ALIASZERO_ENCRYPTED_REPLIES=pass` sends it on unchanged, as 1.7 did. This applies with PGP on or off.
- Dropped: the relay key. `ALIASZERO_PGP_RELAY_KEY` stays off by default. Its code, `ALIASZERO_PGP_REPLY_FALLBACK`, the `aliaszero relay-key` command, the doctor's checks and the installer's `--relay-key` flag stay for anyone who turns it on. With it on, the relay can read the mail, so it is not end-to-end encryption. See [Encryption](encryption.md).
- Fixed before the 2.0 downloads were rebuilt: with the relay key on, a Subject start or a mail to a start address that was encrypted to the relay key, as Proton Mail does once it finds the key, went on still encrypted. An SMTP relay such as Resend refused it, so you got a bounce. Start mail is now opened and cleaned like a reply, and goes to the person encrypted to their key when it is known, plain otherwise. Start mail the relay can't open is refused with the reason before anything is sent, in every sending mode, or passed on unchanged with `ALIASZERO_ENCRYPTED_REPLIES=pass`. Tested live: a Subject start sent from Proton Mail, which Proton encrypted to the relay key, was opened and went out with no bounce.
- Fixed before the 2.0 downloads were rebuilt: a hidden Subject shown as `[...]`, the placeholder RFC 9788 uses, is now read from the encrypted part like `...`. The rebuilt downloads are signed with a new release key, and `release-signing.pub` holds its public half.
- One new database table, used only with the relay key on. The schema version stays 2. The Email Worker and `POST /inbound` are unchanged.

### Sending

- New `ALIASZERO_SEND` picks how mail goes out. `auto`, the default, uses whichever way is set up: with both, it delivers itself when port 25 answers at start and falls back to the SMTP relay when it does not. `relay` sends through an SMTP relay such as Resend, exactly as 1.x did, so a 1.x settings file works unchanged. `direct` has AliasZero deliver each mail itself to the recipient's mail servers on port 25, signed with `ALIASZERO_DKIM_KEY`, with no outside sending service. `aliaszero dkim-key FILE` makes the key and prints the DNS record. [Sending mail](sending.md) has both ways.
- Two ways to run `direct`: on a host where port 25 is open (own server), or with port 25 sent through a small exit server over WireGuard or `ALIASZERO_SOCKS5`. The exit server only passes on TLS it can't read.
- With `direct`, STARTTLS is always required, with TLS 1.2 or later and a checked certificate. MTA-STS is followed, and DANE TLSA records are checked when `ALIASZERO_DANE_RESOLVER` points to a validating resolver.
- With `direct`, mail that can't go out yet waits in a sealed queue on disk and is tried again on the usual mail server timing, then given up with a notice. Mail to your own owner mailboxes is never given up. A 5xx refusal is not retried. New commands `aliaszero queue` and `aliaszero queue drop ID`.
- New `ALIASZERO_EHLO_NAME` sets the name given in EHLO, to match reverse DNS.
- With `direct`, `aliaszero doctor` warns, and does not fail, when port 25 is blocked, because incoming mail still works and replies wait in the queue.
- Removed: the Resend event path. `/events`, `ALIASZERO_EVENTS_SECRET`, `ALIASZERO_SMTP_IDEMPOTENCY` and `aliaszero resend-tls` are gone. Those settings are ignored if still set, and `aliaszero check` names them. The SMTP relay itself, `ALIASZERO_SMTP_PQ` and the doctor's relay checks stay. The installer keeps `--smtp-host`, `--smtp-port` and `--smtp-user`, and adds `--send direct`, `--ehlo-name` and `--socks5`.
- Every forward carries a Message-ID. A customer's id too long to write is replaced with a fresh one.

### Spam scoring

- `ALIASZERO_SPAM_URL` sends customer mail to your own rspamd before it reaches you. Spam arrives marked with `X-Spam: Yes` and `[Spam]` in the Subject, or is refused with `ALIASZERO_SPAM_ACTION=reject`. If rspamd is down, mail still comes through. Off by default. See the setup guide.
- `ALIASZERO_SPAM_SENDER_IP=on` tells rspamd which server sent the mail, so it can check SPF and IP blocklists too. Off by default. Look at one real mail first, as the setup guide says.
- `ALIASZERO_SPAM_SPAMHAUS=on` adds Spamhaus's blocklists to the spam check. Off by default, because Spamhaus's free lists are for non-commercial, low-volume use. The setup guide says what Spamhaus asks for.

### Pause, turn off or block

- `aliaszero pause ADDRESS` holds new mail to one support address until you release it, and `aliaszero disable ADDRESS` refuses it. `aliaszero enable ADDRESS` turns it back on.
- `aliaszero block` drops mail from one sender, or from a whole domain written as `@domain`, without telling them. See the setup guide.

### Replies to everyone on the conversation

- With `ALIASZERO_REPLY_CC=on`, your reply also reaches the colleagues the customer wrote to, and they can answer on the same conversation. Off by default. See the setup guide.

### More domains on one install

- Set `ALIASZERO_MORE_DOMAINS` to answer for support addresses on several domains from one install. Customers only ever see the domain they wrote to. See the setup guide.
- Add a domain or a support address while the service runs with `aliaszero domains add` and `aliaszero addresses add`. No restart is needed.
- `aliaszero doctor` checks SPF and DKIM for each domain.

### Mail that fits every SMTP server

- Very long lines and 8-bit text are re-encoded when the mail provider needs it, so they arrive intact. Mail to an address with non-ASCII letters gets a clear refusal when the provider can't send it.

### Newsletters keep their unsubscribe button

- A newsletter sent to a support address keeps its list name and its unsubscribe link, when the sender's DKIM signature covers them. Email unsubscribe links are dropped so your own address stays private.

### A forward goes out once


### Counts and failed sends

- `aliaszero failures` shows the last sends your mail provider did not take, and why. `ALIASZERO_METRICS_TOKEN` turns on `/metrics` for a dashboard, with counts only. See the setup guide.

### Mail that fails DMARC

- `ALIASZERO_DMARC_ACTION=hold` keeps mail that fails DMARC on the server and sends you a note. Release it with `aliaszero release ID` or delete it with `aliaszero drop ID`. `reject` refuses it. The default, `label`, forwards it marked `Unverified:` as before. See the setup guide.

### As many support addresses as you need

- Add as many support addresses as you need in `ALIASZERO_ALIASES`. The installer and `aliaszero init` take `--alias` once per address. Before, they took one.
- `ALIASZERO_ALIAS_INBOXES` gives any address a mailbox of its own, and only that mailbox can answer as it. The installer and init take it as `--inbox`. See [Many support addresses](setup.md#many-support-addresses-each-with-its-own-inbox).
- `ALIASZERO_PGP_INBOX_KEYS` gives each inbox its own PGP key. A forward is only ever encrypted to the key of the mailbox it goes to.
- A start address can choose which support address it writes as: `reply+new.jane=customer.example=sales@example.com`. The clients have a helper for it.

## 1.7

Dated 2026-12-10 in the changelog. A copied Outlook mail can no longer start a conversation with someone you never wrote to.

### Outlook start mail waits for you

- Outlook.com and Microsoft 365 sign From, Date, Subject and Message-ID, but never To. In 1.6, anyone holding a recent Outlook mail of yours could change its To to a start address of their choice. AliasZero then sent it from the support address.
- Now such a mail is held, and you get a note. The note names the person and the subject. It also shows the first lines when the mail has a plain text part in UTF-8 or ASCII.
- When you reply to the note, your mail goes out as you wrote it.
- The note's address is `reply+ok.<code>@`. The code holds 128 random bits. It works once, for 24 hours, and only from the mailbox that wrote the held mail. An out-of-office reply doesn't count.
- One Outlook mail can be held for one start address only. At most 20 notes go out a day, set by `ALIASZERO_CONFIRM_DAILY_LIMIT`.
- `ALIASZERO_OUTLOOK_START=refuse` refuses such mail instead of holding it.
- Start mail from Gmail, Proton, iCloud and Apple Mail goes out at once, as before. So do replies from every provider.

### A mail goes out once

- One owner mail delivered to two `reply+` addresses at the same moment could go out in both conversations. Its Message-ID is now reserved right before the send, so only one delivery sends it.
- The record that a reply or start was sent now lasts 30 days. That is longer than the 7 day Date window, even when `ALIASZERO_KEEP_DAYS` deletes the conversation sooner. Before, a copy of a start mail could go out again once its conversation was pruned.

### Database, clients and builds

- The database gets one new table for held mail. Its schema version stays 2, so 1.6 can still open it.
- The Go, TypeScript and Python clients move to 1.7.0. The Go client installs with `@v1.7.0`.
- The 1.7 downloads are built from the tagged commit with the same settings as `.goreleaser.yaml`, and carry `SHA256SUMS` but no signed build provenance.

### Tests and docs

- Tested live with Proton Mail and Outlook.com. Mail from Outlook reached the owner. The owner's reply and a new conversation reached Outlook from `support@` with no owner address in the headers. A start mail from an Outlook mailbox that isn't the owner's was refused.
- `SECURITY.md`, the README, `docs/REPLY-ROUTING.md` and `docs/SECURITY_MODEL.md` no longer say that each Outlook mail can be sent only once. Copies arriving together could both go out. They also no longer say that a start address only reaches someone you wrote to, because anyone can type one.

## 1.6

Dated 2026-12-06. Tag `v1.6.0`.

### Your mailbox address can't reach a customer through the support address

- A forward's From is now the conversation's `reply+` address, the same as its Reply-To. Some mail apps answer to From rather than Reply-To, so plain Reply now goes back through AliasZero either way. The forward still shows the customer's name and address in the display name.
- New: start addresses. Write to `reply+new.jane=customer.example@example.com` from your own mailbox. AliasZero sends your message to `jane@customer.example` from the support address, with the same owner checks as a reply: your mailbox, DKIM, the date window and the daily cap. Use it to write first, or to move someone who mailed your own address over to the support address. Their answer comes back with a `reply+` address. The Go, TypeScript and Python clients have a `StartAddress` helper.
- New `docs/REPLY-ROUTING.md`. It covers both routes, how an answer could still leave from your own address, and how to check routing. New `AGENTS.md` holds the rules for AI agents.
- The Email Worker no longer forwards raw mail around the relay by default. When the server can't take a message, the Worker tells the sender's server to try again later, so nothing arrives in your inbox without a `reply+` address. `ALIASZERO_FALLBACK=retry` is the new default, and the old value `forward` now means retry too. The old raw forward is still there as `forward-unsafe`, for anyone who would rather get the mail late than have it held.

### Hidden copies of your address and name are rewritten

- Your name in quote lines becomes the support name, as the address beside it already did. That covers "On Monday, Your Name <...> wrote:", "Your Name wrote:" and Outlook's "From: Your Name". AliasZero takes the name from your reply's own From, Sender and Reply-To. The new setting `ALIASZERO_OWNER_NAMES` adds other names your mail apps use. A name you type yourself outside a quote line goes out as written.
- Your address and name are rewritten inside attached contact cards (vCard), calendar replies and invites (`.ics`), attached emails (`message/rfc822` and `.eml` files), base64 and quoted-printable parts, folded lines and attachment file names. Calendar and vCard lines are folded again at 75 octets.
- Signed replies (PGP/MIME and S/MIME) are no longer refused just because they quote the conversation's `reply+` address. They go out unsigned and are cleaned like any other reply. A later item says more.
- The TypeScript and Python clients and the Email Worker now send sender addresses with letters outside plain ASCII, such as `jöse@exämple.example` or `李@例え.example`. Before, the first kind failed the signature check and the second couldn't be sent at all. The server already accepted both.
- A failed send to your mailbox is retried properly. Before, the retry was taken for a duplicate and the mail was dropped.
- Slow uploads can no longer use up the server's memory budget for unchecked posts. A post that arrives too slowly is asked to try again (503) instead of refused.
- From and Reply-To must be plain addresses before they reach the mail envelope. Thread lookup reads at most 100 message ids from References.
- With `ALIASZERO_FALLBACK=forward-unsafe`, owner replies and unlisted addresses wait at the sender instead of bouncing. With `off`, the bounce text no longer promises a retry.
- The TypeScript and Python clients accept the `duplicate` status. The installer finds Go under sudo, explains an old Go, and prints the full Worker steps.
- The README explains how to reply from Gmail, iCloud (Apple Mail) or Outlook as well, by adding each mailbox to `ALIASZERO_OWNERS`. The Go client README installs `@v1.6.0`.

### A captured mail can't be sent on, and no customer mail is lost

- Your provider's DKIM signature must now cover Date, Message-ID and To. The `reply+` or start address must be in the signed To or a signed Cc. Before, someone holding a signed mail you sent them could add an unsigned Cc with a start address and have the relay send your mail from `support@` to anyone. Gmail, Proton and iCloud replies, with or without a Cc, go out as before.
- Outlook.com, Hotmail, Live, MSN and Microsoft 365 don't sign To. Their replies are accepted by default when Microsoft made the signature. That means a Microsoft signing domain, or a custom domain whose DKIM selector points to Microsoft. Only the address they arrived at must be in To or Cc. The new setting `ALIASZERO_ALLOW_OUTLOOK=0` refuses them. `ALIASZERO_ALLOW_UNSIGNED_TO=1` accepts other providers that don't sign To. `SECURITY.md` spells out the risk: anyone holding a recent signed Outlook mail of yours can send it to a reply or start address while its Date is within 7 days.
- A signature whose `t=` time is older than 7 days is refused, like an old Date. A signature without `t=`, as iCloud and Outlook send, is still accepted.
- A reply may carry Mime-Version, Content-Type and Content-Transfer-Encoding only once, so an unsigned copy added on top is never sent to the customer. At most 5 DKIM signatures are checked. Mail with more is refused.
- Bounces and read receipts that reach the support address are dropped without a bounce of their own, so a failed forward can no longer loop. Other automatic customer mail is still forwarded.
- A permanent refusal (5xx) from your SMTP provider now bounces to the sender instead of being retried for days. The customer's bounce carries only the status codes, never the provider's text, which could name your mailbox.
- The per-customer hourly limit is now temporary. The server answers 429 and the sender's server tries again later. It counts only forwarded messages, so retries during an outage no longer use it up.
- Customer mail without a Message-ID is no longer forwarded twice when it is delivered again.
- One mail of yours to two start addresses now reaches both people. Before, the second was dropped without a bounce.
- Forwards and your own replies and starts have separate daily counts, each up to `ALIASZERO_DAILY_SEND_LIMIT`, so strangers can't use up your ability to answer.
- Out-of-office replies marked with `Precedence: bulk`, `junk` or `list`, `X-Autoreply` or `X-Autorespond` are no longer sent to customers.
- Start mails keep only threading ids the customer can know. Ids from your mail provider are dropped, also when your mailbox is on a domain of your own hosted by a big provider.
- The SMTP client greets with your domain instead of `localhost`. It gives each command its own deadline and waits up to five minutes for the provider's answer after the message. The server no longer cuts a slow send short after 60 seconds.
- A retry that reaches the relay while a slow first send of the same message is still under way is told to try again later, instead of being sent a second time. The retry after that finds the first send recorded.
- No header line the relay writes is longer than 998 characters.
- The Worker bounces mail for good only on the relay's own refusals, 413 and 422. Before, any other 4xx, such as a 403 or 404 from Cloudflare, Caddy or a proxy in front of the relay, bounced customer mail for good. Now it goes to `ALIASZERO_FALLBACK`, which by default tells the sender's server to try again later.
- The Worker stops waiting for the relay after 90 seconds and handles that like a relay that is down. The new optional Worker setting `ALIASZERO_TIMEOUT_MS` changes the wait.

### More hidden copies caught, and unchecked replies refused

- Your name is rewritten in HTML quote lines, where Gmail and Apple Mail write `Name &lt;<a href="mailto:...">...</a>&gt; wrote:`. This also works when the name holds a no-break space or HTML entities such as `&eacute;`, and in Latin-1, Windows-1252 and UTF-16 text.
- Your address is rewritten with a sub-address (`you+tag@`), in the punycode or Unicode spelling of its domain, as `&commat;`, `&#064;` or `&#x0040;`, right after a percent escape such as `mailto%3A`, and when a file extension such as `.vcf` follows it.
- File names are read whole before they are matched, also when split by RFC 2231 or written in RFC 2047 encoded words. Your name in a file name, such as `Your Name.vcf`, becomes the support name. A vCard's `N` field is rewritten as well as `FN`.
- The Subject, and the file name in the top-level Content-Type and Content-Disposition, are rewritten too. A single-part reply keeps its Content-Disposition.
- In attached emails, names and addresses in encoded words are rewritten. `Received` and `X-Originating-IP` lines, which name your computer and network, are dropped.
- A Content-ID made under your mail domain, as Thunderbird writes for inline images, and the `cid:` link to it now use the support domain.
- An address split by a `format=flowed` line break, uuencoded text and base64 without padding are read and rewritten. Five nested forwards are all checked.
- A preamble or epilogue that names you is dropped.
- A reply with a part that can't be decoded is refused instead of sent unchecked. That covers a broken MIME structure, a missing closing line, invalid base64, an unknown transfer encoding and nesting deeper than 20 levels. A reply with Outlook's `winmail.dat` is refused too. Each bounce says what to do.
- A signed reply (PGP/MIME, inline PGP, or S/MIME with a separate signature) now goes out unsigned. The signature, its certificate and any attached public key are left out, because they named your address. So Proton Mail replies with signing or "Attach public key" turned on go through. An opaque S/MIME message is still refused when it names your private address.
- A start address no longer tells a stranger whether a guessed address is yours. The sender is checked first. A stranger and a failed signature get the same bounce: "this address only accepts replies from the mailbox owner".
- Log lines now also mask addresses with a Unicode or quoted local part, and Unicode domains.

### Builds and tests

- The 1.6 downloads were rebuilt from the tagged commit with the same build settings as `.goreleaser.yaml`. They carry `SHA256SUMS` but no signed build provenance.
- Tested on full round trips with Proton Mail and iCloud Mail. A customer wrote to `support@`. The mail reached the owner's inbox with a `reply+` address. The owner's reply went back to the customer from `support@` in the same thread.

## 1.5

Dated 2026-12-02. Tag `v1.5.0`.

AliasZero is out of beta. The full loop was tested with real mail. A customer wrote to `support@`, and AliasZero forwarded it to the owner's inbox with a `reply+` address. The owner's reply reached the customer from `support@` in the same thread. On a test thread, the headers of the relayed reply showed DKIM, SPF and DMARC passing for the domain and no owner address.

- The README, the Pages site and the status badge say live. The beta section is now "Status and limits".
- The Go, TypeScript and Python clients move from 0.1 to 1.5 with the server, so every part of a release carries the same number.
- The installer stamps the binary with the release it was built from, so `aliaszero version` shows it.
- The README and CONTRIBUTING say which client paths are tested with real mail, and how a client change is carried to the others.
- Fixes found during setup testing. The installer's closing notes now name the Worker setting `ALIASZERO_URL`. They said `ALIASZERO_ENDPOINT`. They now say that reply addresses reach the Worker through Subaddressing and a `reply@` rule. They said `reply+*`, while the setup guide uses Subaddressing with a `reply@` rule. The README and setup guide quote the real refusal a stranger's reply gets: "this address only accepts replies from the mailbox owner".
- New troubleshooting notes. A Cloudflare rate-limit rule on every POST also counts the Worker's posts. Some SMTP relays replace the Message-ID, and threading still works through `In-Reply-To` and `References`. The doctor's DMARC, MTA-STS and TLS-RPT warnings on a new install are expected. Provider footers, Proton's among them, stay in the body until you turn them off at the provider.
- The 1.5 downloads carry `SHA256SUMS` and signed build provenance.

## 1.0.1

Dated 2026-11-30. Tag `v1.0.1`.

- Release binaries print their version with `aliaszero version`. The 1.0 binaries printed `dev`.

## 1.0

Dated 2026-11-30. Tag `v1.0.0`. The first tagged release, in beta.

- A signed owner reply is bound to its own conversation and must be recently dated. Each reply is sent once.
- A reply with a second From header, a broken header line or repeated signed headers is refused.
- Customer addresses, names and tokens are sealed in the database with AES-256-GCM. An existing database is moved over on first start.
- Your owner addresses are removed from quotes and signatures by default (`ALIASZERO_LEAK_POLICY`).
- Forwards show the sender's real address, and a label when Cloudflare reports a DMARC failure.
- A per-customer hourly limit and a daily send cap.
- Optional PGP/MIME encryption of forwards to your key, and of replies to customers who publish a key through WKD.
- The Worker marks any copy that skipped the relay with `X-AliasZero-Fallback`. `ALIASZERO_FALLBACK=off` refuses instead.
- New commands: `doctor`, `init`, `threads`, `revoke`, `reopen`, `revoke-customer` and `wkd`, plus a one-command installer.
- A Go client (`clients/go`, standard library only) with a ready `net/http` contact-form handler and an example form.
- TypeScript and Python clients for contact forms, with React, Node and Django examples.
- Release builds with checksums and signed build provenance, pinned workflows, Dependabot, CodeQL and Go fuzz targets.

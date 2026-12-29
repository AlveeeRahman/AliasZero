# Mail hosting with Stalwart

AliasZero can also give your customers their own mailboxes, such as `support@their-domain.com`, that they read in Gmail, Outlook, Apple Mail or any other mail app. This mode is optional and off by default. With it off, nothing on this page runs and AliasZero works exactly as before.

AliasZero doesn't store the mail itself. It drives a [Stalwart](https://stalw.art) mail server that you run, which keeps the mailboxes and speaks SMTP, IMAP and JMAP. AliasZero adds the parts a hosting service needs around it: a link for each customer, a panel where they add their domain and mailboxes, ownership checks, and DNS checks that hold a domain back until its mail can be trusted.

The relay keeps sending the way you set it up. Turning on mail hosting doesn't change `ALIASZERO_SEND` or your SMTP relay.

Reading a hosted mailbox in Gmail or Outlook is open for testers. If you try it, please tell us what worked and what didn't in a GitHub issue.

## How it works

1. You make a customer with `aliaszero mailhost customer NAME`. It prints a private link to that customer's panel.
2. The customer opens the link and adds a domain. The panel shows one TXT record that proves they own it.
3. Once that record is in DNS, AliasZero adds the domain to Stalwart, which makes its DKIM keys. The panel then lists every record the domain needs.
4. The customer adds the records and presses Check. When every required record is right, the domain is ready.
5. The customer makes mailboxes, each with its own password, and signs in to them from any mail app.
6. Once a day AliasZero checks the records of every ready domain again. Receivers look the records up for each message, so one removed after setup can send the domain's mail to spam. If a required record has gone or changed, the panel marks the domain "Records missing", names the records and asks the customer to put them back, and the log warns the operator. The domain's mailboxes keep working in the meantime.

The SPF and DMARC records matter most after setup, because they decide whether mail forged with the domain is refused, by other receivers and by your own Stalwart for your other customers. While the latest check finds either one wrong or gone, for example an SPF record that now includes one ending in `+all`, the panel makes no new mailboxes on the domain and tells the customer why. If the daily check keeps finding it wrong for several days in a row, the domain is held: the panel and `aliaszero mailhost customers` say so, and the log warns the operator. A hold changes nothing on Stalwart. The domain's mailboxes keep sending and receiving, and mail forged with the domain can still pass SPF and DMARC at receivers, your Stalwart included, until the customer fixes the record. A check that finds both records right lifts the hold at once, and a lookup that fails doesn't count. If you need the domain's mail stopped before then, turn the domain off in Stalwart (`Domain`, `enable`): its mailboxes can then no longer sign in and mail to it is refused. That doesn't stop mail forged From it, which only the domain's own records can do.

A domain is never added to Stalwart before its owner is proven, so nobody can claim a domain they don't control. Until then a domain is only a claim. Two customers can claim the same name, and the first to publish their ownership record wins it, so a stranger who types your domain first can't lock you out. A claim nobody proves is dropped after a while. A name another account has already proven can't be added, and the panel says only that it can't be set up on that account, the same words it gives when the proof itself is refused. Checking a name that isn't in a customer's list never says whether it is hosted for someone else. Names in other scripts are read the IDNA2008 way, as Stalwart reads them, so `faß.example` and `fass.example` are two names. A label that mixes scripts, such as Latin with one Cyrillic letter, is refused ([UTS 39](https://www.unicode.org/reports/tr39/), section 5.2), and so is a name whose letters only look like those of a name another account has proven, such as Cyrillic letters that read as a Latin name, or `ß` in place of `ss`. A plain name is never refused for looking like another one, so its owner can always add it.

The ownership record must stay in place after setup. The daily check looks for it too. If it is gone, the panel asks the customer to put it back and the log warns the operator. If it stays gone, the domain is released: it is no longer proven, no new mailboxes can be made on it, and an account that now controls the domain's DNS can prove it. A lookup that fails doesn't count, and one that finds the record again starts over. Nothing is deleted: the earlier mailboxes and their mail stay on Stalwart. Until the operator acts, mail to the domain still reaches those mailboxes, and they can still sign in and send, as long as the domain's MX points at your server. The new owner's domain isn't added to Stalwart while those mailboxes are there. The log tells the operator, who moves or removes them in Stalwart and then runs `aliaszero mailhost release DOMAIN`.

## What the DNS check asks for

These records are required. The domain isn't ready until each one is right.

| Record | What the check wants |
|---|---|
| Ownership (`_aliaszero-verify` TXT) | The exact value the panel shows. |
| MX | Your Stalwart server has the lowest MX number, on its own, because senders try the lowest number first ([RFC 5321](https://www.rfc-editor.org/rfc/rfc5321#section-5.1), section 5.1). A backup MX with a higher number passes with a note, because mail that reaches it skips Stalwart's checks unless it hands everything on. A host with the same or a lower number fails. |
| SPF (TXT on the domain) | One SPF record that allows the mail server and ends in `-all` or `~all`. Extra senders, such as a newsletter service, are fine. Two SPF records are refused, because receivers treat that as an error ([RFC 7208](https://www.rfc-editor.org/rfc/rfc7208#section-4.5), section 4.5). A record that lets any server send is refused too: `+all`, a bare `all` or `?all`, or address ranges that together cover a large share of the internet. So is a record with anything after its `all`, because receivers stop there and never use it ([RFC 7208](https://www.rfc-editor.org/rfc/rfc7208#section-5.1), section 5.1). The check follows `include:` and `redirect=` the way receivers do. It refuses a record that leads to one that lets any server send, to a name with no SPF record, or round in a loop, or that needs more DNS lookups than receivers make ([RFC 7208](https://www.rfc-editor.org/rfc/rfc7208#section-4.6.4), section 4.6.4). `exists:` and macros (`%{...}`) are refused, because they change with each message and the panel can't check them. `ptr` is refused too, because SPF says not to use it ([RFC 7208](https://www.rfc-editor.org/rfc/rfc7208#section-5.5), section 5.5), and so is a record with more names that DNS has no answer for than receivers allow (section 4.6.4). |
| DKIM (every key Stalwart made) | The same public key Stalwart signs with. Stalwart signs with an RSA key and an Ed25519 key, and both must be published, because some receivers still only check RSA. |
| DMARC (`_dmarc` TXT) | One DMARC record with a `p=` policy, wherever the tag sits in the record. `p=reject` and `p=quarantine` pass. `p=none` passes with a note: it meets the large mail providers' sender rules, but it only reports, so mail forged with the customer's domain still reaches inboxes. A record without a valid `p=` but with a `rua=` report address counts as `p=none` and gets the same note. Test mode (`t=y`) and a `pct` below 100 also get a note, and so does an `sp=` or `np=` policy weaker than `p=`, because receivers apply it to the domain's subdomains, or to subdomains that don't exist, in place of `p=`. A record with the same tag twice, such as two `p=` tags, is refused with the reason, because receivers read it in different ways. |

The panel also lists records that help but that mail works without: MTA-STS and TLS reporting, which ask other servers to use checked TLS ([RFC 8461](https://www.rfc-editor.org/rfc/rfc8461), [RFC 8460](https://www.rfc-editor.org/rfc/rfc8460)), and service and auto-setup records, which let mail apps find the server by themselves ([RFC 6186](https://www.rfc-editor.org/rfc/rfc6186), [RFC 8314](https://www.rfc-editor.org/rfc/rfc8314)).

SPF, DKIM and DMARC are how a receiving server tells a stranger's mail that claims to come from a domain from the real thing. They only stop forged mail when the receiver acts on them. That is why the panel holds a domain back until its records are in place, and keeps a note next to a `p=none` policy until the customer moves to `quarantine` or `reject`.

## Checks AliasZero turns on in Stalwart

Out of the box, Stalwart checks DMARC on incoming mail but only records the result, so mail forged with a domain whose policy is `reject` still lands in the Inbox. Stalwart also checks that a signed-in mailbox sends with its own envelope address, but not the From line people see, and it lets a mailbox's own filter rules (Sieve scripts) rewrite header lines. AliasZero turns these checks on through Stalwart's management API when the relay starts, before it makes each mailbox, and when you run `aliaszero mailhost ping`:

| What it does | Stalwart setting |
|---|---|
| Refuses mail from outside that fails DMARC when the sender's domain has `p=reject` | `SenderAuth`, `dmarcVerify`: `strict` for port 25 |
| Files mail from outside in Junk when it fails DMARC and the sender's domain has `p=quarantine` | a spam filter tag `DMARC_POLICY_QUARANTINE` that scores as spam (`SpamTag`, type Score, at least `SpamSettings` `scoreSpam`) |
| Refuses mail a mailbox sends unless its From address is on the mailbox's domain, so one customer can't send as another. A display name or comment that holds an address on another domain is refused too, and so is a `Sender` line on another domain | the system Sieve script `aliaszero-from-check`, run for signed-in mail by `MtaStageData`, `script` |
| Stops a mailbox's filter rules from writing header lines, so mail they redirect can't carry another customer's From | `SieveUserInterpreter`, `disableCapabilities`: `editheader`, `enclose` and `replace` are added, and anything you turned off stays off |
| Counts every recipient of the mail a mailbox sends toward its hourly limit | an `MtaInboundThrottle` named `AliasZero: ...`, keyed on the signed-in account |
| Holds back mail a mailbox's filter rules send (redirects, notifications, automatic replies) once it passes the hourly limit | `MtaOutboundThrottle` entries named `AliasZero: ...` |

Turning off those filter extensions only affects scripts that use them: such a script no longer runs, and the mail it would have handled goes to the Inbox. If you changed one of these settings in Stalwart yourself, AliasZero leaves it alone. `aliaszero mailhost ping` and the log then name the check that isn't in place and the setting to change. SPF failures alone aren't refused, because mail forwarded by another server fails SPF and is judged by DMARC instead ([RFC 7489](https://www.rfc-editor.org/rfc/rfc7489#section-10.1), section 10.1).

Mailboxes made through the panel can't save filter scripts of their own, over JMAP or ManageSieve, because a script's automatic reply can name any From address and Stalwart has no setting that ties it to the mailbox's own one. The out-of-office reply that mail apps set (JMAP `VacationResponse`) still works. Mailboxes made before you upgraded get the same rule when the relay starts, once a day after that, and when you run `aliaszero mailhost ping`: AliasZero turns off `jmapSieveScriptCreate`, `jmapSieveScriptUpdate`, `sievePutScript` and `sieveSetActive` in their permissions, merged with what they had. Each script of theirs that could send mail as another customer (an automatic reply with its own From address, a redirect, or a rule that changes header lines) is turned off and its text is kept as comments, so it does nothing even if it is turned on again. Nothing is deleted, and the log and `ping` list each change. This covers every mailbox on the domains the panel added to Stalwart, including ones made in Stalwart by hand. When an out-of-office reply has no subject of its own, Stalwart writes its subject as a prefix followed by the subject of the mail it answers, control characters included, and signs the reply with the customer's domain. So a stranger who writes to the mailbox chooses most of that subject, and the address it goes to. Stalwart 1.4 has no setting that turns this off or refuses an out-of-office reply without a subject: `SieveUserInterpreter` `defaultSubjectPrefix` only changes the prefix (`Auto: `), and `defaultSubject` is used only when the mail answered has no subject at all. Ask customers to give their out-of-office reply a subject: Stalwart then uses it as written. The hourly limits on automatic replies above still apply.

Mailboxes made through the panel can't share a folder, calendar, address book or file with another account. Out of the box Stalwart lets any account share with any other on the server, whatever its domain, so one customer could put a folder of mail that shows another customer's own address in From into that customer's mail app, where it appears under "Shared Folders" without passing any of the checks above. AliasZero turns off `imapAclSet` (IMAP `SETACL` and `DELETEACL`, [RFC 4314](https://www.rfc-editor.org/rfc/rfc4314)) and `davCalAcl`, `davCardAcl` and `davFileAcl` (the WebDAV `ACL` method, [RFC 3744](https://www.rfc-editor.org/rfc/rfc3744)). Stalwart 1.4 has no right for JMAP sharing alone, so AliasZero also turns off `jmapMailboxCreate`, `jmapMailboxUpdate`, `jmapCalendarCreate`, `jmapCalendarUpdate`, `jmapAddressBookCreate`, `jmapAddressBookUpdate`, `jmapFileNodeCreate` and `jmapFileNodeUpdate`. Mail apps that use JMAP can still read, send, move and delete mail, but folders, calendars and address books are made and renamed over IMAP, CalDAV and CardDAV, which work as before. Mailboxes made before you upgraded get the same rights at the same times as the filter script rule, and each share they made with an account on another domain, or with one Stalwart no longer has, is taken back. Shares between mailboxes on the same domain stay, and the folder and its mail stay. The log and `ping` list each change. AliasZero doesn't check Stalwart's Exchange protocols, which are off out of the box; keep them off on a server that hosts customers' mailboxes.

A mailbox can send From any address on its own domain. The relay's `reply+` addresses work when the relay sends through a mailbox on the same domain.

Stalwart's DMARC check can't judge mail from outside whose From line has a name but no address, so it delivers such mail. Stalwart's spam filter marks it with the tag `FROM_INVALID`. If you want it refused, add a spam filter tag `FROM_INVALID` of type Reject (`SpamTag`). The tag also marks other From lines Stalwart can't read, so watch your log for a while after you turn it on.

## What your Stalwart server needs

Receivers judge a mail server by more than its records. Before you give anyone a mailbox, check these on the server.

- A host name, such as `mail.example.com`, with an A (and AAAA, if it has IPv6) record pointing to the server.
- Reverse DNS (PTR) for each of the server's addresses that gives back that same host name. Your hosting provider sets this, not your DNS provider. Gmail's sender guidelines require it, and other large providers check it too.
- Stalwart's own host name set to that same name, so it uses it in `EHLO`.
- A TLS certificate for the host name. Stalwart can get one from Let's Encrypt by itself.
- Port 25 open in both directions. Many cloud providers block outgoing port 25. If yours does, set Stalwart to send through a relay, and add the relay to the SPF record.
- Ports 993 (IMAP), 465 (sending) and 587 (sending with STARTTLS) open for mail apps. RFC 8314 recommends implicit TLS, which is 993 and 465, and keeps 587 for apps that can't use it yet.
- The server's address not on a blocklist. Check it before you start.

## Mail app settings

Each verified domain on the customer panel shows the settings to type into a mail app. The server name is the host in the domain's MX record.

| Setting | Value |
|---|---|
| Incoming mail (IMAP) | the mail server's host name, port 993, SSL/TLS |
| Outgoing mail (SMTP) | the same host, port 465, SSL/TLS. Apps without an SSL/TLS choice for sending use port 587 with STARTTLS |
| User name | the full mail address, such as `support@their-domain.com` |
| Password | the one set for that mailbox on the panel |

Most mail apps find these by themselves from SRV records ([RFC 6186](https://www.rfc-editor.org/rfc/rfc6186)). Stalwart lists them with the domain's other records, and the panel shows them as optional: `_imaps._tcp` for IMAP on 993 and `_submissions._tcp` for sending on 465 ([RFC 8314](https://www.rfc-editor.org/rfc/rfc8314), section 5.1). It also lists autoconfig and autodiscover names, which Thunderbird and Outlook read.

## Settings

Put these in AliasZero's environment file, next to the relay's settings.

| Variable | Default | What it does |
|---|---|---|
| `ALIASZERO_MAILHOST` | `off` | `stalwart` turns mail hosting on. |
| `ALIASZERO_STALWART_URL` | | Stalwart's web address, such as `https://mail.example.com`. Plain `http` is only allowed to an address on the same machine, such as `http://127.0.0.1:8080`. |
| `ALIASZERO_STALWART_USER` | | Leave empty to sign in with a Stalwart API key. Set it to sign in as that Stalwart administrator with a password. |
| `ALIASZERO_STALWART_SECRET_FILE` | | Full path of a file that holds the API key or password. Make it readable only by the `aliaszero` user. |
| `ALIASZERO_MAILHOST_LISTEN` | `127.0.0.1:8091` | Where the customer panel listens. Keep it on `127.0.0.1` and put a reverse proxy with TLS in front. |
| `ALIASZERO_MAILHOST_PUBLIC_URL` | | The panel's `https` address as customers see it. It goes into the links that `aliaszero mailhost customer` prints. |
| `ALIASZERO_MAILHOST_DB` | `mailhost.db` next to the relay's database | Where customers, domains and mailboxes are kept. |
| `ALIASZERO_MAILHOST_MAX_DOMAINS` | `1` | Domains each new customer may add. |
| `ALIASZERO_MAILHOST_MAX_MAILBOXES` | `5` | Mailboxes each new customer may make. |
| `ALIASZERO_MAILHOST_QUOTA_MB` | `1024` | Storage for each mailbox, in megabytes. |
| `ALIASZERO_MAILHOST_SENDS_PER_HOUR` | `20` | Recipients each hosted mailbox may send to in an hour: one message to five people counts as five. AliasZero sets this as a throttle in Stalwart, keyed on the signed-in account, so each mailbox has its own count and mail from outside isn't counted. Stalwart refuses more recipients with a temporary error, and the mail app tries again later. Mail a mailbox's filter rules send, such as a redirect, has its own count with the same limit, and mail over it waits in Stalwart's queue for the next hour. Automatic replies have no return address, so they share one count for the whole server, and each receiving domain also gets no more of them than one mailbox's limit. |

`aliaszero check` shows whether mail hosting is on and where the panel listens. If Stalwart can't be reached when the server starts, AliasZero logs a warning and keeps relaying mail. The panel never stops the relay.

## The customer panel behind a reverse proxy

With Caddy, give the panel its own site block:

```
mail-panel.example.com {
	reverse_proxy 127.0.0.1:8091
}
```

The panel refuses forms sent from other sites, sends a strict Content Security Policy, and never caches its pages. Each customer's link holds a secret, and AliasZero stores only a hash of it. Treat the link like a password. Running `aliaszero mailhost customer NAME` again for the same name makes a new link, and the old one stops working.

## Commands

```
aliaszero mailhost customer NAME   # make a customer, or give them a new link
aliaszero mailhost customers       # list customers, their domains and limits
aliaszero mailhost release DOMAIN  # drop the records of a released domain, once its old mailboxes are off Stalwart
aliaszero mailhost ping            # check that AliasZero can reach Stalwart, and set and list the checks above
```

The limits a customer gets are the ones set when their link was made. Change the settings and run `aliaszero mailhost customer NAME` again to give them new ones.

## Sending the relay's mail through Stalwart

You can point the relay's SMTP settings at your own Stalwart server instead of a sending service. Make a mailbox for the address the relay sends from, then set `ALIASZERO_SMTP_HOST` to the Stalwart host name, `ALIASZERO_SMTP_PORT` to `465` or `587`, and `ALIASZERO_SMTP_USERNAME` and `ALIASZERO_SMTP_PASSWORD` to that mailbox. The relay's forwards name the customer in the From line's display name, so AliasZero gives that mailbox a From check without the display name test, and the From address must still be on the mailbox's domain. Keep `ALIASZERO_DAILY_SEND_LIMIT` within what your server's address can send without being slowed down by the big mail providers.

## Backups

Back up Stalwart's data directory, which holds the mail, and `mailhost.db`. The two belong together. Restore them from the same moment.

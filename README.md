## A tribute

The AliasZero v2 is a tribute from the future Pirate King to his big brother, Dr. Hee-Yong Kwon. The head-of-line blocking work and the QUIC integration was done following his big brother's publication referenced below. Let history record this as Mr. Pirate's first ever gift to humanity along with a gift to his big brother!

His paper looks at IEEE 2030.5, the standard a utility uses to control distributed energy resources such as solar inverters and battery storage. It runs HTTP/1.1 over TCP, so every message waits in one line. A lost packet holds up all the bytes behind it until it is sent again, and a few heavy requests hold up the control command queued after them. On a commercial 3 kW solar inverter, a control command sent behind four heavy monitoring requests on one connection finished about 1.8 s after the first request. Suricata, an intrusion detection system, ran with the open Emerging Threats rules and raised no alert specific to either attack. One fix the paper names is to carry each message on its own stream, as QUIC does, so a lost packet holds up only the stream it belongs to.

AliasZero Line applies that fix to mail between two AliasZero servers. Each message gets its own QUIC stream, so a lost packet holds up only its own message. In our cloud lab, a small message sent behind four 1 MiB messages arrived in 37 ms over Line and in about 1.8 s over one TCP connection. At 2% packet loss it took 63 ms over Line and 9.8 s over TCP CUBIC (1.8 s over TCP BBR). Both comparisons used a single TCP connection. Since 2.1.0 Line is on by default between two AliasZero servers that publish their records. [Version 2 on the docs site](https://alveeerahman.github.io/AliasZero/docs/version-2.html) explains it in plain words, and [docs/V2-LINE.md](docs/V2-LINE.md) has every measurement.

> H.-Y. Kwon, A. Kareti, K.-T. Kim, B. Ahn, A. R. Akash and T. Kim, "Disrupting IEEE 2030.5 Standard Distributed Energy Resources (DER) Networks: Head-of-Line Blocking," in 2026 IEEE International Conference on Smart Grid Communications (SmartGridComm), 2026. DOI: [10.1109/SMARTGRIDCOMM69338.2026.11801632](https://doi.org/10.1109/SMARTGRIDCOMM69338.2026.11801632)

---

**[AliasZero on BuildForPeople](https://buildforpeople.dev/p/aliaszero)** is the main page for this project: what it does, who it is for and how to get it.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="logo/aliaszero-logo-dark.svg">
    <img src="logo/aliaszero-logo-light.svg" alt="AliasZero logo: an envelope wearing a blue mask" width="360">
  </picture>
</p>

<p align="center">
<img src="https://img.shields.io/badge/status-live-brightgreen.svg" alt="Status: live">
<a href="https://github.com/AlveeeRahman/AliasZero/releases/latest"><img src="https://img.shields.io/github/v/release/AlveeeRahman/AliasZero?label=release" alt="Latest release"></a>
<a href="https://github.com/AlveeeRahman/AliasZero/actions/workflows/ci.yml"><img src="https://github.com/AlveeeRahman/AliasZero/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
<a href="https://scorecard.dev/viewer/?uri=github.com/AlveeeRahman/AliasZero"><img src="https://api.scorecard.dev/projects/github.com/AlveeeRahman/AliasZero/badge" alt="OpenSSF Scorecard"></a>
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
<img src="https://img.shields.io/badge/Go-1.27-00ADD8.svg" alt="Go 1.27">
<img src="https://img.shields.io/badge/clients-Go%20%7C%20TypeScript%20%7C%20Python-lightgrey.svg" alt="Clients for Go, TypeScript and Python">
<img src="https://img.shields.io/badge/Cloudflare-Email%20Workers-F38020.svg" alt="Cloudflare Email Workers">
<img src="https://img.shields.io/badge/SMTP-port%2025%2C%20STARTTLS-lightgrey.svg" alt="SMTP on port 25 with STARTTLS">
</p>

Email-forwarding services forward mail for `support@yourdomain` to your inbox for free. Replying from `support@` is the part they charge for. Their free plans send nothing, so you pay every month before a single answer can go out from your domain. Gmail's "Send as" used to be the free way around that, and [Google's help page](https://support.google.com/mail/answer/17101213) says Gmail stops supporting it for outside addresses from January 2027.

AliasZero gives you both halves for free, as open source you run yourself. It isn't only for `support@`. Any address on your domain works, such as `support@`, `founder@`, `sales@` or `hello@`, as many as you need, and each can go to its own inbox. Mail to `support@yourdomain` reaches your Gmail, Proton, Outlook or iCloud inbox. You press Reply as usual, and the customer gets the answer from `support@yourdomain` in the same thread, signed for your domain so it passes DMARC. Your personal address never reaches them.

It is a small Go server and a Cloudflare Email Worker. It runs on any Linux host you already have and sends replies one of two ways: through an SMTP relay such as Resend (the default, as in 1.x), or itself straight to the receiving servers with its own DKIM signature and no outside sending account. Direct delivery runs from your own server where port 25 is open, or through a small exit server you rent that carries port 25 over WireGuard and sees only TLS it can't read ([Sending mail](docs-src/sending.md)).

Licence: MIT. It needs no account with us, no dashboard and no hosted service: you run it, and your mail stays between you, Cloudflare and your server.

<details>
<summary><b>Stats for nerds</b> (how a reply is trusted)</summary>

A reply goes out only when its From address is one of your mailboxes and it carries a DKIM signature aligned with that address, so the signature itself is the proof of who wrote it. It must hold exactly one From, no repeated signed headers, the reply address of its own conversation and a recent date, so a signed copy can't be moved or replayed. The message the customer gets is rebuilt from scratch, keeping only the MIME headers, with threading ids mapped to ids the customer has already seen. Each post from the Worker is signed with HMAC-SHA256 over a timestamp, the envelope and the body, and only a recent one is accepted. Customer addresses, names and tokens are sealed in SQLite with AES-256-GCM and found again by blind index.

</details>

## Contents

<ol type="I">
<li><a href="#why-aliaszero">Why AliasZero</a></li>
<li><a href="#what-you-get">What you get</a></li>
<li><a href="#things-people-ask">Things people ask</a></li>
<li><a href="#how-it-works">How it works</a></li>
<li><a href="#encryption-step-by-step">Encryption, step by step</a></li>
<li><a href="#security-and-the-maths">Security and the maths</a>
<ol type="A">
<li><a href="#openssf-scorecard">OpenSSF Scorecard</a></li>
</ol>
</li>
<li><a href="#works-with-your-stack">Works with your stack</a>
<ol type="A">
<li><a href="#how-every-language-gets-the-same-result">How every language gets the same result</a></li>
</ol>
</li>
<li><a href="#sending-modes">Sending modes</a></li>
<li><a href="#mail-hosting-optional">Mail hosting (optional)</a></li>
<li><a href="#install">Install</a>
<ol type="A">
<li><a href="#first-run">First run</a></li>
<li><a href="#settings">Settings</a></li>
<li><a href="#uninstall">Uninstall</a></li>
</ol>
</li>
<li><a href="#command-line">Command line</a></li>
<li><a href="#what-it-keeps">What it keeps</a></li>
<li><a href="#if-something-looks-wrong">If something looks wrong</a></li>
<li><a href="#status-and-limits">Status and limits</a></li>
<li><a href="#repository-layout">Repository layout</a></li>
<li><a href="#credits-and-licence">Credits and licence</a></li>
</ol>

## Why AliasZero

If you run a small product, you want customers to write to `support@yourdomain` and get answers from that address. You also want to answer from the inbox you already use every day. Forwarding `support@` to your mailbox looks like enough, but a plain forward breaks in four places:

1. **The reply comes from you.** Your mail app sends from your personal address, so the customer learns it. Gmail's "Send as" covers this only inside Gmail, and Google is ending it for outside addresses (see [Things people ask](#things-people-ask)).
2. **Anyone could pose as support.** Once replies go through a relay, the relay has to know that a reply is really yours. A From header proves nothing, because anyone can type any From.
3. **Your address hides in the details.** Received lines, Message-IDs, the quoted "you wrote" line and your signature can all name your mailbox even when the From is right.
4. **The thread falls apart.** Mail apps group a conversation by Message-ID. If the relay drops those ids, every answer lands as a new mail. If it passes them through, your provider's ids, which carry its domain, reach the customer.

Hosted helpdesks get around this by moving your support into their own inbox, on their servers. AliasZero keeps your inbox and keeps the data on your server, and it answers each of the four with a check you can read in the code. A DKIM signature tied to your domain proves a reply is yours. The outgoing message is rebuilt from scratch. A per-conversation map rewrites the threading ids. The conversation table is sealed, so a copied database shows nothing. [The maths behind it](https://alveeerahman.github.io/AliasZero/docs/security.html#the-maths-behind-it) writes each of these down exactly.

## What you get

- **As many support addresses as you need.** Customers write to `support@yourdomain`, `founder@yourdomain`, `sales@yourdomain` or any other address you add. Each can share one inbox or go to a mailbox of its own, and you reply in the mail app you already have.
- **Replies that look like they came from support.** Same thread, your support name, signed for your domain. Nothing in the headers or the quoted text names you.
- **Only you can reply as support.** Your mailbox's own DKIM signature is the proof. Anyone else who writes to a reply address is refused.
- **Mail never stops for an outside check.** DNS, DMARC and key lookups only warn. If the server is down or doesn't answer within 90 seconds, the Worker by default tells the sender's server to try again later, so the mail arrives late but through the relay.
- **Write first from your own inbox (version 2).** Send to the support address with the person's address at the front of the Subject, like `jane@example.org: Your listing is live`, and it goes out from that support address.
- **Optional PGP.** Forwards can be encrypted to your key, and each inbox can have a key of its own. Replies go out encrypted to customers who publish one. Version 2 doesn't need PGP for encrypted mail: mail a customer encrypts with S/MIME, PGP or Outlook's Encrypt passes through untouched, and PGP stays off by default.
- **Keys and backups kept apart from the data (version 2).** The database key moves into an encrypted systemd credential, and backups are sealed to a recovery key that stays offline with you.
- **A one-command installer** with a doctor that checks your settings, key, database and DNS records before mail flows.
- **Contact forms from any backend.** Clients for Go, TypeScript and Python, with a ready Go handler, a Django app, and Node, Express and React examples.
- **Mailboxes for your customers, if you want them (2.2.0).** Turn on mail hosting and AliasZero drives a Stalwart mail server you run: each customer gets a private panel link, proves they own their domain, and gets mailboxes once their MX, SPF, DKIM and DMARC records check out. Off by default.
- **No owner dashboard on purpose.** Conversations are listed, closed and reopened from the command line over SSH. The only web page is the customer panel, and only with mail hosting on.

## Things people ask

<details>
<summary><b>"Why not just use Gmail's Send as?"</b></summary>

[Google's help page](https://support.google.com/mail/answer/17101213) says Gmail stops supporting it for outside addresses from January 2027, and it only ever worked in Gmail. AliasZero works from any mail app, because it relies on the DKIM signature every major provider already adds.

</details>

<details>
<summary><b>"Can someone who knows the reply address write as me?"</b></summary>

No. A reply address only lets a message out when it comes from one of your mailboxes with that mailbox's own valid DKIM signature. A forged From fails, a second From is refused, and a signed reply copied into another conversation is refused too.

</details>

<details>
<summary><b>"Does my address leak somewhere anyway?"</b></summary>

Not through the headers. The outgoing message is rebuilt, and every header that could name you is dropped. Not through the quoted text either, because your owner addresses are replaced with the support address by default. What you type yourself, like your name or a phone number in your signature, goes out as written.

</details>

<details>
<summary><b>"What happens when my server is down?"</b></summary>

By default the Worker tells the sender's server to try again later, for customer mail and your replies alike, so mail arrives late but always through the relay. With `ALIASZERO_FALLBACK=off` the Worker bounces the mail for good instead. Only `forward-unsafe` sends customer mail straight to your inbox, marked with a header, and a reply to that copy would come from your private address.

</details>

<details>
<summary><b>"My website is written in Go. Can it use AliasZero?"</b></summary>

Yes. `clients/go` is its own Go module with no dependencies outside the standard library. `ContactHandler` gives you a ready `net/http` endpoint for a contact form, and `Client` sends any message you build yourself. See [Works with your stack](#works-with-your-stack).

</details>

<details>
<summary><b>"Is this end-to-end encrypted?"</b></summary>

No, and no relay that rewrites mail can be. AliasZero has to read each mail to take your address out of it, so whoever runs the server can read mail while it passes. TLS protects mail on the way between servers. Mail the customer encrypts before sending stays closed to the relay. [docs/V2-GUIDE.md](docs/V2-GUIDE.md#what-is-encrypted-and-where) shows what is encrypted at each step.

</details>

<details>
<summary><b>"What does it cost?"</b></summary>

Nothing from us. Cloudflare Email Routing and Email Workers have free plans, and the Worker only passes incoming mail on. It never sends your replies. Direct delivery costs nothing. An SMTP relay such as Resend has its own plans. You pay for the server you already run it on.

</details>

<details>
<summary><b>"Where does my customers' data go?"</b></summary>

Into one SQLite file on your own server, with addresses and names sealed. Message bodies and subjects are not stored, except mail that is held or waiting, which is sealed. Conversations are deleted after 180 days without activity.

</details>

## How it works

<p align="center"><img src="docs/images/workflow/reply-flow.png" width="900" alt="How a reply moves through AliasZero, in eight steps. 1, Jane writes to support@example.com from any mail app. 2, Cloudflare Email Routing receives it and the Email Worker posts it to your server, signed with your secret. 3, AliasZero checks the signature and its age, drops bounces, loops and repeats, and finds or opens Jane&#x27;s conversation with its own reply address. 4, the mail reaches your mailbox from Jane via Support, at a reply+ address, sent over TLS 1.2 or later. 5, you answer, and your mail provider signs the reply with DKIM. 6, AliasZero checks the reply: From is an owner, DKIM passes and signs Date and Message-ID, the reply address is in a signed To or Cc or Microsoft signed it, and the date is at most 7 days back and 1 day ahead. An auto-reply is dropped and anything else that fails bounces, and when your provider signed it the reason goes to your own mailbox in a note. 7, your address becomes support@ and your name the support name. 8, Jane gets the answer from support@example.com in the same thread."></p>

1. A customer writes to `support@`. The Worker posts the raw message to AliasZero with an HMAC signature.
2. AliasZero opens a conversation with a random reply token and forwards the mail to you From and Reply-To `reply+<token>@yourdomain`, with the customer's name and address in the display name.
3. You reply. Your provider sends it to the reply address, so Cloudflare hands it back to the Worker.
4. AliasZero checks that the reply came from one of your mailboxes, with a valid DKIM signature from that mailbox's own domain.
5. It builds a new message from your support address to the customer, threaded onto the messages the customer already has. The body and attachments go through untouched.
6. AliasZero signs it for your domain and delivers it over TLS. The customer's next message joins the same thread.

To write first, or to answer someone who wrote to your own mailbox, send a new mail to the support address itself and put their address and a colon at the front of the Subject: `jane@customer.example: Your listing is live`. It goes out from that support address with the Subject `Your listing is live`. A mail to their start address, `reply+new.jane=customer.example@yourdomain`, does the same. [docs/REPLY-ROUTING.md](docs/REPLY-ROUTING.md) explains each route, the leak they close and how to check routing. [AGENTS.md](AGENTS.md) has the same rules for AI agents that draft or send mail for you.

The three paths through the relay, drawn as sequence diagrams. [docs/V2-GUIDE.md](docs/V2-GUIDE.md) explains each step.

<details>
<summary><b>A customer writes to a support address</b></summary>

```mermaid
sequenceDiagram
    autonumber
    actor J as Jane (customer)
    participant CF as Cloudflare Email Routing and Worker
    participant AZ as AliasZero relay
    participant SP as Your mail provider's servers
    participant IN as Your inbox
    J->>CF: Mail to support@example.com
    CF->>AZ: HTTPS POST, signed with HMAC-SHA256
    AZ->>AZ: Check the signature, its age and that it is new
    AZ->>AZ: Address paused, disabled or sender blocked?
    AZ->>AZ: Drop bounces, loops and repeats. Check the hourly limit
    opt ALIASZERO_DMARC_ACTION is hold or reject
        AZ->>AZ: Sender's domain failed DMARC: hold for you, or refuse
    end
    opt ALIASZERO_SPAM_URL is set
        AZ->>AZ: Ask rspamd. Label as spam, or refuse
    end
    AZ->>AZ: Find or open the conversation and its reply+ token
    alt The body is encrypted (S/MIME, PGP, Outlook Encrypt, Proton)
        AZ->>AZ: Leave the body byte for byte
    else Plain mail
        AZ->>AZ: Re-encode only parts the next server can't take
    end
    AZ->>SP: Port 25, STARTTLS required, signed with your DKIM key
    SP->>IN: "Jane via Support", From and Reply-To reply+token@example.com
```

</details>

<details>
<summary><b>You reply through the alias</b></summary>

```mermaid
sequenceDiagram
    autonumber
    actor Y as You
    participant P as Your mail provider
    participant CF as Cloudflare and Worker
    participant AZ as AliasZero relay
    participant SP as Jane's mail servers
    actor J as Jane
    Y->>P: Press Reply. To is reply+token@example.com
    P->>CF: Reply, DKIM signed by your provider
    CF->>AZ: HTTPS POST, signed with HMAC-SHA256
    AZ->>AZ: One From, an owner of this address, aligned DKIM valid
    AZ->>AZ: Signature covers Date, Message-ID and To, or Microsoft signed it
    AZ->>AZ: Dated at most 7 days back and 1 day ahead, never sent before
    alt A check fails, or the reply is encrypted and pass-through is off
        AZ-->>CF: Refused with the reason
        CF-->>Y: Bounce that says why
    else Jane's address bounced or complained before
        AZ-->>Y: Bounce: replies to this address are stopped
    else Every check passes
        AZ->>AZ: Rebuild the mail and drop your headers
        AZ->>AZ: Your address becomes support@, threading ids are mapped
        opt ALIASZERO_REPLY_CC is on
            AZ->>AZ: Add the others Jane wrote to as Cc
        end
        AZ->>SP: Port 25, STARTTLS required, signed with your DKIM key
        SP->>J: From support@example.com, same thread, signed for example.com
    end
```

</details>

<details>
<summary><b>You write first with a Subject start (version 2)</b></summary>

```mermaid
sequenceDiagram
    autonumber
    actor Y as You (owner mailbox)
    participant P as Your mail provider
    participant AZ as AliasZero relay
    actor J as jane@customer.example
    Y->>P: To founder@example.com<br/>Subject "jane@customer.example: Your listing is live"
    P->>AZ: DKIM signed mail, through Cloudflare
    alt From is not an owner, the owner checks fail, or the Subject does not start with an address and a colon
        AZ->>Y: Treated as ordinary support mail and forwarded to the inbox
    else From is an owner who passes the owner checks, and the Subject starts with an address
        AZ->>AZ: Your mailbox answers for founder@? The signature covers Subject?
        AZ->>AZ: The person is not on your domain, not your mailbox, not in To or Cc?
        alt A check fails
            AZ-->>Y: Bounce with the reason. Nothing is sent
        else The same mail arrives a second time
            AZ->>AZ: Already sent once, ignored
        else Your provider does not sign To (Outlook)
            AZ->>Y: Confirmation note. Reply within 24 hours to send it
        else Every check passes
            AZ->>J: From founder@example.com, Subject "Your listing is live"
            Note over AZ,J: A new conversation with its own reply+ address
        end
    end
```

</details>

## Encryption, step by step

AliasZero talks about two kinds of encryption. **External encryption** is done by the person writing: they encrypt the mail in Outlook, Proton, Apple Mail or a PGP tool. AliasZero never opens it and passes it on byte for byte. **Internal encryption** is AliasZero's own, parts A and B below. The other steps protect the mail while it travels and while it is stored.

1. **TLS on every hop.** Each time the mail moves between two machines, the link is wrapped in TLS 1.2 or later. The two sides first agree on a fresh secret key, then encrypt everything with it, so someone on the network sees only noise.
2. **A post-quantum key exchange.** AliasZero offers the hybrid group X25519MLKEM768 when it opens TLS. It runs a classic exchange (X25519) and a post-quantum one (ML-KEM, NIST FIPS 203) at once and mixes both results into the key, so an attacker has to break both. That guards against traffic recorded today and decrypted by a quantum computer later. A server that doesn't support it gets the classic exchange. `ALIASZERO_SMTP_PQ=require` refuses a relay without it.
3. **STARTTLS that can't be stripped.** Mail servers meet on port 25 in plain text and switch to TLS with a STARTTLS command. Someone in the middle could delete that offer and read the mail. When AliasZero delivers mail itself, STARTTLS is required and the certificate is checked, with MTA-STS and DANE where the receiving domain publishes them. If TLS fails, the mail waits in the queue and is tried again. It is never sent in clear.
4. **A, keys you can trust through DNS.** Between two AliasZero servers, each one publishes its keys: a TXT record, a policy file served over HTTPS and, if the zone is signed with DNSSEC, a TLSA record. The sender trusts a key only through a pin you set, DANE, or the HTTPS certificate, in that order, so nobody in between can slip in a key of their own.
5. **B, the sealed envelope.** With a trusted key, the sender seals the whole mail with HPKE (RFC 9180): ML-KEM-768 with X25519 to agree on a one-time key, then AES-256-GCM, and signs it with Ed25519 and, since 2.1.0, ML-DSA-65 (NIST FIPS 204). Only the receiving AliasZero server can open it, so relays and mail servers on the way carry an attachment they can't read. That server opens it before it reaches the inbox, so B protects the path between the two servers. It isn't end-to-end encryption.
6. **Line, QUIC without head-of-line blocking.** On one TCP connection a lost packet holds up every message behind it until it is sent again. That is head-of-line blocking, the problem in [Kwon et al., 2026](https://doi.org/10.1109/SMARTGRIDCOMM69338.2026.11801632). Line gives each message its own QUIC stream, with TLS 1.3 and X25519MLKEM768 required, so a lost packet holds up only its own message. In a lab, a small message behind four 1 MiB messages arrived in 37 ms over Line and in about 1.8 s over one TCP connection. At 2% packet loss it took 63 ms over Line and 9.8 s over TCP CUBIC (1.8 s over TCP BBR), again against one TCP connection. Since 2.1.0 Line sends by default to any AliasZero server that publishes its records, and the handshake to a 2.1.0 server is signed with ML-DSA-65.
7. **Sealed storage.** Addresses, names and tokens are sealed in SQLite with AES-256-GCM. Backups are sealed to an offline key with ML-KEM-1024 and P-384 and signed with ML-DSA-87.

Parts A and B work only when both the sender's and the receiver's side run AliasZero. Mail to and from everyone else takes the normal mail path, protected by steps 1 to 3.

[Version 2 on the docs site](https://alveeerahman.github.io/AliasZero/docs/version-2.html) explains A, B and Line with the theory behind each. [docs/ENCRYPTION.md](docs/ENCRYPTION.md) has the full hop table, and [docs/V2-OWNER-PIPE.md](docs/V2-OWNER-PIPE.md) has the setup for A and B.

## Security and the maths

AliasZero makes three promises. Nobody else can send as support, your private address never reaches a customer, and customer data stays private at rest.

The [Security page](https://alveeerahman.github.io/AliasZero/docs/security.html) on the docs site lists every check the code makes, with the folder that makes it. It also writes down the maths behind each one: the reply token, the Worker's signature, the proof that a reply is yours, threading without your ids, the sealed database and the limits. [docs/V2-GUIDE.md](docs/V2-GUIDE.md) has the threat model, the data-flow diagram and the table of who can read mail at each hop. [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) maps the defences to MITRE ATT&CK and D3FEND, and [SECURITY.md](SECURITY.md) says how to report a problem privately.

### OpenSSF Scorecard

The [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/AlveeeRahman/AliasZero) grades how safely a project is built and kept. It runs on every push to `main`, and the badge at the top shows the latest score.

The badge shows today's score, and the viewer shows each check with its own score. The score moves as checks rerun, so this page names no number. Some checks need a project history rather than code:

- **Maintained:** scored only after the repository is 90 days old.
- **Code review** and **CI tests:** counted on reviewed pull requests, so they rise as changes go through pull requests.
- **CII best practices:** scored once the project holds an OpenSSF Best Practices badge.

## Works with your stack

The server takes one signed HTTP call, `POST /inbound`, described in [api/openapi.yaml](api/openapi.yaml). The clients make that call from your backend, so a contact form on your site reaches you like any other support mail, threaded and answerable from your mailbox.

<p align="center"><img src="docs/images/workflow/contact-forms.png" width="900" alt="A contact form on your own website, in four lanes: visitor, your backend, your server and your mailbox. The visitor fills in the form. The contact handler checks the origin, a 64 KiB body limit and every field. The client builds the mail, signs it and posts it to POST /inbound. AliasZero checks the signature and forwards the mail to you. You press Reply and the visitor gets it from support@. A refused form gets 400 with the field errors, 422 when the relay refuses the mail, or 502 for a server problem."></p>

| Your stack | Use | What you get |
|---|---|---|
| Go (`net/http`, or any router that takes an `http.Handler`) | [`clients/go`](clients/go) | `ContactHandler`, a ready endpoint, plus `Client`, `Sign` and `VerifySignature`. Standard library only. A runnable form is in `clients/go/examples/contactform`. |
| Node, Bun, Deno, edge runtimes | [`clients/js`](clients/js) | A TypeScript client and a handler. [`examples/node`](examples/node) shows plain `node:http` and Express. |
| Browser | `clients/js` browser entry | Posts the form to your backend. It holds no secret. |
| React | [`examples/react-astryx`](examples/react-astryx) | A contact form built on Meta's Astryx design system. |
| Python and Django | [`clients/python`](clients/python) | A client and a Django app. [`examples/django_site`](examples/django_site) is a working site. |
| Anything else | [`api/openapi.yaml`](api/openapi.yaml) | Sign one POST yourself. The signature is HMAC-SHA256 over the timestamp, the envelope and a hash of the body. |

[clients/README.md](clients/README.md) shows each one, with the responses and errors.

The Go client is the reference and the one tested with real mail. The TypeScript and Python clients pass the same signature test and the same CI run against the dev server, but have not been tested with real mail yet. If you build with Node, React, Python or Django, try your client on a test address and [tell us how it went](https://github.com/AlveeeRahman/AliasZero/issues/new/choose).

### How every language gets the same result

- **One contract.** Every client speaks the one HTTP call in `api/openapi.yaml`, and CI validates that file.
- **One signature test.** The Go server, the Worker, and the Go, TypeScript and Python clients all check the same signature vector, `internal/server/testdata/signature.json`, so a client that signs differently fails its tests.
- **The same checks and answers.** Field limits, email checks, header cleaning and the honeypot match across Go, TypeScript and Python. The Go handler, the JavaScript handler and the Django view all answer with the same JSON: `ok`, `status`, and field `errors` when something is missing.
- **Tested against a real server.** `scripts/ci.sh` starts the dev server with a fake mail sender and runs every client and example against it, then reads what arrived. That run includes the Go client and its example form, the TypeScript client, the Node and Express example, the React build, the Python client and the Django site.

## Sending modes

AliasZero sends your replies one of two ways, set with `ALIASZERO_SEND`.

- **Through an SMTP relay.** AliasZero hands the mail to a relay such as Resend or Amazon SES over TLS, and the relay delivers it. The relay can read the mail it sends. Set up only a relay and this is what AliasZero uses. It is the setup in the examples, and it works on hosts that block port 25.
- **Direct.** AliasZero signs the mail with your own DKIM key and delivers it to the receiving server itself on port 25. No relay company handles the mail. Any VPS or cloud server works if its host allows outgoing port 25 and lets you set reverse DNS. If your main server can't send on port 25, a small VPS can carry port 25 for it over WireGuard or SOCKS5. The mail passes through that VPS inside TLS.

With both set up, the default `auto` checks port 25 at each start. It delivers directly when port 25 answers and uses the relay when it doesn't. Two low-cost VPS hosts to look at:

- **DartNode:** port 25 is off until you ask for it with an SMTP Request in its dashboard.
- **RackNerd:** its offers page says "By default, we do not block any ports." It doesn't name port 25 or reverse DNS, so ask its support first.

[Sending mail](docs-src/sending.md) has the steps.

## Mail hosting (optional)

Set `ALIASZERO_MAILHOST=stalwart` and AliasZero can host mailboxes such as `support@customer-domain.com` on a [Stalwart](https://stalw.art) server you run. `aliaszero mailhost customer NAME` prints a private link to that customer's panel. There they add a domain, publish one TXT record to prove they own it, then publish the MX, SPF, DKIM and DMARC records the panel lists. The domain is held back until every required record is right, including a DMARC policy of `reject` or `quarantine`, so forged mail from it is refused. They then make mailboxes and read them in any mail app. The relay's own sending doesn't change.

Reading a hosted mailbox in Gmail or Outlook is open for testers. If you try it, please open an issue and tell us how it went. [Mail hosting with Stalwart](docs-src/mail-hosting.md) has the setup, the server checklist and every setting.

## Install

You need a domain on Cloudflare with Email Routing on, a Linux server with systemd and Go, a web server in front (Caddy in the examples), and a way to send: an SMTP relay account such as Resend, or outgoing port 25 ([Sending modes](#sending-modes)).

<p align="center"><img src="docs/images/workflow/install-deploy.png" width="900" alt="Install and deploy in eight steps. On your server: get the code with a clean checkout, run install.sh to make the aliaszero user, a new secret and the systemd service, let the doctor check settings, DNS and keys, where a FAIL line stops the service and WARN lines only warn, and add the printed Caddy block. In Cloudflare: deploy the Worker and give it the same secret, route a test address to it, write to the test address and press Reply in your mailbox, then add Subaddressing and a reply@ rule and point support@ at the Worker. To update later, pull the new code and run install.sh again."></p>

On the server, from a clean checkout:

```
git clone https://github.com/AlveeeRahman/AliasZero.git && cd AliasZero
sudo ./deploy/install.sh --domain example.com \
  --alias "Example Support <support@example.com>" \
  --alias "Founder <founder@example.com>" \
  --alias "Sales <sales@example.com>" \
  --owners "you@gmail.com, you@proton.me" \
  --inbox "founder@example.com=you@outlook.com"
```

Give `--alias` once for each support address, as many as you need. `--inbox` sends one address to a mailbox of its own. Addresses without one go to the first owner. It builds AliasZero, creates its own user, writes `/etc/aliaszero/env` with a new shared secret, asks for the SMTP password without showing it, starts the service and runs the doctor. Then it prints what is left for you: the Caddy block, the Worker secret and the Email Routing rules. It never changes Cloudflare, DNS or your web server. Run it again later to update. It keeps your settings and database.

The installer builds from `main` and stamps the binary with the release it was built from, so `aliaszero version` tells you what you run. Every release on the [releases page](https://github.com/AlveeeRahman/AliasZero/releases/latest) is built from `main` and carries Linux amd64 and arm64 binaries and `SHA256SUMS`. From 2.0, `SHA256SUMS` is signed with ML-DSA-87, and the signature is `SHA256SUMS.sig`. The public key is [`release-signing.pub`](release-signing.pub) in this repository. Releases 1.0 to 1.5 carry signed build provenance instead, and 1.6 and 1.7 carry checksums only. To check a 2.0 or later download, use an `aliaszero` you built from source or already trust, then check the files against the signed list:

```
aliaszero verify-release --pub release-signing.pub SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

The first command fails if `SHA256SUMS` was changed after it was signed. Don't check a download with the binary inside that same download.

For 1.5 and earlier, `gh attestation verify aliaszero_1.5.0_linux_amd64.tar.gz -R AlveeeRahman/AliasZero` also checks the build provenance.

Add `--pgp-key owner.asc` to encrypt forwards to your PGP public key (give other inboxes their keys with `ALIASZERO_PGP_INBOX_KEYS`), and `--wkd` to encrypt replies to customers who publish a key. `./deploy/install.sh --help` lists every option.

- [The AliasZero docs](https://alveeerahman.github.io/AliasZero/docs/) cover setup, every setting, the HTTP API, the clients, troubleshooting and release notes, with search.
- [docs/SETUP.md](docs/SETUP.md) walks through every step by hand, with the checks to run before real mail goes through.
- [docs/DEPLOY_CHECKLIST.md](docs/DEPLOY_CHECKLIST.md) lists the Cloudflare and web server settings that are yours, with safe defaults.
- [docs/ENCRYPTION.md](docs/ENCRYPTION.md) covers PGP in AliasZero and encryption in Gmail, Proton Mail and Apple Mail.

### First run

`aliaszero doctor` checks the settings, the file's permissions, the database key and the database, then looks up your MX, DMARC, MTA-STS and TLS-RPT records, and fetches your MTA-STS policy. Settings problems are `FAIL` lines. DNS results are `WARN` lines, except an MTA-STS policy in enforce mode that leaves out one of your MX hosts: that is a `FAIL`, because senders that check MTA-STS will not deliver to that host. `aliaszero mta-sts` prints the records and policy for your domain, see [docs/ENCRYPTION.md](docs/ENCRYPTION.md#level-1-make-senders-use-tls-to-reach-you-mta-sts-and-tls-rpt).

```
sudo aliaszero doctor
curl -s http://127.0.0.1:8090/healthz
```

Then send a test to `support@` from a mailbox that is not one of your owner addresses. It should reach your inbox from `<sender name> via <support name>`. Reply from an owner mailbox, and the test mailbox should get the answer from `support@`, in the same thread.

### Reply from more mail apps

Only the mailboxes in `ALIASZERO_OWNERS` can reply as support. Every other sender gets a bounce. To reply from your Gmail, iCloud (Apple Mail) or Outlook address as well, add it to the list, separated by commas, and restart:

```
sudo nano /etc/aliaszero/env
# ALIASZERO_OWNERS=you@proton.me, you@gmail.com, you@icloud.com, you@outlook.com
sudo aliaszero doctor
sudo systemctl restart aliaszero
```

- Customer mail still goes to the first address on the list, or to `ALIASZERO_FORWARD_TO` if you set it. To answer from another app, reply to the forward's `reply+` address from that app. The reply address must be in To or Cc.
- Outlook.com, Hotmail, Live, MSN and Microsoft 365 work with no extra setting. `ALIASZERO_ALLOW_OUTLOOK` is on by default (the Right conversation rule in [Proving a reply is yours](#3-proving-a-reply-is-yours) says what that accepts).

#### Many support addresses, each with its own inbox

There is no limit on support addresses. List every one in `ALIASZERO_ALIASES`, separated by `;`. They all share one inbox by default. To give an address a mailbox of its own, list it in `ALIASZERO_ALIAS_INBOXES` as the address, `=`, and the mailbox:

```
ALIASZERO_ALIASES=Example Support <support@example.com>; Founder <founder@example.com>; Sales <sales@example.com>
ALIASZERO_OWNERS=you@proton.me
ALIASZERO_ALIAS_INBOXES=founder@example.com=you@outlook.com; sales@example.com=sales1@mail.example,sales2@mail.example
```

- Mail to `founder@` goes to `you@outlook.com`, mail to `sales@` to `sales1@`. Mail to `support@`, and to any address not listed, still goes to `ALIASZERO_FORWARD_TO`, or the first owner.
- Only the mailboxes listed for an address can answer its conversations or start one as it. Only `ALIASZERO_OWNERS` can answer `support@`. A reply from another inbox bounces with the usual "only accepts replies from the mailbox owner".
- A start address mail goes out as the first address your mailbox answers for. When your mailbox answers for several, add `=` and the local part of the one to use before the `@`: `reply+new.jane=customer.example=sales@example.com` writes to jane@customer.example as `sales@`.
- A mailbox can be in one place only: `ALIASZERO_OWNERS`, or one list in `ALIASZERO_ALIAS_INBOXES`. The server refuses to start otherwise. Two addresses with the same list share it.
- With PGP on, give each inbox its own key with `ALIASZERO_PGP_INBOX_KEYS=you@outlook.com=/etc/aliaszero/outlook.asc`. A forward is only ever encrypted to the key of the mailbox it goes to. A mailbox with no key gets plain forwards, and `aliaszero doctor` warns about it.
- Each new address needs its own Email Routing rule pointing at the Worker, as for `support@`.
- Outlook mailboxes follow the same Outlook rules here as anywhere else.

#### Outlook and start addresses

A mail from Outlook or Microsoft 365 to a start address is held, because Microsoft's signature doesn't cover To and anyone can type a start address. You get a note from the support name with "confirmation" after it, asking "Confirm: send your mail to jane@customer.example?". Reply to it within 24 hours and your mail goes out as written. Your reply's own text is not sent. If you didn't just write to that person, ignore the note. One mail starts one conversation, so write a separate mail for each person. Replies to `reply+` addresses are not held.
- Add only your own mailboxes. Never add a customer's address, and never one on your support domain, which would loop.

### Settings

Every setting is an environment variable in `/etc/aliaszero/env`. `deploy/env.example` lists them all with their defaults.

| Variable | Meaning |
|---|---|
| `ALIASZERO_SECRET` | Shared with the Worker. At least 32 characters. |
| `ALIASZERO_DOMAIN` | The domain of the support and reply addresses. |
| `ALIASZERO_ALIASES` | Every support address, separated by `;`, each with a display name. As many as you need. |
| `ALIASZERO_OWNERS` | Mailboxes allowed to reply, separated by `,`. |
| `ALIASZERO_FORWARD_TO` | Where customer mail goes. Default: the first owner. |
| `ALIASZERO_ALIAS_INBOXES` | Optional. Gives any support address an inbox of its own, as `address=mailbox`, separated by `;`. Those mailboxes alone answer as that address. See [Many support addresses](#many-support-addresses-each-with-its-own-inbox). |
| `ALIASZERO_SEND` | `auto` (default) delivers mail itself when `ALIASZERO_DKIM_KEY` is set and port 25 answers, and otherwise uses the SMTP relay. `relay` sends through `ALIASZERO_SMTP_HOST`, `_PORT`, `_USERNAME` and `_PASSWORD`, such as Resend, as in 1.x. `direct` has AliasZero deliver mail itself on port 25, STARTTLS always required. |
| `ALIASZERO_DKIM_KEY` | With `direct`, the key that signs outgoing mail. `aliaszero dkim-key` makes it. |
| `ALIASZERO_DKIM_KEY_NEXT`, `ALIASZERO_DKIM_SELECTOR_NEXT` | Optional. During a DKIM key rotation, the new key and its selector. Mail is signed with both keys until you switch. |
| `ALIASZERO_EHLO_NAME`, `ALIASZERO_EXIT_IP`, `ALIASZERO_SOCKS5`, `ALIASZERO_DANE_RESOLVER` | Optional. The EHLO name, the IPs mail leaves from when they differ from its address (doctor checks their reverse DNS), a SOCKS5 proxy on an exit server for port 25, and up to three validating resolvers for DANE, asked in order. |
| `ALIASZERO_KEEP_DAYS` | How long a quiet conversation is kept. Default `180`. |
| `ALIASZERO_LEAK_POLICY` | Your address in reply text: `rewrite` (default), `block` or `off`. |
| `ALIASZERO_OWNER_NAMES` | Extra names your mail apps put in quote lines, separated by `,`. The name in your reply's From is always covered. |
| `ALIASZERO_RATE_PER_HOUR`, `ALIASZERO_DOMAIN_RATE_PER_HOUR`, `ALIASZERO_DMARC_FAIL_RATE_PER_HOUR`, `ALIASZERO_DAILY_SEND_LIMIT` | Hourly limits per customer (by From address), per sender domain (the domain DMARC or SPF proved) and per sending network for mail that proved neither, and the daily limit, which keeps part for your replies and gives mail that proved no domain its own smaller part. Default `20`, `60`, `5` and `90`, `0` is off. Keep the daily limit within your sending service's daily allowance. Over it, mail waits at the sender's server and you get one note a day. |
| `ALIASZERO_SENDER_NOTICE` | Show the sender's real address on forwards. Default `on`. |
| `ALIASZERO_REPLY_CC` | `on` sends replies to the other To and Cc addresses of the customer's mail too, when it passed DMARC. Default `off`. |
| `ALIASZERO_MORE_DOMAINS` | More domains on the same install, separated by commas. Support addresses may be on any of them. Default none. |
| `ALIASZERO_ALLOW_OUTLOOK` | `1` accepts replies Microsoft signed (Outlook.com, Hotmail, Live, MSN, Microsoft 365), which don't sign the To header. The replay risk is in SECURITY.md. Default `1`. Set `0` to refuse them. |
| `ALIASZERO_OUTLOOK_START` | What happens to your mail to a start address when its signature doesn't cover To (Outlook, Microsoft 365, or `ALIASZERO_ALLOW_UNSIGNED_TO=1`). `confirm` holds it until you answer a note. `refuse` refuses it. Default `confirm`. |
| `ALIASZERO_CONFIRM_DAILY_LIMIT` | Most confirmation notes sent in 24 hours. Default `20`. `0` turns the cap off. |
| `ALIASZERO_ALLOW_UNSIGNED_TO` | `1` accepts replies from any other provider that doesn't sign the To header, with the same replay risk. Default `0`. |
| `ALIASZERO_PGP`, `_PGP_OWNER_KEY`, `_PGP_INBOX_KEYS`, `_PGP_WKD` | Optional PGP. Off by default. `_PGP_INBOX_KEYS` gives each inbox its own key, as `mailbox=/full/path.asc`, separated by `;`. |
| `ALIASZERO_PGP_RELAY_KEY` | Version 2 dropped the relay key. The code stays, off by default. `on`, with `ALIASZERO_PGP=on`, makes the relay publish its own OpenPGP key. Default `off`. |
| `ALIASZERO_PGP_ROTATE_DAYS` | Goes with the dropped relay key. Days each relay encryption subkey is used. Default `10`, from `2` to `365`. |
| `ALIASZERO_ENCRYPTED_REPLIES` | Version 2. Your reply when it is encrypted: `refuse` (default) bounces it with the reason, `pass` sends it unchanged. |
| `ALIASZERO_PGP_REPLY_FALLBACK` | Version 2. When the customer has no key: `plain` (default) sends it plain, `refuse` refuses it. |
| `ALIASZERO_RECOVERY_PUBLIC_KEY` | Version 2. Your offline recovery key's public half. Turns on backups and the recovery copy of the key. |
| `ALIASZERO_BACKUP_DIR`, `_BACKUP_EVERY`, `_BACKUP_KEEP` | Version 2. Where backups go, how often (default `24h`, `0` is off) and how many to keep (default `7`). |
| `ALIASZERO_SAFE_COPY`, `_SAFE_DIR`, `_SAFE_DAYS`, `_SAFE_MAX_MB`, `_SAFE_URL`, `_SAFE_SECRET`, `_SAFE_URL_PRIVATE` | 2.2.3. Keeps a sealed copy of mail that could not be delivered, in a folder, at your own HTTPS endpoint or both. Off by default. See [Safe copy](docs-src/safe-copy.md). |

### Uninstall

Point the Email Routing rule for `support@` back at your inbox first, so no mail is lost. Then:

```
sudo systemctl disable --now aliaszero
sudo rm /etc/systemd/system/aliaszero.service /usr/local/bin/aliaszero
sudo rm -r /etc/aliaszero /var/lib/aliaszero
sudo userdel aliaszero
```

Remove the Caddy block and delete the Worker in the Cloudflare dashboard.

## Command line

`aliaszero help` prints this list:

```
  init --domain D --alias A --owners O   print a starting settings file
  doctor [--json]                        check settings, key, database and DNS,
                                         --json prints JSON Lines
  line keygen FILE | pin FILE | status   Line keys and fallback counts
  pipe setup | rotate | check DOMAIN     internal encryption between AliasZero
                                         servers: make keys, print the records,
                                         test a domain
  mta-sts [--mode testing|enforce]       print the MTA-STS and TLS reporting
                                         records and policy for your domain
  dmarc FILE-OR-FOLDER ...               explain the DMARC reports in these files
                                         and say when a stricter rule is safe
  dkim-key FILE                          make the DKIM key for direct delivery
                                         and print its DNS record
  check                                  show what the settings will do
  threads                                list conversations
  revoke ID                              close a conversation
  reopen ID                              open a closed conversation again
  revoke-customer ADDRESS                close every conversation with one customer
  suppressed                             list customer addresses that bounced or
                                         complained, which get no more replies
  unsuppress ADDRESS                     allow replies to one of them again
  held                                   list mail held because the sender's
                                         domain failed DMARC
  release ID                             forward a held mail (the service sends
                                         it within a minute)
  drop ID                                delete a held mail
  failures                               list the last sends the receiving
                                         server did not take
  queue                                  list outgoing mail waiting for another
                                         try (owners' mail is kept until it
                                         goes out)
  queue retry ID                         try a queued or stopped mail again now
  queue drop ID                          remove a queued mail, it is not sent
  domains [add|remove DOMAIN]            list, add or remove your mail domains
                                         without a restart
  addresses                              list the support addresses and whether
                                         each one is on, paused or disabled
  addresses add "Name <ADDRESS>" [--owners a@x,b@y] | remove ADDRESS
                                         add or remove a support address
                                         without a restart
  pause ADDRESS                          hold new mail to a support address for
                                         you to release or drop
  disable ADDRESS                        refuse new mail to a support address,
                                         the sender gets a bounce
  enable ADDRESS                         forward mail to the address again
  block SENDER                           drop mail from an address, or from a
                                         whole domain written as @domain
  unblock SENDER                         lift a block
  blocks                                 list blocked senders
  wkd ADDRESS                            look up the PGP key an address publishes
  relay-key [ADDRESS]                    print the relay key for an address (2.0
                                         dropped the relay key, off by default)
  key COMMAND                            move, rotate and recover the database key
                                         (aliaszero key for the list)
  safe list | open | resend | repost | drop | secret
                                         sealed copies of mail that could not
                                         be delivered (ALIASZERO_SAFE_COPY)
  backup                                 write one sealed, signed backup now
  restore --recovery-key F --signer F BACKUP FOLDER
                                         open a backup with your offline key
  release-key-new --out FILE             make a release signing key (ML-DSA-87)
  release-sign --key FILE SHA256SUMS     sign a release
  verify-release --pub FILE SHA256SUMS   check a release signature
  mailhost customer NAME | customers | ping
                                         optional mail hosting with Stalwart:
                                         make a customer's panel link, list
                                         customers, check Stalwart answers
  serve                                  run the relay
  version                                print the version
  help                                   print this list
```

Run them with `sudo`, for example `sudo aliaszero threads`. They read the database key as root and open the database as its owner, so files stay owned by the service user. There's no web dashboard on purpose, because it would be one more login on the internet, next to every customer's mail. Over the network it answers only the Worker's signed post, plus a health check on localhost. With mail hosting on, it also serves the customer panel on the address you give it.

## What it keeps

One SQLite file, `/var/lib/aliaszero/aliaszero.db`, and its key. 1.x keeps the key next to the database. Version 2 moves it into an encrypted systemd credential, as [docs/RECOVERY.md](docs/RECOVERY.md) explains.

- **Conversations**: the reply token, the support address, the customer's name and address (sealed), and when it started and last moved.
- **Message ids**: the ids each side has seen, so replies thread correctly.
- **Limits and replay checks**: blind indexes only, never an address.
- **Customer PGP keys**, when WKD is on.

Message bodies and subjects are stored only for mail that is held or waiting, and always sealed: a start mail held for your confirmation (until it is sent, or the next daily clean-up after its 24 hour hold ends), a customer's mail held for your decision and an original the [mail shield](docs-src/mail-shield.md) kept (30 days), and mail in the queue when AliasZero delivers it itself (until it is delivered or given up). Quiet conversations are deleted once a day after `ALIASZERO_KEEP_DAYS`. Without the database key the database can't be read. Set a recovery key, so the service keeps a sealed copy of the key and signed, sealed backups. [docs/RECOVERY.md](docs/RECOVERY.md) has the steps.

## If something looks wrong

- **The reply bounced with "this address only accepts replies from the mailbox owner".** Either the From address of your reply is not in `ALIASZERO_OWNERS`, or your provider did not sign the reply for its own domain, or something changed the message after signing. The bounce is the same for both, so a stranger can't use it to test a guess of your address. The server log says which: `reply from a stranger refused` or `reply failed sender check`. Add the address to `ALIASZERO_OWNERS`, or reply from that mailbox. Gmail, Proton, iCloud, Outlook.com and Microsoft 365 all sign by default.
- **The reply bounced with "an attachment the relay can't check" or "could not be read".** AliasZero can't rewrite Outlook's `winmail.dat` or an opaque S/MIME message, and it doesn't send a part it can't decode unchecked. Send the reply again without that attachment, without S/MIME signing, or as plain mail.
- **You got a note "AliasZero refused a mail from your mailbox".** Your provider signed the mail, but it failed a later check, and the note gives the reason. The bounce itself says only that the address takes mail from its owner, so it tells a stranger nothing. "does not sign the To header": your provider isn't Microsoft and doesn't sign To, so reply from a Gmail, Proton, iCloud or Outlook mailbox, or set `ALIASZERO_ALLOW_UNSIGNED_TO=1` and accept the risk in the reply rules above. "only in the reply's Cc header" or "not in its signed To or Cc header": put the `reply+` or start address in To (iCloud doesn't sign Cc). "Date and Message-ID": reply from another mailbox. "too old": write the reply again and check the device clock.
- **The customer's answer started a new thread on your side.** Their mail app sent no threading headers. The mail still reaches you.
- **Customer mail arrives with an `X-AliasZero-Fallback` header.** The Worker couldn't reach the server. Check `journalctl -u aliaszero` and the health check. Don't reply to that copy, because the reply would come from your private address.
- **Mail lands in spam.** Run `sudo aliaszero doctor` and fix its DKIM, SPF and reverse DNS lines, and check that the received headers show `dkim=pass` and `dmarc=pass` for your domain.
- **Customer mail arrives marked `X-AliasZero-Fallback` only when many arrive at once.** A Cloudflare rate-limit rule that matches every POST also counts the Worker's posts to `/aliaszero/inbound`. Leave the inbound path out of that rule, as step 3 of [docs/SETUP.md](docs/SETUP.md#3-expose-the-endpoint) shows.
- **The Message-ID on the customer's copy is not the one AliasZero set.** Some receiving servers put in their own. Threading still works, because it rests on `In-Reply-To` and `References`, which carry the customer's own message ids.
- **`aliaszero doctor` warns about DMARC, MTA-STS or TLS-RPT on a new install.** These are DNS warnings and never stop mail. Tighten them after the first week, as [docs/SETUP.md](docs/SETUP.md#7-tighten-dmarc-and-transport) says.

## Status and limits

AliasZero is stable and live. Each release is tested with real mail on full round trips: a customer writes to `support@`, the mail reaches the owner's inbox with a `reply+` address, and the owner's reply goes back from `support@` in the same thread. Gmail, Outlook.com, Proton Mail and iCloud Mail have all been tested. Outlook.com may put the first forward from your domain in Junk, so mark it as not junk once. The relay, the Worker and every client also pass the checks in `scripts/ci.sh`. Install from the [latest release](https://github.com/AlveeeRahman/AliasZero/releases/latest) or `main`, and send one test mail before you move `support@`. AliasZero is supported in English only.

Version 2.2.3 is the current release. It adds the optional [mail shield](docs-src/mail-shield.md), off by default: AliasZero rebuilds each customer mail and its attachments from their harmless parts and forwards the clean copy, and keeps the original for you when something was left out. It also adds optional [safe copy](docs-src/safe-copy.md), which keeps a sealed copy of mail that could not be delivered, and makes internal encryption stricter. Version 2.2.2 knows more sending services (Postmark, Mailgun, SendGrid, Brevo, Zoho ZeptoMail, Mailtrap and SMTP2GO), adds an optional endpoint for a sending service's delivery events, `aliaszero doctor --json` for scripts and agents, and a [setup page for any host and sending service](docs-src/setup-any-host.md). Amazon SES and Resend have carried real mail through AliasZero. The other services follow their own documentation and were tested against test servers. If you use one of them, please try it and tell us how it went in a GitHub issue. Version 2.2.1 made sending through Amazon SES work cleanly: a reply that bounces later comes back to you with the address it was for, and `aliaszero doctor` says what to check in the SES console. Version 2.2.0 added optional mail hosting with a Stalwart backend, made the daily sending limit one total for forwards and your replies, with part of it always kept for your replies, added a note when that limit holds mail back, and checks a full reply round trip in CI on every build. Mail hosting is new and open for testers, including reading hosted mailboxes in Gmail or Outlook. If you try it, please tell us what worked and what didn't in a GitHub issue. Version 2.1.1 fixed the contact form helpers so a relay refusal never shows its reason to a visitor. Version 2.1.0 turned Line and internal encryption on by default between AliasZero servers, added ML-DSA-65 signatures to A, B and the Line handshake, made every backend in [docs/V2-BACKEND-COMPAT.md](docs/V2-BACKEND-COMPAT.md) work through one layer, turned the Spamhaus blocklists on, and put the JavaScript client on npm as `@aliaszero/client`. [CHANGELOG.md](CHANGELOG.md) lists every change. Version 2.0 laid the base: [docs/V2-GUIDE.md](docs/V2-GUIDE.md) covers setup, day-to-day use and every diagram. It adds Subject start, many support addresses, encrypted customer mail passed through untouched, a choice of sending through an SMTP relay or delivering mail yourself, post-quantum TLS, MTA-STS, the database key in an encrypted credential, post-quantum backups and the optional AliasZero Line. [docs/V2-FEATURES.md](docs/V2-FEATURES.md) describes each feature. With internal encryption, on by default since 2.1.0, mail between two AliasZero owners travels sealed so only the receiving server can open it, see [docs/V2-OWNER-PIPE.md](docs/V2-OWNER-PIPE.md).

## Repository layout

```
cmd/aliaszero/            the server and its commands
cmd/aliaszero-devserver/  a local server with a fake mail sender
internal/                 settings, relay rules, PGP, sealing, HTTP endpoint, SMTP, storage
workers/inbound/          the Cloudflare Email Worker
api/                      OpenAPI description of the HTTP endpoint
clients/                  Go, TypeScript and Python clients
examples/                 React, Node and Django contact forms (the Go one is in clients/go/examples)
deploy/                   installer, systemd unit, settings example, Caddy block
docs/                     setup, deploy checklist, reply routing, encryption, security model, diagrams
AGENTS.md                 rules for AI agents that send mail or change the code
logo/                     the logo, mark and social preview
scripts/ci.sh             every check, in one script
repro/, provenance/       the pinned clean machine and the record of its last run
```

[CONTRIBUTING.md](CONTRIBUTING.md) explains how to build, check and send changes. [docs/REPRODUCIBILITY.md](docs/REPRODUCIBILITY.md) shows how every component builds and passes its tests on a clean machine, with the measured numbers.

## Credits and licence

AliasZero is released under the MIT licence (see [LICENSE](LICENSE)). It builds on go-msgauth for DKIM, GopenPGP for PGP and modernc.org/sqlite, each under its own licence, listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). The React example uses Meta's Astryx design system and the Figtree font, whose licences ship with its build.

Two projects were studied for ideas only, and no code was taken from either. From Mailpile came the aim of making encryption easy and optional, which is how PGP works here (see [docs/ENCRYPTION.md](docs/ENCRYPTION.md)). QTGate was looked at for private transport and turned out not to fit a mail relay, so nothing from it is used.

More about what it does and why: [AliasZero](https://buildforpeople.dev/p/aliaszero) on BuildForPeople.

Made by [Mr Pirate](https://buildforpeople.dev).

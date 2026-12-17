## A tribute

AliasZero version 2 is a tribute from the future Pirate King to his big brother, Dr. Hee-Yong Kwon.

The way version 2 moves mail is built on his research. His paper showed how one lost packet can hold up every message behind it, and how an attacker can do that quietly without setting off alarms. Version 2 gives each message its own stream, so that can't happen here.

That stream design is AliasZero Line, the secure line in version 2. Each message gets its own QUIC stream, so a lost packet holds up only its own message. Line is built and off unless you turn it on. In a cloud lab, a small message sent behind four 1 MiB messages arrived in 37 ms over Line and in about 1.8 s over one TCP connection. How it works and all the measurements are in [docs/V2-LINE.md](docs/V2-LINE.md).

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

AliasZero gives you both halves for free, as open source you run yourself. Mail to `support@yourdomain` reaches your Gmail, Proton, Outlook or iCloud inbox. You press Reply as usual, and the customer gets the answer from `support@yourdomain` in the same thread, signed for your domain so it passes DMARC. Your personal address never reaches them.

It is a small Go server and a Cloudflare Email Worker. It runs on any Linux host you already have and sends replies one of three ways: through an SMTP relay such as Resend (the default, as in 1.x), itself straight to the receiving servers with its own DKIM signature and no outside sending account, or itself through a small exit server you rent that carries port 25 over WireGuard and sees only TLS it can't read ([Sending mail](docs-src/sending.md)).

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
<li><a href="#the-maths-behind-it">The maths behind it</a></li>
<li><a href="#security-features">Security features</a>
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

Hosted helpdesks get around this by moving your support into their own inbox, on their servers. AliasZero keeps your inbox and keeps the data on your server, and it answers each of the four with a check you can read in the code. A DKIM signature tied to your domain proves a reply is yours. The outgoing message is rebuilt from scratch. A per-conversation map rewrites the threading ids. The conversation table is sealed, so a copied database shows nothing. [The maths behind it](#the-maths-behind-it) writes each of these down exactly.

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
- **No web dashboard on purpose.** Conversations are listed, closed and reopened from the command line over SSH.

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

Nothing from us. Cloudflare Email Routing and Email Workers have free plans. Direct delivery costs nothing. Cloudflare's free Workers plan sends only to addresses you have verified in Email Routing. Replies to customers go to addresses you have not verified, so they need the Workers Paid plan (3,000 mails a month included). You pay for the server you already run it on.

</details>

<details>
<summary><b>"Where does my customers' data go?"</b></summary>

Into one SQLite file on your own server, with addresses and names sealed. No message bodies or subjects are stored, and conversations are deleted after 180 days without activity.

</details>

## How it works

<p align="center"><img src="docs/images/workflow/reply-flow.png" width="900" alt="How a reply moves through AliasZero, in eight steps. 1, Jane writes to support@example.com from any mail app. 2, Cloudflare Email Routing receives it and the Email Worker posts it to your server, signed with your secret. 3, AliasZero checks the signature and its age, drops bounces, loops and repeats, and finds or opens Jane&#x27;s conversation with its own reply address. 4, the mail reaches your mailbox from Jane via Support, at a reply+ address, sent over TLS 1.2 or later. 5, you answer, and your mail provider signs the reply with DKIM. 6, AliasZero checks the reply: From is an owner, DKIM passes and signs Date and Message-ID, the reply address is in a signed To or Cc or Microsoft signed it, and the date is at most 7 days back and 1 day ahead. An auto-reply is dropped and anything else that fails bounces with the reason. 7, your address becomes support@ and your name the support name. 8, Jane gets the answer from support@example.com in the same thread."></p>

1. A customer writes to `support@`. The Worker posts the raw message to AliasZero with an HMAC signature.
2. AliasZero opens a conversation with a random reply token and forwards the mail to you From and Reply-To `reply+<token>@yourdomain`, with the customer's name and address in the display name.
3. You reply. Your provider sends it to the reply address, so Cloudflare hands it back to the Worker.
4. AliasZero checks that the reply came from one of your mailboxes, with a valid DKIM signature from that mailbox's own domain.
5. It builds a new message from your support address to the customer, threaded onto the messages the customer already has. The body and attachments go through untouched.
6. AliasZero signs it for your domain and delivers it over TLS. The customer's next message joins the same thread.

To write first, or to answer someone who wrote to your own mailbox, send a new mail to their start address, `reply+new.jane=customer.example@yourdomain`. In version 2 you can also send it to the support address itself and put their address and a colon at the front of the Subject: `jane@customer.example: Your listing is live`. It goes out from that support address with the Subject `Your listing is live`. [docs/REPLY-ROUTING.md](docs/REPLY-ROUTING.md) explains each route, the leak they close and how to check routing. [AGENTS.md](AGENTS.md) has the same rules for AI agents that draft or send mail for you.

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
    alt From is not an owner, or the Subject does not start with an address and a colon
        AZ->>Y: Treated as ordinary support mail and forwarded to the inbox
    else From is an owner and the Subject starts with an address
        AZ->>AZ: Owner checks, the same as a reply
        AZ->>AZ: Your mailbox answers for founder@? The signature covers Subject?
        AZ->>AZ: The person is not on your domain, not your mailbox, not in To or Cc?
        alt A check fails
            AZ-->>Y: Bounce with the reason. Nothing is sent
        else The same mail arrives a second time
            AZ->>AZ: Already sent once, ignored
        else Outlook mailbox that answers for more than one address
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
5. **B, the sealed envelope.** With a trusted key, the sender seals the whole mail with HPKE (RFC 9180): ML-KEM-768 with X25519 to agree on a one-time key, then AES-256-GCM, and signs it. Only the receiving AliasZero server can open it, so relays and mail servers on the way carry an attachment they can't read. That server opens it before it reaches the inbox, so B protects the path between the two servers. It isn't end-to-end encryption.
6. **Line, QUIC without head-of-line blocking.** On one TCP connection a lost packet holds up every message behind it until it is sent again. That is head-of-line blocking, the problem in [Kwon et al., 2026](https://doi.org/10.1109/SMARTGRIDCOMM69338.2026.11801632). Line gives each message its own QUIC stream, with TLS 1.3 and X25519MLKEM768 required, so a lost packet holds up only its own message. In a lab, a small message behind four 1 MiB messages arrived in 37 ms over Line and in about 1.8 s over one TCP connection. Line is off unless you turn it on.
7. **Sealed storage.** Addresses, names and tokens are sealed in SQLite with AES-256-GCM. Backups are sealed to an offline key with ML-KEM-1024 and P-384 and signed with ML-DSA-87.

[docs/ENCRYPTION.md](docs/ENCRYPTION.md) has the full hop table, and [docs/V2-OWNER-PIPE.md](docs/V2-OWNER-PIPE.md) has the setup for A and B.

## The maths behind it

Each formula below is what the code computes, with the file that computes it. Some notation first. $\Vert$ joins two byte strings end to end. $\text{hex}$, $\text{b32}$ and $\text{b64}$ write bytes as text. $R_n$ is $n$ fresh bits from the operating system's random source (Go's `crypto/rand`). $\langle\text{LF}\rangle$ is a newline.

### 1. The reply token

`internal/relay/relay.go`

Each conversation gets its own reply address, $\texttt{reply+}t\texttt{@yourdomain}$, with

$$t = \text{b32}_{\text{lower}}\big(R_{104}\big)\big[1..20\big]$$

The server draws 13 random bytes, which is 104 bits. Base32 spends 5 bits per letter, so the first 20 letters keep exactly $20 \times 5 = 100$ bits. The letters are lower case because some mail systems change the case of the part before the `@`.

The token is how a reply finds its customer, so two conversations must never share one. With $N$ conversations, the birthday bound gives the chance that any two tokens are equal as

$$P_{\text{same}} \le \binom{N}{2} \cdot 2^{-100} < \frac{N^2}{2^{101}}$$

For a million conversations that is below $4 \times 10^{-19}$. Guessing a token gains a stranger nothing either, because a reply also has to pass the check in part 3.

### 2. The Worker's signature

`workers/inbound/worker.js` and `internal/server/server.go`

The Cloudflare Worker posts every message to the server with this signature:

$$\sigma = \text{HMAC-SHA256}\Big(K,\ ts \Vert \langle\text{LF}\rangle \Vert f \Vert \langle\text{LF}\rangle \Vert r \Vert \langle\text{LF}\rangle \Vert \text{hex}\big(\text{SHA-256}(B)\big)\Big)$$

$K$ is the shared secret `ALIASZERO_SECRET` (32 characters or more), $ts$ is the Unix time in seconds, $f$ and $r$ are the envelope sender and recipient, and $B$ is the raw message. The server accepts the post only when all three of these hold:

$$\big|t_{\text{now}} - ts\big| \le 300\ \text{s}, \qquad \sigma = \sigma_{\text{expected}}, \qquad \sigma \notin S$$

The HMAC ties the body, the sender and the recipient together, so changing any byte of them changes $\sigma$, and without $K$ nobody can make a valid one. The comparison uses `hmac.Equal`, which takes the same time no matter how many characters match, so timing tells an attacker nothing. The 300 second window makes an old captured post useless. $S$ is the set of signatures seen recently, and it closes the window itself. A signature stays in $S$ at least until it is 600 seconds old, twice the window, so a copy replayed inside the window is already in $S$ and is refused. $S$ holds at most 20,000 signatures. When it is full of fresh ones, the server answers "busy" rather than forget one early, and the Worker falls back as it does when the server is down.

### 3. Proving a reply is yours

`internal/relay/auth.go` and `internal/relay/relay.go`

A reply from mailbox $m$, whose From domain is $d_F$, goes out only when

$$m \in O \ \wedge\ \exists\, v :\ \text{valid}(v)\ \wedge\ \texttt{from} \in h(v)\ \wedge\ \text{aligned}(d_v, d_F)$$

$O$ is your list of owner mailboxes (`ALIASZERO_OWNERS`). $v$ runs over the DKIM signatures on the message, $h(v)$ is the list of headers that $v$ signs, and $d_v$ is its signing domain. Alignment follows DMARC's relaxed rule:

$$\text{aligned}(a, b) \iff a = b\ \ \vee\ \ \big(\text{the shorter of } a, b \text{ contains a dot}\ \wedge\ \text{the longer ends in "." followed by the shorter}\big)$$

So `mail.example.com` aligns with `example.com`, and `com` aligns with nothing. A DKIM signature is made with a private key that only your mail provider holds, and checked against the public key it publishes in DNS for $d_v$. A stranger can copy your From address but can't make a valid signature for your domain, so $\text{valid}(v)$ fails for them. This check is on by default (`ALIASZERO_REQUIRE_DKIM=true`).

Three more rules stop a signed reply from being used twice or in the wrong place:

- **Right conversation.** $\texttt{date}, \texttt{message-id}, \texttt{to} \in h(v)$, and this conversation's reply address must be in a header the signature covers: the To, or a Cc when $\texttt{cc} \in h(v)$. A reply must also hold exactly one From and no repeated Sender, Reply-To, To, Cc, Bcc, Date, Message-ID, In-Reply-To, References or Subject, so each of To and Cc appears once and a name in $h(v)$ covers that one copy. Gmail and Proton sign To and Cc. iCloud signs To but not Cc, so an iCloud reply with a Cc goes out as long as the reply address is in To. Outlook.com and Microsoft 365 sign Date and Message-ID but never To (Outlook.com signs `From:Date:Subject:Message-ID:Content-Type:MIME-Version:X-MS-Exchange-SenderADCheck`). Their replies are accepted by default when Microsoft made the signature: $d$ is `outlook`, `hotmail`, `live` or `msn` at `.com` or a country domain, $d$ ends in `.onmicrosoft.com`, or the selector record `s._domainkey.d` is a CNAME into `.onmicrosoft.com` or `.dkim.mail.microsoft`, which is how Microsoft 365 signs for a custom domain. For those replies only the reply address must be in To or Cc. `ALIASZERO_ALLOW_OUTLOOK=0` turns this off. `ALIASZERO_ALLOW_UNSIGNED_TO=1` extends the same rule to every other provider that doesn't sign To. Either way, anyone holding a recent signed mail of yours from such a provider and one of your secret reply addresses can send the mail there while its Date is inside the 7 day window. Start addresses are not secret, so a start mail from such a provider is held until you answer a note about it (see [Outlook and start addresses](#outlook-and-start-addresses)). A missing `t=` tag is fine; when there is one, it must be no older than 7 days too.
- **Recent.** $-24\ \text{h} \le t_{\text{now}} - t_{\text{Date}} \le 7\ \text{d}$, read from the reply's Date header.
- **Once only.** The dedupe key is $k = \text{Message-ID}$, or $k = \texttt{sha256:} \Vert \text{hex}\big(\text{SHA-256}(\text{raw message})\big)$ when the reply has none. A reply whose $k$ is already stored for this conversation is not sent again, and one stored under another conversation is refused.

### 4. Threading without your ids

`internal/relay/relay.go` and `internal/relay/message.go`

Every reply AliasZero sends to a customer gets a fresh id, $\langle \text{hex}(R_{128}) \texttt{@yourdomain} \rangle$, so your provider's ids never leave. The store keeps a map $\mu$ from each id it has seen to the id the customer got, filed under the conversation's token $t$. When your reply lists ids $m_1, \dots, m_k$ in References and In-Reply-To, the customer's copy carries

$$\text{References}' = \big(\, \mu(m_i)\ :\ \text{token}(m_i) = t \,\big)$$

in the same order, with repeats removed. Ids from other conversations, and ids the customer never saw, are dropped. In-Reply-To becomes $\mu$ of the id you answered, or the last id this conversation sent when that one is unknown. The customer's mail app sees only ids it has already seen, so the answer joins the thread.

### 5. Sealing the database

`internal/seal/seal.go` and `internal/store/store.go`

One 32 byte master key $M$, kept in a file that only the server's user can read, gives two keys through HKDF ([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)) with SHA-256. No salt is passed, which HKDF treats as 32 zero bytes:

$$K_{\text{enc}} = \text{HKDF}\big(M,\ \text{"aliaszero column encryption v1"}\big), \qquad K_{\text{idx}} = \text{HKDF}\big(M,\ \text{"aliaszero blind index v1"}\big)$$

The two labels give two independent 32 byte keys, so the encryption key and the index key are never the same. Reply tokens, customer names, customer addresses and outward Message-IDs are each stored as

$$\texttt{az1:} \Vert\ \text{b64}\Big(n \Vert \text{AES-256-GCM}_{K_{\text{enc}}}\big(n,\ p,\ ad\big)\Big), \qquad n = R_{96}$$

$p$ is the value and $ad$ names its row and column, for example `thread:<row id>:customer_addr`. GCM checks $ad$ when it decrypts without storing it, so a value copied into another row or column fails to open.

The server still has to find a conversation by its token or by a customer's address without decrypting every row. Those columns also get a blind index:

$$I(\kappa, v) = \text{hex}\Big(\text{HMAC-SHA256}\big(K_{\text{idx}},\ \kappa \Vert \texttt{0x00} \Vert v\big)\Big)$$

$\kappa$ names the kind of value, such as `token`, so the same text in two columns never gives the same index. Someone with only the database file sees random-looking strings, and testing a guess needs $K_{\text{idx}}$. Someone with the running server and its key can read everything, as the server itself must.

Because $n$ is random, two seals could in theory draw the same nonce. NIST [SP 800-38D](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf), section 8.3, keeps that risk negligible by capping random-nonce GCM at $2^{32}$ encryptions per key. Even at 10,000 sealed values a day, $2^{32}$ is more than a thousand years away.

### 6. Limits

`internal/relay/relay.go`, `internal/config/config.go` and `internal/store/store.go`

A new message from customer $c$ is accepted while

$$\#\{\text{messages from } c \text{ forwarded in the last hour}\} < r$$

counted by the blind index of $c$'s address, with $r = 20$ by default (`ALIASZERO_RATE_PER_HOUR`). Only forwarded messages count, so retries of one message during an outage don't use the limit up. A message over the limit is answered 429, and the sender's server tries again later. The relay forwards customer mail only while

$$\#\{\text{forwards in the last 24 h}\} < D$$

and sends your replies and start mails only while

$$\#\{\text{replies and starts in the last 24 h}\} < D$$

with $D = 500$ by default (`ALIASZERO_DAILY_SEND_LIMIT`). The two counts are kept apart, so strangers writing to the support address can't use up your ability to answer. A conversation with no activity for 180 days (`ALIASZERO_KEEP_DAYS`) is deleted. Setting $r$ or $D$ to 0 turns that limit off.

## Security features

AliasZero makes three promises. Nobody else can send as support, your private address never reaches a customer, and customer data stays private at rest. Each line below is something the code does, with the file that does it.

<p align="center"><img src="docs/images/workflow/trust-boundaries.png" width="900" alt="Where each check happens. Mail crosses four zones, top to bottom. The internet: anyone can write to support@, and nothing there is trusted. MX records point to Cloudflare Email Routing. Cloudflare: Email Routing checks spam and DMARC and hands the mail to the Email Worker, which posts only to an https address with a secret of at least 32 characters. The post is signed with HMAC-SHA256, made in the last 5 minutes, each signature used once, and Caddy lets in Cloudflare&#x27;s addresses only. Your server: AliasZero listens on 127.0.0.1:8090 with only /aliaszero/inbound open to the web, the database is sealed with AES-256-GCM, its key in an encrypted system credential away from the database, and settings are in /etc/aliaszero/env, mode 0640. SMTP goes over TLS 1.2 or later, and a reply needs aligned DKIM. Your mail accounts: your SMTP provider sends as your domain, and only your owner mailboxes can write as support@. Out of reach: a taken-over mailbox, Cloudflare account, SMTP provider or server. Use two-step sign-in on each."></p>

The picture still shows the SMTP provider of 1.x. From 2.0 that SMTP relay is still the default, and AliasZero can instead sign and deliver mail itself on port 25, over TLS, from your server or through your exit server.

The same system as a data-flow diagram, the way threat models draw it. Each dashed box is a trust boundary, and the numbers follow one customer mail and your answer. Your reply in step 6 comes in through Cloudflare like any other mail, so steps 2 to 4 repeat for it before step 7.

```mermaid
flowchart LR
    OFF[("Recovery key<br/>offline, on your computer")]
    C -- "1. mail to support@" --> ER
    X -. "same path, same checks" .-> ER
    YR -- "6. reply to reply+ address, DKIM signed" --> ER
    ER -- "2. hands over the raw mail" --> W
    W -- "3. HTTPS POST signed with HMAC-SHA256" --> AZ
    KR -- "key at start" --> AZ
    AZ <-->|"sealed reads and writes"| DB
    AZ -- "timed backup" --> BK
    OFF -. "opens backups only" .-> BK
    AZ -- "4. port 25, STARTTLS required" --> SP
    SP -- "5. forward, body untouched if encrypted" --> IN
    SP -- "7. answer from support@" --> CI

    subgraph NET["Boundary 1: the internet, nothing trusted"]
        C["Customer sends<br/>jane@customer.example"]
        X["Any other sender"]
    end
    subgraph ACC2["Boundary 4: your mail accounts, as you reply"]
        YR["Your reply<br/>from the same mailbox"]
    end
    subgraph CF["Boundary 2: Cloudflare"]
        ER["Email Routing<br/>MX for example.com"]
        W["Email Worker"]
    end
    subgraph SRV["Boundary 3: your server"]
        KR[("Key ring<br/>encrypted credential")]
        AZ["AliasZero relay"]
        DB[("SQLite database<br/>sealed values")]
        BK[("Backups<br/>sealed and signed")]
    end
    subgraph ACC["Boundary 4: your mail accounts"]
        SP["Receiving mail servers<br/>yours, then the customer's"]
        IN["Your inbox<br/>Proton, Gmail, Outlook, iCloud"]
    end
    subgraph NET2["Boundary 1: the internet, as the answer arrives"]
        CI["Customer receives<br/>same thread"]
    end

    classDef untrusted stroke:#b42318,stroke-width:2px
    classDef store stroke:#0e7c7b,stroke-width:2px
    class C,X,CI untrusted
    class DB,KR,BK,OFF store
    style NET stroke:#b42318,stroke-dasharray:6 4
    style CF stroke:#0e7c7b,stroke-dasharray:6 4
    style SRV stroke:#0e7c7b,stroke-dasharray:6 4
    style NET2 stroke:#b42318,stroke-dasharray:6 4
    style ACC2 stroke:#0e7c7b,stroke-dasharray:6 4
    style ACC stroke:#0e7c7b,stroke-dasharray:6 4
```

| Crossing | Threat (STRIDE) | Control |
| --- | --- | --- |
| Internet to Cloudflare | Spoofing: someone types your address as From | A reply or a start goes out only with a valid DKIM signature aligned with an owner mailbox's domain |
| Worker to your server | Tampering and replay of a post | HMAC-SHA256 over a timestamp, the envelope and a body hash. 5 minute window, each signature accepted once |
| Your inbox to the relay | Replay of a signed mail you sent before | The signature covers Date and Message-ID. 7 days back, 1 day ahead, each Message-ID sent once |
| Relay to customer | Information disclosure of your address | The mail is rebuilt, your headers dropped, threading ids mapped, your addresses in the text replaced |
| Server disk | Disclosure of customer data | AES-256-GCM sealed values. The key sits in an encrypted credential, away from the database |
| Backups | Disclosure and tampering | Sealed to an offline key with ML-KEM-1024 + P-384, signed with ML-DSA-87 |
| Public endpoint | Denial of service | 20 forwards per sender per hour, 500 sends a day, size limits before the body is read |

**What is encrypted, and where.** TLS protects mail on the way: each server that receives it can read it. Encryption the customer adds, such as S/MIME, PGP or Outlook's Encrypt, keeps the body closed until the reader opens it, and AliasZero passes it on untouched. A plain forward is encrypted all the way to your inbox and readable to your provider once it arrives.

| Step or place | Protected by | Who can read the body |
| --- | --- | --- |
| Customer's server to Cloudflare | TLS. MTA-STS on your domain tells senders to require it | The customer's provider and Cloudflare |
| Worker to your server | HTTPS plus the HMAC signature | Cloudflare and your server |
| Your server to the receiving mail server | STARTTLS on port 25 with TLS 1.2 or later and a checked certificate (MTA-STS, DANE). Never sent in clear: mail waits in the queue instead. An exit server, if you use one, passes on TLS it can't read | The receiving provider |
| A body the customer encrypted | S/MIME, PGP or Outlook's Encrypt, passed on untouched | Only the reader. Subject, From, To and Date stay readable |
| Your inbox, plain mail | Your provider's own storage | Your provider |
| Your AliasZero server | Bodies are never stored. Addresses, names and tokens are AES-256-GCM | Whoever runs the server, while mail passes |

**Only you can send as support** (`internal/relay`)

- A reply goes out only when its From is one of your owner mailboxes and it carries a valid DKIM signature from that mailbox's own domain.
- It must have exactly one From and no repeated signed headers, so a second From can't ride on someone else's signature.
- Your provider's DKIM signature must cover Date, Message-ID and To, and the reply or start address must be in the signed To, or in a Cc the signature covers. A signed copy can't be moved to another conversation or start address by adding an unsigned To or Cc. Outlook.com and Microsoft 365 don't sign To, so their replies are accepted on the reply address in To or Cc alone, and only when Microsoft signed them. That gives up this protection for Outlook replies (see the reply rules above). `ALIASZERO_ALLOW_OUTLOOK=0` refuses them. Their mail to a start address waits for your confirmation instead.
- Each owner mail goes out once. Its Message-ID is recorded right before the send, so copies that arrive at the same moment can't both pass, and the record is kept 30 days, longer than the 7 day window, even when `ALIASZERO_KEEP_DAYS` is shorter.
- A reply older than 7 days or dated more than a day ahead is refused, and a reply already sent is never sent twice.
- Only the `Authentication-Results` header that Cloudflare adds (`mx.cloudflare.net`) is read. Any copy the sender wrote in is ignored.

**Your address stays private** (`internal/relay`)

- The message a customer gets is rebuilt from scratch. Only the MIME headers survive, and threading ids are mapped to ids the customer has already seen.
- Your owner addresses are replaced with the support address in quotes and signatures, and your name in quote lines with the support name. This also covers attached contact cards, calendar files and attached emails. `ALIASZERO_LEAK_POLICY=block` refuses such a reply instead.
- A signed reply (PGP/MIME, inline PGP or S/MIME with a separate signature) goes out unsigned: the signature, its certificate and an attached public key are left out, and the signed text is checked and rewritten like any other. The signature would name your key or certificate, which ties it to your address. Proton Mail's "Attach public key" file is left out the same way. An opaque S/MIME message (`smime.p7m`) can't be taken apart, so it is refused when it names your private address.
- A reply with a part AliasZero can't decode, or with Outlook's `winmail.dat`, is refused rather than sent unchecked.

**Every hop is checked** (`internal/server`, `workers/inbound`, `internal/smtpout`)

- The Worker signs each post with HMAC-SHA256 over a timestamp, the envelope and a hash of the body. The server accepts it only within 5 minutes and remembers each signature, so a captured post can't be sent again.
- The Worker posts only to an `https` URL with a secret of 32 characters or more. If the server can't be reached, the Worker tells the sender's server to retry later (`ALIASZERO_FALLBACK=retry`, the default), so no copy reaches your inbox without a `reply+` address. `off` refuses the mail, and `forward-unsafe` keeps the old raw forward, marked `X-AliasZero-Fallback`. The Worker bounces mail for good only on the relay's own refusals, 413 and 422. Any other 4xx, which a proxy in front of the relay could send, and a wait longer than `ALIASZERO_TIMEOUT_MS` (90 seconds by default) count as the server being down.
- Outgoing SMTP needs TLS 1.2 or later. Oversize or malformed posts are refused before the body is read.
- Per-customer hourly limits and a daily send cap stop floods.

**Stored data is sealed** (`internal/seal`, `internal/store`, `internal/redact`)

- Customer addresses, names and tokens are sealed in SQLite with AES-256-GCM, using keys derived with HKDF, and found again by blind index.
- No message bodies or subjects are stored, and logs mask addresses and tokens.

**Contact forms are safe by default** (`clients/`)

- The secret never reaches the browser. CI builds the React example and fails if the secret shows up in the bundle.
- Every client strips line breaks and control characters from names, emails and subjects, so a form can't inject mail headers.
- Forms carry a hidden honeypot field, and the Go handler refuses posts from other sites unless you list them.

**The code itself is watched** (`.github/`, `scripts/ci.sh`)

- Every GitHub Action is pinned to a commit. Dependabot watches every module and package, and CodeQL and the OpenSSF Scorecard run on every push to `main`.
- gitleaks scans the whole git history, and Go fuzz tests cover the relay, PGP and log redaction.
- Releases carry `SHA256SUMS`. Releases 1.0.0 to 1.5.0 also carry signed build provenance. The 1.6.0, 1.7.0 and 2.0 downloads were built from the tagged commit and have checksums only.

The defences are mapped to MITRE ATT&CK and D3FEND (email spoofing, impersonation, adversary-in-the-middle, public-facing input, server-side request forgery, credentials in files, supply chain) in [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md). [SECURITY.md](SECURITY.md) says what AliasZero does and does not protect, and how to report a problem privately.

### OpenSSF Scorecard

The [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/AlveeeRahman/AliasZero) grades how safely a project is built and kept. It runs on every push to `main`, and the badge at the top shows the latest score.

The first public score was 6.7 out of 10, and it is 7.3 now. Dangerous workflows, token permissions, pinned dependencies, binary artifacts, fuzzing, vulnerabilities, dependency updates, licence, security policy and signed releases score 10. Branch protection scores 3 from the ruleset on `main`, which blocks force pushes and deleting the branch. The checks still at 0 need a project history rather than code:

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

- **Through an SMTP relay.** AliasZero hands the mail to a relay such as Resend over TLS, and the relay delivers it. The relay can read the mail it sends. Set up only a relay and this is what AliasZero uses. It is the setup in the examples, and it works on hosts that block port 25.
- **Direct.** AliasZero signs the mail with your own DKIM key and delivers it to the receiving server itself on port 25. No relay company handles the mail. Any VPS or cloud server works if its host allows outgoing port 25 and lets you set reverse DNS. If your main server can't send on port 25, a small VPS can carry port 25 for it over WireGuard or SOCKS5. The mail passes through that VPS inside TLS.

With both set up, the default `auto` checks port 25 at each start. It delivers directly when port 25 answers and uses the relay when it doesn't. Two low-cost VPS hosts to look at:

- **DartNode:** port 25 is off until you ask for it with an SMTP Request in its dashboard.
- **RackNerd:** its offers page says "By default, we do not block any ports." It doesn't name port 25 or reverse DNS, so ask its support first.

[Sending mail](docs-src/sending.md) has the steps.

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

The installer builds from `main` and stamps the binary with the release it was built from, so `aliaszero version` tells you what you run. Every release on the [releases page](https://github.com/AlveeeRahman/AliasZero/releases/latest) is built from `main` and carries Linux amd64 and arm64 binaries and `SHA256SUMS`. Releases 1.0.0 to 1.5.0 also carry signed build provenance, and the 1.6.0, 1.7.0 and 2.0 downloads don't. To check a download:

```
sha256sum -c --ignore-missing SHA256SUMS
```

For 1.5.0 and earlier, `gh attestation verify aliaszero_1.5.0_linux_amd64.tar.gz -R AlveeeRahman/AliasZero` also checks the build provenance.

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
| `ALIASZERO_EHLO_NAME`, `ALIASZERO_SOCKS5`, `ALIASZERO_DANE_RESOLVER` | Optional. The EHLO name, a SOCKS5 proxy on an exit server for port 25, and a validating resolver for DANE. |
| `ALIASZERO_KEEP_DAYS` | How long a quiet conversation is kept. Default `180`. |
| `ALIASZERO_LEAK_POLICY` | Your address in reply text: `rewrite` (default), `block` or `off`. |
| `ALIASZERO_OWNER_NAMES` | Extra names your mail apps put in quote lines, separated by `,`. The name in your reply's From is always covered. |
| `ALIASZERO_RATE_PER_HOUR`, `ALIASZERO_DAILY_SEND_LIMIT` | Per-customer and daily limits. Default `20` and `500`, `0` is off. |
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

```
aliaszero init ...                 print a starting settings file
aliaszero doctor                   check settings, key, database and DNS records
aliaszero mta-sts                  print the MTA-STS and TLS reporting setup for your domain
aliaszero check                    show what the settings will do
aliaszero threads                  list conversations, with customer addresses masked
aliaszero revoke ID                close a conversation, so its reply address stops working
aliaszero reopen ID                open it again
aliaszero revoke-customer ADDRESS  close every open conversation with one customer
aliaszero wkd ADDRESS              show the PGP key an address publishes, if any
aliaszero domains [add|remove D]   list, add or remove domains without a restart (version 2)
aliaszero addresses [add|remove]   list, add or remove support addresses without a restart (version 2)
aliaszero relay-key [ADDRESS]      print the relay's public key for an address (version 2)
aliaszero key COMMAND              move, rotate and recover the database key (version 2)
aliaszero backup                   write one sealed, signed backup now (version 2)
aliaszero restore ...              open a backup with your offline recovery key (version 2)
aliaszero serve                    run the server (what systemd starts)
aliaszero version                  print the version
```

Run them with `sudo`, for example `sudo aliaszero threads`. They read the database key as root and open the database as its owner, so files stay owned by the service user. There's no web dashboard on purpose, because it would be one more login on the internet, next to every customer's mail. Over the network it answers only the Worker's signed post, plus a health check on localhost.

## What it keeps

One SQLite file, `/var/lib/aliaszero/aliaszero.db`, and its key. 1.x keeps the key next to the database. Version 2 moves it into an encrypted systemd credential, as [docs/RECOVERY.md](docs/RECOVERY.md) explains.

- **Conversations**: the reply token, the support address, the customer's name and address (sealed), and when it started and last moved.
- **Message ids**: the ids each side has seen, so replies thread correctly.
- **Limits and replay checks**: blind indexes only, never an address.
- **Customer PGP keys**, when WKD is on.

No message bodies or subjects are stored, except a start mail held for your confirmation: it is kept sealed until it is sent or its 24 hour hold ends, and deleted then (at the next daily clean-up for an expired hold). Quiet conversations are deleted once a day after `ALIASZERO_KEEP_DAYS`. Without the database key the database can't be read. Set a recovery key, so the service keeps a sealed copy of the key and signed, sealed backups. [docs/RECOVERY.md](docs/RECOVERY.md) has the steps.

## If something looks wrong

- **The reply bounced with "this address only accepts replies from the mailbox owner".** Either the From address of your reply is not in `ALIASZERO_OWNERS`, or your provider did not sign the reply for its own domain, or something changed the message after signing. The bounce is the same for both, so a stranger can't use it to test a guess of your address. The server log says which: `reply from a stranger refused` or `reply failed sender check`. Add the address to `ALIASZERO_OWNERS`, or reply from that mailbox. Gmail, Proton, iCloud, Outlook.com and Microsoft 365 all sign by default.
- **The reply bounced with "an attachment the relay can't check" or "could not be read".** AliasZero can't rewrite Outlook's `winmail.dat` or an opaque S/MIME message, and it doesn't send a part it can't decode unchecked. Send the reply again without that attachment, without S/MIME signing, or as plain mail.
- **The reply bounced with "does not sign the To header".** Your provider doesn't sign To and isn't Microsoft, or `ALIASZERO_ALLOW_OUTLOOK=0` is set. Reply from a Gmail, Proton, iCloud or Outlook mailbox, or set `ALIASZERO_ALLOW_UNSIGNED_TO=1` and accept the risk in the reply rules above. With Microsoft 365 on a custom domain, the server must be able to look up the DKIM selector in DNS.
- **The reply bounced with "only in the reply's Cc header" or "is not in its signed To or Cc header".** The `reply+` or start address was in a Cc your provider doesn't sign (iCloud doesn't sign Cc). Put that address in To and send again. Other people can stay in Cc.
- **The reply bounced with "does not cover its Date and Message-ID headers".** Your provider's signature leaves out headers that stop a signed mail from being sent again. Reply from another mailbox.
- **The customer's answer started a new thread on your side.** Their mail app sent no threading headers. The mail still reaches you.
- **Customer mail arrives with an `X-AliasZero-Fallback` header.** The Worker couldn't reach the server. Check `journalctl -u aliaszero` and the health check. Don't reply to that copy, because the reply would come from your private address.
- **Mail lands in spam.** Run `sudo aliaszero doctor` and fix its DKIM, SPF and reverse DNS lines, and check that the received headers show `dkim=pass` and `dmarc=pass` for your domain.
- **Customer mail arrives marked `X-AliasZero-Fallback` only when many arrive at once.** A Cloudflare rate-limit rule that matches every POST also counts the Worker's posts to `/aliaszero/inbound`. Leave the inbound path out of that rule, as step 3 of [docs/SETUP.md](docs/SETUP.md#3-expose-the-endpoint) shows.
- **The Message-ID on the customer's copy is not the one AliasZero set.** Some receiving servers put in their own. Threading still works, because it rests on `In-Reply-To` and `References`, which carry the customer's own message ids.
- **`aliaszero doctor` warns about DMARC, MTA-STS or TLS-RPT on a new install.** These are DNS warnings and never stop mail. Tighten them after the first week, as [docs/SETUP.md](docs/SETUP.md#7-tighten-dmarc-and-transport) says.

## Status and limits

AliasZero is stable from 1.5. Release 1.6.0 was tested end to end with Proton Mail and iCloud Mail: customer to `support@`, forward to the owner's inbox with a `reply+` address, and the owner's reply back to the customer from `support@` in the same thread. On a test thread, the relayed reply's headers showed `dkim=pass`, `spf=pass` and `dmarc=pass` for the domain and no owner address. Release 1.7.0 was tested live with Outlook.com as the customer's mailbox: mail from Outlook reached the owner, the owner's reply and a new conversation reached Outlook from `support@` with no owner address in the headers, and a start mail from an Outlook mailbox that isn't the owner's was refused. Release 2.0 was tested live with Gmail as the customer's mailbox and Outlook.com as the owner's: the forward reached the owner, the owner's reply reached Gmail from the support address with no owner address in it, and a Subject start sent from Outlook went out with the prefix removed. Outlook.com put the first forward from the domain in Junk, so mark it as not junk once. Owner replies sent from Gmail pass the test suite but have not had a live test yet. The relay, the Worker and every client also pass the checks in `scripts/ci.sh`. Install from the [latest release](https://github.com/AlveeeRahman/AliasZero/releases/latest) or `main`, and send one test mail before you move `support@`.

The Go client is the one tested with real mail. The TypeScript and Python clients pass the same tests against the dev server, and reports from people who run them with real mail are welcome.

What this version does not do yet:

- A reply goes only to the customer. Cc on your reply is dropped.
- Your typed signature and your provider's footer stay in the body. Your addresses are removed. Proton's own footer line, for one, stays until you turn it off in Proton's settings.
- A start address (`reply+new.name=example.org@` your domain) starts a conversation from one of your support addresses, but someone who keeps mailing your own address directly reaches you there, and a reply from your mailbox app to that mail still goes out from your own address.

Version 2.0 is the current release. [docs/V2-GUIDE.md](docs/V2-GUIDE.md) covers setup, day-to-day use and every diagram. It adds Subject start, many support addresses, encrypted customer mail passed through untouched, a choice of sending through an SMTP relay or delivering mail yourself, post-quantum TLS, MTA-STS, the database key in an encrypted credential, post-quantum backups and the optional AliasZero Line. An encrypted reply from you is refused by default. PGP forwarding and the relay key are dropped from version 2, and their code stays off by default. [docs/V2-FEATURES.md](docs/V2-FEATURES.md) says how far each feature has been tested. With `ALIASZERO_PIPE=on` (internal encryption), mail between two AliasZero owners travels sealed so only the receiving server can open it, see [docs/V2-OWNER-PIPE.md](docs/V2-OWNER-PIPE.md).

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

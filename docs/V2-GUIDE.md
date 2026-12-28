# AliasZero version 2: how it works and how to use it

This guide is for the person who runs AliasZero for their own domain. It covers what version 2 adds, how mail moves through it, what is encrypted at each step, and what you do day to day. Version 2 first shipped as 2.0 (tag `v2.0`). The current release is 2.2.3 (tag `v2.2.3`).

How far each feature has been tested is kept in one place, the feature register ([V2-FEATURES.md](V2-FEATURES.md)). This guide says how a feature works. The register says what proves it.

All addresses here are placeholders. `example.com` is your domain, `support@example.com` and `founder@example.com` are support addresses, `you@mail.example` and `you@work.example` are your own mailboxes, and `jane@customer.example` is a customer.

## Contents

1. [What version 2 adds](#what-version-2-adds)
2. [The system at a glance](#the-system-at-a-glance)
3. [Three paths through the relay](#three-paths-through-the-relay)
4. [Mail that is already encrypted](#mail-that-is-already-encrypted)
5. [What is encrypted, and where](#what-is-encrypted-and-where)
6. [Setup](#setup)
7. [Day to day](#day-to-day)
8. [Keys and backups](#keys-and-backups)
9. [AliasZero Line](#aliaszero-line)
10. [Going back to 1.7](#going-back-to-17)
11. [What version 2 does not do](#what-version-2-does-not-do)

## What version 2 adds

| Feature | What it does for you | Tested |
| --- | --- | --- |
| Many support addresses | `support@`, `founder@`, `sales@` or as many as you need. Each can share one inbox or go to a mailbox of its own, and only the mailboxes listed for an address can answer as it. | Live, Dec 13, 2026 |
| Subject start | Write first from your own inbox. Send to the support address itself and put the person's address at the front of the Subject. | In CI |
| SMTP relay such as Resend, and auto fallback | A 1.7 settings file sends through its SMTP account exactly as 1.7 does. With a DKIM key added, `ALIASZERO_SEND=auto` delivers itself when port 25 answers at start and falls back to the relay when it does not. | In CI |
| Encrypted mail passes through | Mail a customer encrypts reaches you untouched, with nothing to set up. | Live with Outlook Encrypt, Dec 13, 2026 |
| Own delivery, no sending service (optional) | With `ALIASZERO_SEND=direct` the relay delivers replies itself on port 25, STARTTLS always, certificates checked with MTA-STS and DANE, and a 4-day queue instead of sending in clear. Port 25 can go through a small exit server over WireGuard. | In CI |
| MTA-STS and TLS reporting | One command prints the records and the policy that tell other mail servers to use TLS when they send to you. | Live in testing mode, Dec 13, 2026 |
| Key kept away from the database | The database key moves into an encrypted systemd credential, tied to the machine's TPM2 chip when it has one. | In CI |
| Post-quantum backups | Backups are sealed to an offline recovery key with ML-KEM-1024 + P-384 and signed with ML-DSA-87. | In CI |
| Websites of any kind | Clients for Go, Python, Node, PHP and Ruby, plus a WordPress plugin. A hosted shop needs no code. | In CI |
| Bounces and spam complaints | A customer address that bounces or complains gets no more replies, and you get one short note. | In CI |
| Spam scoring | Customer mail can be scored by your own rspamd and labelled or refused. | In CI and against a local rspamd |
| Mail that fails DMARC | Can be labelled, held for you to release, or refused. | In CI |
| Pause, disable and block | Turn one support address off for a while, or block a sender or a whole domain. | In CI |
| Replies to everyone | Your reply can reach everyone the customer wrote to. | In CI |
| More domains | One install can answer for support addresses on several domains, and you can add a domain or an address without a restart. | In CI |
| Counts and failed sends | A list of sends the provider refused, and counts for Prometheus. | In CI |
| A forward goes out once | A retried forward is sent once, for providers that take an idempotency key. | In CI |
| Newsletters keep their unsubscribe link | Signed `List-Id` and `https` unsubscribe headers are kept on forwards. | In CI |
| Mail that fits every SMTP server | Long lines and 8-bit parts are re-encoded where the next server needs it. | In CI |
| AliasZero Line | A post-quantum QUIC line between two AliasZero servers, on by default since 2.1.0. | In CI and a two-server lab |

"In CI" means the code is in and its automated tests pass, but no real mail has been through it yet. Everything from 1.7 still works: reply addresses, start addresses and the Outlook confirmation note behave as before.

## The system at a glance

This is a data-flow diagram in the threat-model style security teams use. Each dashed box is a trust boundary, a line where data passes between parties you trust differently. Numbers follow one customer mail and your answer. Dotted lines are optional parts that are off until you turn them on.

```mermaid
flowchart LR
    C -- "1. mail to support@" --> ER
    X -. "same path, same checks" .-> ER
    YR -- "6. reply to the reply+ address, DKIM signed" --> ER
    ER -- "2. hands over the raw mail" --> W
    W -- "3. HTTPS POST, HMAC-SHA256 signed" --> AZ
    AZ -. "score the mail" .-> SC
    AZ <-->|"sealed reads and writes"| DB
    KR -- "key at start" --> AZ
    AZ -- "timed backup" --> BK
    OFF -. "opens backups only" .-> BK
    AZ -- "4. port 25, STARTTLS required" --> SP
    SP -- "5. forward, body untouched if encrypted" --> IN
    SP -- "7. answer from support@" --> CI
    AZ -. "8. Line, QUIC with ML-KEM" .-> PEER

    subgraph NET["Boundary 1: the internet, nothing trusted"]
        C["Customer<br/>jane@customer.example"]
        X["Any other sender"]
        CI["Customer receives<br/>the answer, same thread"]
    end
    subgraph CF["Boundary 2: Cloudflare"]
        ER["Email Routing<br/>MX for example.com"]
        W["Email Worker"]
    end
    subgraph SRV["Boundary 3: your server"]
        KR[("Key ring<br/>encrypted credential")]
        AZ["AliasZero relay"]
        DB[("SQLite<br/>sealed values")]
        BK[("Backups<br/>sealed and signed")]
        SC["rspamd<br/>on localhost"]
    end
    subgraph ACC["Boundary 4: your mail accounts"]
        SP["Receiving mail servers<br/>yours, then the customer's"]
        IN["Your inbox<br/>Proton, Gmail, Outlook, iCloud"]
        YR["Your reply"]
    end
    subgraph YOU["Boundary 5: your own computer"]
        OFF[("Recovery key<br/>offline")]
    end
    subgraph PEERS["Boundary 6: another AliasZero server"]
        PEER["Line peer<br/>pinned key"]
    end

    classDef untrusted stroke:#b42318,stroke-width:2px
    classDef store stroke:#0e7c7b,stroke-width:2px
    class C,X,CI untrusted
    class DB,KR,BK,OFF store
    style NET stroke:#b42318,stroke-dasharray:6 4
    style CF stroke:#0e7c7b,stroke-dasharray:6 4
    style SRV stroke:#0e7c7b,stroke-dasharray:6 4
    style ACC stroke:#0e7c7b,stroke-dasharray:6 4
    style YOU stroke:#0e7c7b,stroke-dasharray:6 4
    style PEERS stroke:#7a5af8,stroke-dasharray:6 4
```

Your reply in step 6 goes to the `reply+` address, so it comes in through Cloudflare like any other mail. Steps 2 to 4 repeat for it before step 7. Step 8 replaces step 4 only when the customer's domain is another AliasZero server you have listed as a Line peer.

### Threats at each crossing

The table follows STRIDE, the threat list most threat models use: Spoofing, Tampering, Repudiation, Information disclosure, Denial of service and Elevation of privilege. Each control is something the code does.

| Crossing | Threat (STRIDE) | Control |
| --- | --- | --- |
| Internet to Cloudflare | Spoofing: someone types your address as From | A reply or a start goes out only with a valid DKIM signature aligned with an owner mailbox's domain. A typed From has no signature. |
| Internet to Cloudflare | Spoofing: a customer's domain is faked | `ALIASZERO_DMARC_ACTION` labels, holds or refuses mail whose sender fails DMARC. |
| Worker to your server | Tampering and replay of a post | Each post carries HMAC-SHA256 over a timestamp, the envelope and a hash of the body. Posts older than 300 seconds are refused, and each signature is accepted once. |
| Your inbox to the relay | Spoofing: a stranger writes to a `reply+` address | Refused unless From is an owner of that support address and its signature checks out. A stranger and a failed signature get the same bounce. |
| Your inbox to the relay | Replay of a signed mail you sent before | The signature must cover Date, Message-ID and To (Microsoft-signed mail is the one exception). Mail dated more than 7 days back or 1 day ahead is refused, and each Message-ID is sent once. |
| Relay to customer | Information disclosure of your address | The outgoing mail is rebuilt. Your headers are dropped, threading ids are mapped, and your addresses in the body become the support address. A reply the relay can't check, such as one you encrypted, is refused by default. |
| Relay to the receiving mail server | Information disclosure and tampering on the network | STARTTLS is required, and the certificate is checked (MTA-STS and DANE where published). Without it the mail waits in the queue and is never sent in clear. An exit server sees only TLS. |
| Server disk | Information disclosure of customer data | Addresses, names and tokens are sealed with AES-256-GCM. The key sits in an encrypted credential, not next to the database. |
| Backups | Disclosure and tampering | Sealed to your offline recovery key with ML-KEM-1024 + P-384, and signed with ML-DSA-87. A restore checks the signature first. |
| Public endpoint | Denial of service | 20 forwarded mails per sender per hour, 500 sends a day (both are settings), and size limits before the body is read. |
| Command line | Elevation of privilege | There is no web dashboard. Commands run over SSH with `sudo`. |
| Logs | Repudiation | The log records `replied`, `started` or `subject start` for each owner mail, with addresses masked. |

## Three paths through the relay

### 1. A customer writes to a support address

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

Mail to a paused address is held for you to release or drop. Mail to a disabled address bounces back to the sender. A blocked sender's mail is dropped without a bounce.

### 2. You reply through the alias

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

An out-of-office answer from your mailbox is dropped without a bounce, so it can't loop. A Cc you add yourself is not used. Only the customer, and with `ALIASZERO_REPLY_CC=on` the people they wrote to, get your reply.

### 3. You write first with a Subject start

You write to the support address itself and put the person's address and a colon at the front of the Subject. The checks run in the order shown.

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

The signed Subject is what ties your mail to the person. Gmail, Proton, iCloud and Outlook all sign Subject, so a copy of your mail can't be sent on to someone else. A stranger who writes to `founder@` with the same kind of Subject is treated as a customer, and their mail reaches you as a forward.

## Mail that is already encrypted

Some customers encrypt their mail before it leaves their device or their provider. AliasZero treats the two directions differently.

```mermaid
flowchart LR
    subgraph IN["Customer to you: on by default"]
        A["Jane encrypts<br/>S/MIME, PGP/MIME,<br/>Outlook Encrypt, Proton"] --> B["AliasZero rewrites<br/>the headers only"]
        B --> C["Body arrives<br/>byte for byte"]
    end
    subgraph OUT["You to the customer: off by default"]
        D["You reply<br/>encrypted"] --> E{"ALIASZERO_ENCRYPTED_REPLIES"}
        E -- "refuse (default)" --> F["Bounce: send it<br/>without encryption"]
        E -- "pass" --> G["Sent unchanged.<br/>Your key or address<br/>may show inside"]
    end
```

Customer to you. Mail a customer encrypts reaches your inbox unchanged, with no setting. The headers are rewritten so it arrives "via Support" with a `reply+` address, as any forward does. The encrypted part is never opened or re-encoded. This covers PGP/MIME, S/MIME (encrypted, opaque signed and detached signed), Outlook's Encrypt (`message.rpmsg`) and Proton's password-protected notices. You open the mail the way the sender intended. AliasZero never decrypts anything. Outlook Encrypt binds the message to the address it was sent to, which is your support address. If Microsoft's "Read the message" page sends a one-time code to that address, AliasZero forwards that code mail to you like any other.

In the live test on Dec 13, 2026, a mail locked with Outlook's Encrypt went to a support address on a version 2 server. It reached the owner's inbox with its `message_v4.rpmsg` part intact, nothing bounced, and the owner opened it.

You to the customer. An encrypted reply is refused by default. Before mail goes out, the relay must remove your own address, and it can't look inside an encrypted body. Your key can also be named inside the encryption itself, and that key ties back to your address. You get a bounce that tells you to send the reply without encryption. If you accept that risk, set `ALIASZERO_ENCRYPTED_REPLIES=pass` and the reply goes out unchanged. A reply locked with Outlook's Encrypt or Do Not Forward is always refused, because only the reply address could open it and it can name your Microsoft account.

Version 2 no longer encrypts forwards with PGP itself. That code stays in the repo, off by default (`ALIASZERO_PGP=off`), and TLS on every hop is the plan instead.

## What is encrypted, and where

TLS protects mail on the way. Think of it as a sealed envelope between two servers. Anyone on the network sees nothing, but each server that receives the mail opens the envelope and can read it. Encryption the sender adds, such as S/MIME or Outlook Encrypt, protects the body in every server and inbox until the reader opens it.

### Every hop

| Hop | Protected by | Who can read a plain body | Tested |
| --- | --- | --- | --- |
| Customer's server to Cloudflare | TLS, when the sender uses it. Your MTA-STS policy tells senders to require it. The key exchange is the two services' choice | The customer's provider and Cloudflare | MTA-STS live in testing mode |
| Worker to your server | HTTPS through the web server in front of the relay, plus an HMAC-SHA256 signature on each post | Cloudflare and your server | Signature in CI. Post-quantum TLS on this hop is planned |
| Your server to your inbox or the customer, port 25 | STARTTLS always, certificate checked (MTA-STS, DANE), hybrid ML-KEM groups offered. Queued, never sent in clear | Your provider, or the customer's | In CI |
| Your server to another AliasZero server, with Line on | QUIC with TLS 1.3, X25519MLKEM768 required, keys pinned | The other server | CI and a two-server lab |

An encrypted body stays unreadable on every hop. Subject, From, To and Date are readable by the servers on each hop in every case.

ML-KEM is NIST's post-quantum key exchange (FIPS 203). Go's TLS has no ML-DSA signature scheme yet, so no TLS hop uses ML-DSA today. AliasZero uses ML-DSA-87 to sign backups.

### On your AliasZero server

| Data | How it is kept |
| --- | --- |
| Message bodies and subjects | Not stored. Each mail is handled in memory. Mail that waits for you (a paused address, a DMARC hold, an Outlook start waiting for your confirmation, an original the mail shield kept) is sealed. Held mail is deleted when it goes out, when you drop it, or after 30 days |
| Reply tokens, customer names and addresses | AES-256-GCM, each value bound to its row and column |
| Message ids, stopped addresses and blocks | Sealed, found by an HMAC blind index |
| The database key ring | An encrypted systemd credential, tied to the TPM2 chip when the machine has one |
| Backups and the recovery copy of the key | Sealed to your offline recovery key with ML-KEM-1024 + P-384, signed with ML-DSA-87 |
| Logs and `aliaszero failures` | Addresses masked, tokens cut to four characters |

Stored values the server reads every day stay on AES-256-GCM, which NIST expects to hold against quantum computers. ML-KEM is used for backups because their private key lives offline. [V2-AT-REST-PQC.md](V2-AT-REST-PQC.md) explains that choice.

## Setup

You need what 1.7 needs: a domain on Cloudflare with Email Routing, a Linux server with systemd and Go, a web server in front for HTTPS, and outgoing port 25, on the host or through a small exit server ([Sending mail](../docs-src/sending.md)). [SETUP.md](SETUP.md) has every step by hand, including each optional feature.

1. Make a recovery key on your own computer, not on the server:

   ```sh
   aliaszero key recovery-new --out recovery.key
   ```

   Keep `recovery.key` offline with a second copy. Only `recovery.key.pub` goes to the server.

2. Get the code:

   ```sh
   git clone https://github.com/AlveeeRahman/AliasZero.git && cd AliasZero
   git checkout v2.0
   ```

3. Run the installer with one `--alias` for each support address, and one `--inbox` for each address that gets its own mailbox:

   ```sh
   sudo ./deploy/install.sh --domain example.com \
     --alias "Example Support <support@example.com>" \
     --alias "Founder <founder@example.com>" \
     --owners "you@mail.example" \
     --inbox "founder@example.com=you@work.example" \
     --recovery-key recovery.key.pub
   ```

   On an install that already runs 1.7, the installer keeps `/etc/aliaszero/env` and the database and only rebuilds, though it still moves the database key into the encrypted credential and adds your recovery key. Add new support addresses and inboxes to `ALIASZERO_ALIASES` and `ALIASZERO_ALIAS_INBOXES` in that file yourself and restart the service, or add them later with `aliaszero addresses add`, which needs no restart.

4. Add an Email Routing rule for each support address in Cloudflare, pointing at the Worker, as you did for `support@`.

5. Tell other mail servers to use TLS when they send to you. This prints the two DNS records, the policy file and the settings for a free Worker that serves it:

   ```sh
   sudo aliaszero mta-sts
   ```

   Start in testing mode. Once a week of TLS reports shows no failures, run it again with `--mode enforce` and update the records.

6. Check, then save the signing key next to your recovery key:

   ```sh
   sudo aliaszero doctor
   sudo aliaszero key show-signer --out signer.pub
   ```

   `doctor` stops on `FAIL` lines. `WARN` lines, such as a missing DNS record, never stop mail. It also checks the DKIM record and warns when port 25 does not answer.

7. Test with mailboxes you own. Write to each support address from a mailbox that is not an owner, reply, then try one Subject start. The checklist at the end of [REPLY-ROUTING.md](REPLY-ROUTING.md) has the full test.

### Optional features

Each one is off until you set it. [SETUP.md](SETUP.md) has the steps.

| Setting | Default | What it turns on |
| --- | --- | --- |
| `ALIASZERO_SEND` | `auto` | `auto` delivers itself when a DKIM key is set and port 25 answers at start, else uses the SMTP relay. `relay` sends through `ALIASZERO_SMTP_HOST` (such as smtp.resend.com), as 1.7 does. `direct` delivers itself on port 25 and needs `ALIASZERO_DKIM_KEY` |
| `ALIASZERO_SMTP_PQ` | `prefer` | Relay only. `require` refuses a relay with no post-quantum key exchange |
| `ALIASZERO_SOCKS5` | empty | Direct only. Port 25 through a SOCKS5 proxy on an exit server. A WireGuard exit needs no setting |
| `ALIASZERO_DANE_RESOLVER` | empty | DANE TLSA checks through your own validating resolver on this machine. Another address needs `ALIASZERO_DANE_RESOLVER_REMOTE=on` |
| `ALIASZERO_ENCRYPTED_REPLIES` | `refuse` | `pass` lets your encrypted replies go out unchanged |
| `ALIASZERO_SPAM_URL`, `ALIASZERO_SPAM_ACTION` | empty, `label` | Scoring by your own rspamd on localhost. `reject` refuses what rspamd says to reject |
| `ALIASZERO_DMARC_ACTION` | `label` | `hold` keeps failing mail for you to release. `reject` refuses it |
| `ALIASZERO_REPLY_CC` | `off` | Your reply reaches everyone the customer wrote to, up to 19 |
| `ALIASZERO_MORE_DOMAINS` | empty | Support addresses on more than one domain |
| `ALIASZERO_METRICS_TOKEN` | empty | Counts for Prometheus at `GET /metrics`, behind that token |
| `ALIASZERO_LINE` | `off` | AliasZero Line to listed peers, see below |

## Day to day

| You want to | Do this | The customer gets |
| --- | --- | --- |
| Answer a customer | Press Reply. Change nothing | Your answer from the support address, same thread |
| Write to someone first | Write to the support address with `their@address: Subject` | A new mail from that support address |
| Answer someone who wrote to your own mailbox | Same as writing first | Your answer from the support address, never from your mailbox |
| Write first where Subject start doesn't fit | Write to their start address, `reply+new.jane=customer.example@example.com` | A new mail from the support address |
| Close a conversation | `sudo aliaszero revoke ID` | Their next mail starts a new conversation |
| Add a support address or a domain | `sudo aliaszero addresses add "Billing <billing@example.com>"`, or `domains add` for a new domain. No restart | Nothing yet. A new domain still needs its Cloudflare and DNS setup first |
| Take a break from one address | `sudo aliaszero pause founder@example.com`, later `enable` | Nothing yet. Their mail waits for `release` |
| Stop someone writing to you | `sudo aliaszero block jane@customer.example` or `@customer.example` | Nothing. Their mail is dropped without a bounce |
| See what was held | `sudo aliaszero held`, then `release ID` or `drop ID` | The mail you release, within a minute |
| See what the provider refused | `sudo aliaszero failures` | Nothing. It lists the last 50 refused sends |
| Reply to a stopped address again | `sudo aliaszero suppressed`, then `unsuppress ADDRESS` | Your next reply |

### Writing first with a Subject start

```
To:      founder@example.com
Subject: jane@customer.example: Your listing is live
```

Jane gets "Your listing is live" from `founder@example.com`. `Jane Doe <jane@customer.example>: Hi` works too, and gives the conversation the name Jane Doe.

- Put the support address alone in To. If Jane is also in To or Cc, the mail is refused, because Jane already got a copy from your own mailbox.
- Send from a mailbox that answers for that support address. A mailbox listed only for `founder@` can't write as `support@`.
- A mail to the support address with any other Subject is forwarded to the inbox like customer mail. That makes a quick test: write to `support@` with a normal Subject, and it should come back to you.

### When Outlook asks you to confirm

Outlook and Microsoft 365 don't sign the To header, so the relay can't prove that you wrote to the support address. Since 2.2.0 every Outlook Subject start waits for you to confirm it. AliasZero sends a note from the support name: "Confirm: send your mail to jane@customer.example?". Reply to it within 24 hours and your mail goes out as the address you wrote to. Your reply's own text is not sent. If you didn't write to that person, ignore the note.

### Bounces you may see

| The bounce says | What to do |
| --- | --- |
| "your mailbox does not answer for founder@example.com" | Send from a mailbox listed for that address in `ALIASZERO_ALIAS_INBOXES`, or add it there |
| "does not cover the Subject" | Your provider didn't sign Subject. Use a start address instead |
| "is also in To or Cc" | Send again with the support address alone in To |
| "put the person's address and a colon at the front of the Subject" | The Subject starts with something that isn't a valid address |
| "this address only accepts replies from the mailbox owner" | The From isn't an owner, or the DKIM signature didn't check out |
| "the reply is locked with Outlook's Encrypt or Do Not Forward" | Send it again without Encrypt |
| "PGP signed" or "S/MIME signed" | Turn off signing for this mail. The signature names your key or certificate |

[README: If something looks wrong](../README.md#if-something-looks-wrong) lists the rest.

### Mail you will get from AliasZero and from other servers

- Notes from your support address, marked `Auto-Submitted: auto-generated`, when a customer address is stopped or a mail is held. At most 20 of each kind in 24 hours.
- TLS reports from big providers such as Google and Microsoft, once you publish the `_smtp._tls` record. Each is a daily summary of how their servers reached yours over TLS, sent to the address in that record. A failure count above zero is worth a look. A report full of successes needs nothing.
- DMARC aggregate reports, with Subjects like "Report domain: example.com", if your DMARC record has a `rua=` address. They list which servers sent mail as your domain and whether it passed. They are reports, not errors, and AliasZero doesn't read them yet.

Both kinds of report go to the address you named in DNS. To stop getting them, remove the reporting address from that record.

## Keys and backups

With a recovery key set, the service writes a backup every 24 hours (`ALIASZERO_BACKUP_EVERY`), and one when it starts if the newest is older than that. It keeps the newest 7 (`ALIASZERO_BACKUP_KEEP`). Each backup is two files, the sealed copy and its signature. Copy the backup folder off the server yourself, because a backup that stays on the server is lost with it.

```mermaid
flowchart LR
    subgraph S["Your server"]
        K[("Key ring")] --> B["aliaszero backup"]
        D[("Database")] --> B
        SG[("Backup signing key<br/>ML-DSA-87")] --> B
        B --> F[".azbackup sealed to<br/>ML-KEM-1024 + P-384"]
        B --> G[".sig"]
    end
    subgraph Y["Your computer, offline"]
        R[("recovery.key")] --> RS["aliaszero restore"]
        P[("signer.pub")] --> RS
    end
    F --> RS
    G --> RS
    RS --> O["Database opened<br/>only if the signature holds"]
```

| Command | Run on | What it does |
| --- | --- | --- |
| `aliaszero key recovery-new --out recovery.key` | Your computer | Make the offline recovery key |
| `sudo aliaszero backup` | Server | Make one backup now |
| `aliaszero restore --recovery-key recovery.key --signer signer.pub FILE.azbackup restored` | Your computer | Check the signature, then open a backup |
| `aliaszero key recover --recovery-key recovery.key --signer signer.pub COPY` | Your computer | Get the key ring back after the server loses its credential |
| `sudo aliaszero key rotate` | Server, service stopped | New data key, every stored value sealed again |

[RECOVERY.md](RECOVERY.md) walks through each one.

## AliasZero Line

Line is a secure line between two AliasZero servers. Each message gets its own QUIC stream, so one lost packet holds up only its own message, not every message behind it. It answers the head-of-line blocking attack in Dr. Hee-Yong Kwon's paper, which the README honours.

- It only runs between AliasZero servers that list each other with the pin of each other's key. Mail to Gmail, Outlook and everyone else still goes by SMTP.
- TLS 1.3 with the X25519MLKEM768 hybrid is required unless you set `ALIASZERO_LINE_PQ=prefer`.
- With `ALIASZERO_LINE=prefer`, mail falls back to SMTP only for a named reason, such as a UDP timeout or a failed handshake, and only to a peer whose domain has MTA-STS in enforce mode or DANE, or a sealing key the server trusts, so the fallback goes out sealed with internal encryption. Mail to any other peer waits and is tried again. `aliaszero line status` counts each reason per peer. With `require` it never falls back.
- In the lab, a small message queued behind four 1 MiB messages took 37 ms on Line and about 1.76 s on one TCP connection. At 2% packet loss: 63 ms on Line, 9.8 s on TCP CUBIC and 1.8 s on TCP BBR, each against one TCP connection.

Since 2.1.0 Line sends by default (`prefer`) to any AliasZero server that publishes its records, and falls back to the normal path for anyone else. It has not been tested on live mail between two separate owners. [V2-LINE.md](V2-LINE.md) has the settings, the fallback rules and the lab numbers.

## Going back to 1.7

Before you run `key rotate`, the 1.7 binary can still read the database, because the old key file stays in place until you run `key migrate --remove-old`. Remove the drop-in, reload systemd and put the 1.7 binary back. Start addresses keep working there. Subject start and the other version 2 features don't exist in 1.7, and every support address goes to your main inbox.

After `key rotate`, the database is sealed with a version 2 key that 1.7 can't read. Don't go back then. Restore a backup made before the rotation instead, and conversations started since then are lost.

## What version 2 does not do

- It is not end-to-end encryption. The relay has to read a plain mail to remove your address from it, so whoever runs the server can read plain mail while it passes. Only mail the customer encrypts stays closed to the relay.
- Your own encrypted replies are refused unless you opt in, because the relay can't check them for your address.
- Subject, From, To and Date stay readable on every hop, encrypted body or not.
- The hop from the Worker to your server is only as post-quantum as the web server you put in front of it.
- A receiving server with no STARTTLS never gets the reply. It waits in the queue, tried again on the usual mail server timing, then you get a notice.
- Bcc can't be kept for replies, because a customer's Bcc never reaches the relay.
- Most features above have passed their automated tests but not yet a live run. [V2-FEATURES.md](V2-FEATURES.md) lists which.

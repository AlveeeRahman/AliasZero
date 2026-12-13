# AliasZero version 2: how it works and how to use it

> Draft. This guide will be rewritten once the version 2 live tests pass. For what works today, see [V2-FEATURES.md](V2-FEATURES.md).

This guide is for the person who runs AliasZero for their own domain. It explains what version 2 adds, how mail moves through it, what is encrypted at each step, and what you do day to day. Version 2 is not released yet. Everything here describes the code on the `zero_v2` branch.

The addresses are placeholders. `example.com` is your domain, `support@example.com` and `founder@example.com` are support addresses, `you@mail.example` is your own mailbox, and `jane@customer.example` is a customer.

## Contents

1. [What version 2 adds](#what-version-2-adds)
2. [The system at a glance](#the-system-at-a-glance)
3. [Three paths through the relay](#three-paths-through-the-relay)
4. [What is encrypted, and where](#what-is-encrypted-and-where)
5. [Setup](#setup)
6. [Day to day](#day-to-day)
7. [Keys and backups](#keys-and-backups)
8. [Going back to 1.7](#going-back-to-17)
9. [What version 2 does not do](#what-version-2-does-not-do)

## What version 2 adds

| Feature | What it does for you | Where it lives in the code |
| --- | --- | --- |
| Many support addresses | `support@`, `founder@`, `sales@` or any number more. Each can share one inbox or go to a mailbox of its own, and only the mailboxes listed for an address can answer as it. | `internal/config`, `internal/relay` |
| Subject start | Write first from your own inbox. Send to the support address itself and put the person's address at the front of the Subject. Nothing to look up or save. | `internal/relay/subjectstart.go` |
| PGP per inbox | A forward is encrypted to the public key of the mailbox it goes to. A mailbox with no key gets the mail inside TLS only. | `internal/relay`, `internal/pgp` |
| The relay's own key | The relay publishes an OpenPGP key. Mail encrypted to it is opened, cleaned of your address and encrypted again. Its subkeys change every 10 days by default. Off until you turn it on. | `internal/pgp` |
| Key kept away from the database | The database key moves into an encrypted systemd credential, tied to the machine's TPM2 chip when it has one. | `internal/keystore` |
| Post-quantum backups | Backups are sealed to an offline recovery key with ML-KEM-1024 + P-384 and signed with ML-DSA-87. | `internal/backup`, `internal/pqc` |

Everything from 1.7 still works. Reply addresses, start addresses and the Outlook confirmation note behave as before.

## The system at a glance

This is a data-flow diagram in the threat-model style security teams use. Each dashed box is a trust boundary: a line where data passes from a party you trust less to one you trust more, or the other way. Numbers follow one customer mail and your answer.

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
    AZ -- "4. SMTP over TLS 1.2+" --> SP
    SP -- "5. forward, PGP if this inbox has a key" --> IN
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
        SP["SMTP provider<br/>signs for example.com"]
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

Your reply in step 6 goes to the `reply+` address, so it comes in through Cloudflare like any other mail, and steps 2 to 4 repeat for it before step 7. Your mailbox and the customer each appear twice, once at each end, so the diagram reads left to right.

### Threats at each crossing

The table follows STRIDE, the threat list most threat models use: Spoofing, Tampering, Repudiation, Information disclosure, Denial of service and Elevation of privilege. Each control is something the code does.

| Crossing | Threat (STRIDE) | Control |
| --- | --- | --- |
| Internet to Cloudflare | Spoofing: someone types your address as From | A reply or a start goes out only with a valid DKIM signature aligned with an owner mailbox's domain. A typed From has no signature. |
| Worker to your server | Tampering and replay of a post | Each post carries HMAC-SHA256 over a timestamp, the envelope and a hash of the body. Posts older than 300 seconds are refused, and each signature is accepted once. |
| Your inbox to the relay | Spoofing: a stranger writes to a `reply+` address | Refused unless From is an owner of that support address and the checks in [Proving a reply is yours](../README.md#3-proving-a-reply-is-yours) pass. A stranger and a failed signature get the same bounce. |
| Your inbox to the relay | Replay of a signed mail you sent before | The signature must cover Date and Message-ID. Mail dated more than 7 days back or 1 day ahead is refused, and each Message-ID is sent once. |
| Relay to customer | Information disclosure of your address | The outgoing mail is rebuilt from scratch. Your headers are dropped, threading ids are mapped, and your addresses in the body become the support address. |
| Server disk | Information disclosure of customer data | Addresses, names and tokens are sealed with AES-256-GCM. The key sits in an encrypted credential, not next to the database. |
| Backups | Disclosure and tampering | Sealed to your offline recovery key, ML-KEM-1024 + P-384. Signed with ML-DSA-87, and a restore checks the signature first. |
| Public endpoint | Denial of service | 20 forwarded mails per sender per hour, a daily send cap of 500 (both settings), and size limits before the body is read. |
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
    participant SP as SMTP provider
    participant IN as Your inbox
    J->>CF: Mail to support@example.com
    CF->>AZ: HTTPS POST, signed with HMAC-SHA256
    AZ->>AZ: Check the signature, its age and that it is new
    AZ->>AZ: Drop bounces, loops and repeats. Check the hourly limit
    AZ->>AZ: Find or open the conversation and its reply+ token
    opt Jane encrypted to the relay's key
        AZ->>AZ: Open it with the relay's current subkey
    end
    alt This inbox has a PGP public key
        AZ->>AZ: Encrypt the forward to that key (PGP/MIME)
    else No key for this inbox, Outlook for example
        AZ->>AZ: Leave the body as it is
    end
    AZ->>SP: SMTP over TLS 1.2 or later
    SP->>IN: "Jane via Support", From and Reply-To reply+token@example.com
    Note over IN: With a key, only your private key opens the body.<br/>Without one, your provider stores it readable.
```

With PGP on, each forward carries an `X-AliasZero-PGP` header that says whether it was encrypted, and why not when it wasn't.

### 2. You reply through the alias

```mermaid
sequenceDiagram
    autonumber
    actor Y as You
    participant P as Your mail provider
    participant CF as Cloudflare and Worker
    participant AZ as AliasZero relay
    participant SP as SMTP provider
    actor J as Jane
    Y->>P: Press Reply. To is reply+token@example.com
    P->>CF: Reply, DKIM signed by your provider
    CF->>AZ: HTTPS POST, signed with HMAC-SHA256
    AZ->>AZ: One From, an owner of this address, aligned DKIM valid
    AZ->>AZ: Signature covers Date, Message-ID and To, or Microsoft signed it
    AZ->>AZ: Dated at most 7 days back and 1 day ahead, never sent before
    alt A check fails
        AZ-->>CF: Refused with the reason
        CF-->>Y: Bounce that says why
    else Every check passes
        AZ->>AZ: Rebuild the mail and drop your headers
        AZ->>AZ: Your address becomes support@, threading ids are mapped
        opt PGP is on and Jane's key is known
            AZ->>AZ: Encrypt to Jane's key
        end
        AZ->>SP: SMTP over TLS 1.2 or later
        SP->>J: From support@example.com, same thread, signed for example.com
    end
```

An out-of-office answer from your mailbox is dropped without a bounce, so it can't loop.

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

The signed Subject is what ties your mail to the person. Gmail, Proton, iCloud and Outlook all sign Subject, so a copy of your mail can't be sent on to someone else. A stranger who writes to `founder@` with the same kind of Subject is treated as a customer, and their mail reaches you as a forward.

## What is encrypted, and where

Two kinds of encryption do different jobs.

- TLS protects mail on the way. It is the sealed envelope between two servers. Anyone on the network sees nothing, but each server that receives the mail opens the envelope and can read it.
- PGP protects mail where it is stored. The body is locked to one key, and it stays locked in every server and inbox until your private key opens it on your device.

A forward to an inbox with no PGP key is encrypted all the way there, and readable to that provider once it arrives. That is the case for Outlook today.

### In transit

| Step | Protected by | Who can read the body |
| --- | --- | --- |
| Customer's server to Cloudflare | TLS, when the sending server uses it. MTA-STS on your domain tells senders to require it (see [ENCRYPTION.md](ENCRYPTION.md)) | The customer's provider and Cloudflare |
| Worker to your server | HTTPS, plus an HMAC-SHA256 signature on each post | Cloudflare and your server |
| Your server to the SMTP provider | TLS 1.2 or later, certificate checked | The SMTP provider, unless the body is PGP |
| SMTP provider to your inbox | TLS between providers | Your provider, unless the body is PGP |

### At rest

| Where | With a PGP key for that inbox (Proton, for example) | Without a key (Outlook, for example) |
| --- | --- | --- |
| Your inbox | Encrypted to your key. Only you can read it | Stored readable by your provider |
| Subject, From, To, Date | Readable in both cases. PGP/MIME keeps them outside the lock so mail can be delivered and threaded | Readable |
| The customer's copy of your reply | Encrypted when their key is known (WKD or Autocrypt) and PGP is on | Readable by their provider |

Proton also stores plain mail from outside with its own zero-access encryption once it arrives, so a forward without a key is still encrypted there at rest. Proton can read it while it arrives.

### On your AliasZero server

| Data | How it is kept |
| --- | --- |
| Message bodies and subjects | Not stored. Each mail is handled in memory. The one exception is an Outlook start held for your confirmation: sealed, then deleted when it is sent or after 24 hours |
| Reply tokens, customer names and addresses | AES-256-GCM, each value bound to its row and column |
| Message ids for threading | Sealed, found by an HMAC blind index |
| The relay's PGP secret subkeys | Sealed. Deleted after they run out and a grace period passes |
| The database key ring | An encrypted systemd credential, tied to the TPM2 chip when the machine has one |
| Backups and the recovery copy of the key | Sealed to your offline recovery key with ML-KEM-1024 + P-384, signed with ML-DSA-87 |
| Logs | Plain text in the system journal, with addresses masked and tokens cut to four characters |

ML-KEM is a post-quantum algorithm (NIST FIPS 203). It is used for the backups because their private key lives offline, on your computer. Stored values that the server reads back every day stay on AES-256-GCM, which NIST expects to stay safe against quantum computers. [V2-AT-REST-PQC.md](V2-AT-REST-PQC.md) explains that choice.

### The relay's own key

With `ALIASZERO_PGP_RELAY_KEY=on`, the relay makes an OpenPGP key and publishes it through a Web Key Directory for each support address and each reply address. Mail apps that look keys up, Proton among them, then encrypt to the relay. The relay opens that mail, removes your address, and encrypts it again for the other side when it has their key.

```mermaid
flowchart LR
    A["Your reply,<br/>encrypted to the relay key"] --> B["Relay opens it<br/>with the current subkey"]
    B --> C["Your address removed,<br/>mail rebuilt"]
    C --> D{"Jane's key known?"}
    D -- "yes" --> E["Encrypted and signed for Jane"]
    D -- "no" --> F["Plain, or refused with<br/>ALIASZERO_PGP_REPLY_FALLBACK=refuse"]
```

Each encryption subkey is used for 10 days (`ALIASZERO_PGP_ROTATE_DAYS`). A new one is made when the newest has less than half its time left. A subkey that has run out keeps its secret part for another 10 days, so mail sent just before the change still opens. Then the secret part is deleted. A copy of the database taken after that can't open mail sent to the old subkey. Backups made before the deletion still hold it.

The relay key is off by default. Turn it on only after your domain serves `/.well-known/openpgpkey/` from the server, as [ENCRYPTION.md](ENCRYPTION.md) Level 4 shows.

## Setup

You need what 1.7 needs: a domain on Cloudflare with Email Routing, a Linux server with systemd and Go, a web server in front, and an SMTP provider that has verified your domain. [SETUP.md](SETUP.md) has every step by hand.

1. Make a recovery key on your own computer, not on the server:

   ```sh
   aliaszero key recovery-new --out recovery.key
   ```

   Keep `recovery.key` offline with a second copy. Only `recovery.key.pub` goes to the server.

2. Get the version 2 code. Until it is released:

   ```sh
   git clone https://github.com/AlveeeRahman/AliasZero.git && cd AliasZero
   git checkout zero_v2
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

   On an install that already runs 1.7, the installer keeps `/etc/aliaszero/env` and the database as they are and only rebuilds. It still moves the database key into the encrypted credential and adds your recovery key. Add new support addresses and inboxes to `ALIASZERO_ALIASES` and `ALIASZERO_ALIAS_INBOXES` in that file yourself, then restart the service.

4. Add PGP if you want it. Export your mailbox's public key, never the private one. Proton shows it under Settings > Encryption and keys. Copy it to the server and list it:

   ```sh
   sudo install -m 0640 -o root -g aliaszero you.asc /etc/aliaszero/you.asc
   ```

   ```
   ALIASZERO_PGP=on
   ALIASZERO_PGP_OWNER_KEY=/etc/aliaszero/you.asc
   ALIASZERO_PGP_INBOX_KEYS=you@work.example=/etc/aliaszero/work.asc
   ```

   AliasZero reads each key from its file. It does not fetch your own key by itself. Leave an inbox out if it has no PGP key, Outlook for example.

5. Add an Email Routing rule for each support address in Cloudflare, pointing at the Worker, as you did for `support@`.

6. Check, then save the signing key next to your recovery key:

   ```sh
   sudo aliaszero doctor
   sudo aliaszero key show-signer --out signer.pub
   ```

   `doctor` stops on `FAIL` lines. `WARN` lines, such as DNS records or an inbox without a key, never stop mail.

7. Test with mailboxes you own. Write to each support address from a mailbox that is not an owner, reply, then try one Subject start. The checklist at the end of [REPLY-ROUTING.md](REPLY-ROUTING.md) has the full test.

## Day to day

| You want to | Do this | The customer gets |
| --- | --- | --- |
| Answer a customer | Press Reply. Change nothing | Your answer from the support address, same thread |
| Write to someone first | Write to the support address with `their@address: Subject` | A new mail from that support address |
| Answer someone who wrote to your own mailbox | Same as writing first | Your answer from the support address, never from your mailbox |
| Write first from a mailbox where Subject start doesn't fit | Write to their start address, `reply+new.jane=customer.example@example.com` | A new mail from the support address |
| Close a conversation | `sudo aliaszero revoke ID` | Their next mail starts a new conversation |

### Writing first with a Subject start

```
To:      founder@example.com
Subject: jane@customer.example: Your listing is live
```

Jane gets "Your listing is live" from `founder@example.com`. `Jane Doe <jane@customer.example>: Hi` works too, and gives the conversation the name Jane Doe.

- Put the support address alone in To. If Jane is also in To or Cc, the mail is refused, because Jane already got a copy from your own mailbox.
- Send from a mailbox that answers for that support address. A mailbox listed only for `founder@` can't write as `support@`.
- A mail to the support address with any other Subject is forwarded to the inbox like customer mail. That makes a quick test: write to `support@` with a normal Subject, and it should come back to you.
- `reply+new.founder@example.com`, a start address with no `=`, works the same way.

### When Outlook asks you to confirm

Outlook and Microsoft 365 don't sign the To header. For a Subject start that only matters when one Outlook mailbox answers for more than one support address, because the relay can't prove which one you wrote to. AliasZero then sends a note from the support name: "Confirm: send your mail to jane@customer.example?". Reply to it within 24 hours and your mail goes out as the address you wrote to. Your reply's own text is not sent. If you didn't write to that person, ignore the note.

### Bounces you may see

| The bounce says | What to do |
| --- | --- |
| "your mailbox does not answer for founder@example.com" | Send from a mailbox listed for that address in `ALIASZERO_ALIAS_INBOXES`, or add it there |
| "does not cover the Subject" | Your provider didn't sign Subject. Use a start address instead |
| "is also in To or Cc" | Send again with the support address alone in To |
| "put the person's address and a colon at the front of the Subject" | The Subject starts with something that isn't a valid address |
| "this address only accepts replies from the mailbox owner" | The From isn't an owner, or the DKIM signature didn't check out |

[README: If something looks wrong](../README.md#if-something-looks-wrong) lists the rest. The server log names each outcome: `replied`, `started` or `subject start` when mail went out.

## Keys and backups

With a recovery key set, the service writes a backup every 24 hours, and one when it starts if the newest is older than that. It keeps the newest 7. Each backup is two files, the sealed copy and its signature. Copy the backup folder off the server yourself, because a backup that stays on the server is lost with it.

| Command | Run on | What it does |
| --- | --- | --- |
| `aliaszero key recovery-new --out recovery.key` | Your computer | Make the offline recovery key |
| `sudo aliaszero backup` | Server | Make one backup now |
| `aliaszero restore --recovery-key recovery.key --signer signer.pub FILE.azbackup restored` | Your computer | Check the signature, then open a backup |
| `aliaszero key recover ... data-key.recovery` | Your computer | Get the key ring back after the server loses its credential |
| `sudo aliaszero key rotate` | Server, service stopped | New data key, every stored value sealed again |

[RECOVERY.md](RECOVERY.md) walks through each one.

## Going back to 1.7

Before you run `key rotate`, the 1.7 binary can still read the database, because the old key file stays in place until you run `key migrate --remove-old`. Remove the drop-in, reload systemd and put the 1.7 binary back. Start addresses keep working there. Subject start does not exist in 1.7.

After `key rotate`, the database is sealed with a version 2 key that 1.7 can't read. Don't go back then. Restore a backup made before the rotation instead, and conversations started since then are lost.

## What version 2 does not do

- It is not end-to-end encryption. The relay has to read a mail to remove your address from it, so whoever runs the server can read mail while it passes. Encryption that only the two people's devices can open, with keys that change on every message as in Signal, can't pass through a relay that rewrites the mail. AliasZero Line, a secure line of AliasZero's own, is designed for this and not built yet. Its design is on the `docs/v2-encryption-research` branch.
- An inbox without a PGP key stores mail readable by its provider. TLS protects that mail on the way only.
- Subject, From, To and Date stay readable in every PGP mail. That is how PGP/MIME works.
- Mail you encrypt to the customer's own key is refused by default, because the relay can't check it for your address. Encrypt to the relay's key instead, or set `ALIASZERO_ENCRYPTED_REPLIES=pass` and remove your quoted text and signature yourself.
- The relay key is OpenPGP only. S/MIME can't be opened by the relay.
- A Cc on your reply is dropped. A reply goes only to the customer.

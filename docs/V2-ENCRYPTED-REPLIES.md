# Version 2: encrypted mail through the alias

Status in 2.0: the relay key described here was built and then dropped from the 2.0 goals. Its code ships off by default (`ALIASZERO_PGP_RELAY_KEY=off`), and an encrypted reply the relay can't open is refused by default. [V2-FEATURES.md](V2-FEATURES.md) has the current status.

This page is the research and the design behind AliasZero 2.0. It says what reaches the relay today, what other alias services do, what the standards require, and what version 2 builds. Facts were read on the sources listed at the end on 2026-12-10. Anything not confirmed there is marked "not checked".

## The short version

- **Today (1.7.0)** an encrypted reply from you goes to the customer unchanged. The relay can't read it, so it can't remove your address from it, and the encrypted message itself can name your key.
- **Version 2 gives the relay a key of its own.** Your mail app finds it for `support@` and for each `reply+` address, encrypts to it, and the relay opens the message, cleans it like any plain reply, and encrypts it again for the customer when the customer has a published key.
- **The relay's encryption keys rotate.** A new one comes every few days and the old private key is wiped after a grace period. After that, a copy of mail encrypted to it can't be opened, even by someone who takes the server, unless an older database backup still holds the key.
- **This is not end-to-end encryption.** The relay you run reads each message for a moment, because cleaning your address out of it is its job. Whoever runs the relay can read the mail that passes through it.
- **An encrypted reply the relay can't open is refused** with a note that says why, instead of going out unchecked. The old behaviour is one setting away.

## What reaches the relay today

AliasZero receives mail as a normal outside address. So for every provider below, `support@` and the `reply+` addresses are just another external recipient.

| Sender and kind | What arrives at the relay in 1.7.0 | What the owner sees | Version 2 |
| --- | --- | --- | --- |
| Plain mail from anyone | Plain MIME, over TLS on each hop | The forward | Unchanged |
| Microsoft Purview Message Encryption | A notice that the message waits in Microsoft's web portal. Microsoft's FAQ says outside recipients read and reply on the web, after a one-time passcode | The notice. The passcode mail goes to `support@` and is forwarded too, so the portal opens | Unchanged. Whether a reply sent from the portal shows only `support@` was not checked |
| Outlook S/MIME | `application/pkcs7-mime`, only if the sender holds a certificate for `support@`. AliasZero never publishes one | Encrypted mail it can't open | Forwarded unchanged, as today |
| Gmail client-side encryption | Built on S/MIME 3.2. Without a certificate exchange, Google sends a notice and the reader signs in to read | The notice | Unchanged |
| Apple Mail and iCloud S/MIME | Needs the recipient's certificate, learned from a signed message or a directory. AliasZero has none to give | Plain mail | Unchanged |
| Proton Mail | Proton looks up keys for outside domains with WKD and encrypts when it finds one. 1.7.0 publishes no key, so Proton sends plain mail | Plain mail | Proton finds the relay key and encrypts to it |
| PGP/MIME or inline PGP to `support@` | Only if the sender has a key for `support@` | Encrypted mail it can't open | Encrypted to the relay key: opened, then sent to you encrypted to your key, or plain if you set none |
| Your encrypted reply to a customer | Passed through unchanged (`TestEncryptedRepliesPassThroughUnchanged`) | | Opened and cleaned if it is for the relay key. Refused otherwise, unless you set `pass` |

## Why passing an encrypted reply through can leak your address

An encrypted reply the relay can't read still carries facts about you:

- **Recipient key IDs.** Every OpenPGP v4 encrypted message lists the key ID of each key it is encrypted to (RFC 9580, section 5.1). Most mail apps also encrypt to the sender's own key, so you can read your sent mail. Autocrypt makes this a rule: encrypt to "the currently known Autocrypt key of each recipient, as well as the sender's Autocrypt key". So the customer can see your key ID, and a key server ties that to your address.
- **S/MIME recipient list.** RFC 8551 says "a copy of the content-encryption key SHOULD be encrypted for the originator", so the message names your certificate.
- **The text inside.** Quotes and signatures inside the encrypted part are never cleaned.

## What other alias services do

| Service | Replies encrypted by the owner | Source |
| --- | --- | --- |
| addy.io | Two options. Encrypt to addy.io's own key and addy.io opens it and sends the reply on as plain, readable mail. Or encrypt to the customer's key and addy.io passes it on unchanged. addy.io's key is published on keys.openpgp.org, not WKD, and mail apps warn that the key doesn't match the recipient | addy.io help pages |
| SimpleLogin (and Proton Pass aliases, which run on it) | When a contact has a stored PGP key, SimpleLogin encrypts the reply to it. There is no way to encrypt the leg from the owner to SimpleLogin. A catch-all key for reverse aliases was proposed and not built | SimpleLogin code and GitHub discussions |
| Firefox Relay | Not checked (its help pages could not be read) | |

Version 2 goes further than both: the relay key is found automatically by WKD for the exact address you write to, the reply is cleaned before it goes on, and it goes on encrypted when the customer publishes a key.

## Rules from the standards that shape the design

- **WKD** (draft-koch-openpgp-webkey-service-22): a client asks `https://openpgpkey.<domain>/.well-known/openpgpkey/<domain>/hu/<hash>?l=<local-part>` first and falls back to `https://<domain>/.well-known/openpgpkey/hu/<hash>?l=<local-part>`. The key must be binary, not armored. "Other User ID packets and their associated binding signatures MUST be removed before publication", so each answer may carry only the asked address. A policy file "MUST" be served, and an empty one is enough.
- **Autocrypt Level 1**: `addr` must equal the `From` address or the header is ignored. More than one valid header is an error. The key data is exactly five packets: signing primary key, user ID, self-signature, encryption subkey, binding signature. Headers stay under 10 KiB.
- **Proton** uses WKD for outside domains on its own. Proton's web client takes the WKD key when nothing is pinned and shows a warning only if the key's address doesn't match. The relay answers with exactly the asked address, so there is no warning.

## Forward secrecy for an email relay

Forward secrecy means a key stolen later can't open mail captured earlier. Messengers get it with a ratchet:

- **Signal's Double Ratchet** derives a new key for each message and deletes old ones. Both ends run the protocol, and they first agree a shared secret with a key agreement such as X3DH or PQXDH. Late messages are handled by keeping "skipped message keys", capped by `MAX_SKIP`.
- **MLS (RFC 9420)** gives groups forward secrecy and post-compromise security. Its group state is "a linear sequence of epochs", each started by a Commit, and it needs a delivery service and an authentication service.
- **Telegram secret chats** make a new key after 100 messages or a week and discard the old one. Telegram's page covers secret chats only.

None of these fits email to strangers. A customer writing from Outlook, Gmail or Apple Mail has no ratchet, and a reply can't carry state the customer's app doesn't understand. Their mail is encrypted, if at all, to a long-lived key or certificate.

The approach that does fit is **rotating encryption keys with timed deletion**. The Autocrypt v2 draft (draft-autocrypt-openpgp-v2-cert-03, July 2026) does this for email: each encryption subkey lives 10 days by default, a new one is made when 5 days are left, and the private part "SHOULD" be destroyed once it is no longer needed, with a 10 day allowance for slow mail. The draft calls this "Reliable Deletion" rather than forward secrecy, and it is honest about the limits, which apply to AliasZero too:

- Nothing here helps against a server that is broken into **while it runs**. That server reads each new message as it arrives.
- There is **no post-compromise security**. After a break-in, make a new relay key.
- **Backups defeat deletion.** A backup of the database or the data key file keeps old keys alive.
- A sender that cached an old key past the grace period gets a refusal and has to send again.

### Which legs AliasZero can protect this way

| Leg | Can old mail become unreadable after deletion? |
| --- | --- |
| Your reply, encrypted by your mail app to the relay key | Yes, once that relay key is wiped |
| A customer's mail encrypted to the relay key found by WKD or Autocrypt | Yes, once that relay key is wiped |
| A customer's mail encrypted with S/MIME, Purview or to your own key | No. Those use the sender's or Microsoft's long-lived keys |
| The relay's forward to you, encrypted to your key | No. Your key is long-lived and kept by your mail provider |
| The relay's reply to a customer, encrypted to their key | No. Their key is long-lived |
| Each SMTP and HTTPS hop | TLS with ephemeral key exchange protects each hop in transit, which is not the same as protecting stored mail |

### Head-of-line blocking

Head-of-line blocking is when the first item in a queue holds up everything behind it, as when one lost TCP segment stalls every stream on the connection. QUIC avoids that with independent streams that each recover their own losses. In encrypted messaging it appears when a protocol needs messages in order: a ratchet has to keep skipped keys to open a late message, and MLS needs each Commit applied before the next epoch. Email has no delivery order, so a design that needed one would stall behind a single lost or delayed message.

Version 2 has no per-message state. The key in use depends only on the date, every message is opened by itself, and one stuck message never holds up another. The only ordering limit is the grace period: mail delayed longer than it can't be opened. Each inbound message is already its own HTTP request from the Worker, and a message the server can't take gets a temporary SMTP error, so the sending server retries that message alone. The relay has no single queue for one message to block.

## Who runs the relay, and what they can see

AliasZero is self-hosted. Each operator runs their own relay and holds their own keys. That means:

- In every mode the relay reads plain mail as it passes, because removing the owner's address is the job.
- With the relay key on, the relay also reads mail encrypted to `support@` or a `reply+` address.
- **If someone runs AliasZero for you, they can read that mail.** Only use a relay run by someone you would trust with the mail itself.

## Modes

| Setting | What it does |
| --- | --- |
| `ALIASZERO_PGP_RELAY_KEY=off` (default) | No relay key. Encrypted replies follow `ALIASZERO_ENCRYPTED_REPLIES` |
| `ALIASZERO_PGP_RELAY_KEY=on` | The relay makes and keeps its own key, publishes it by WKD and Autocrypt, opens mail encrypted to it, and wipes old encryption keys on schedule |
| `ALIASZERO_PGP_ROTATE_DAYS=10` | How long each encryption key is offered. A new one starts when half that time is left, and the private part is wiped the same number of days after it runs out |
| `ALIASZERO_ENCRYPTED_REPLIES=refuse` (default) | An encrypted reply the relay can't open is refused with a note to send it plain, or, with the relay key on, to encrypt it only to the key published for the reply address |
| `ALIASZERO_ENCRYPTED_REPLIES=pass` | The 1.7.0 behaviour: such a reply goes out unchanged |
| `ALIASZERO_PGP_REPLY_FALLBACK=plain` (default) | An opened reply to a customer with no published key goes out plain |
| `ALIASZERO_PGP_REPLY_FALLBACK=refuse` | The same reply is refused, so nothing you encrypted ever leaves as plain mail |

Why these defaults: refusing an unreadable reply is the only safe choice when the relay can't check it, and it bounces to you, never to the customer. The plain fallback is the default because Proton encrypts to the relay key on its own, so refusing would stop every Proton reply to a customer without a key.

## Not in version 2

- **S/MIME at the relay.** It would need a certificate authority on the relay that every owner device trusts, and a new parser for untrusted CMS data. S/MIME replies the relay can't open are refused by default.
- **Forward secrecy towards the owner.** Your provider keeps your key. A companion app that holds rotating keys would be needed.
- **A web reading page for customers without keys**, like Microsoft's and Proton's portals.
- **Post-quantum keys.** The relay key is a v4 Ed25519 and X25519 key so every mail app can use it. The library already supports ML-KEM keys, for a later version.

## Sources

- WKD: https://datatracker.ietf.org/doc/html/draft-koch-openpgp-webkey-service
- Autocrypt Level 1: https://docs.autocrypt.org/level1.html
- Autocrypt v2 certificates: https://www.ietf.org/archive/id/draft-autocrypt-openpgp-v2-cert-03.html
- OpenPGP, RFC 9580: https://www.rfc-editor.org/rfc/rfc9580.html
- S/MIME 4.0, RFC 8551: https://www.rfc-editor.org/rfc/rfc8551.html
- Double Ratchet: https://signal.org/docs/specifications/doubleratchet/
- MLS, RFC 9420: https://www.rfc-editor.org/rfc/rfc9420.html
- Telegram secret chats: https://core.telegram.org/api/end-to-end/pfs
- Microsoft Purview Message Encryption FAQ: https://learn.microsoft.com/en-us/purview/ome-faq
- Gmail client-side encryption: https://support.google.com/mail/answer/13317990
- Apple Mail S/MIME: https://support.apple.com/102245
- Proton security: https://proton.me/mail/security
- Proton web client key choice: https://github.com/ProtonMail/WebClients (packages/shared/lib/mail/encryptionPreferences.ts)
- addy.io help: https://addy.io/help/
- SimpleLogin: https://github.com/simple-login/app (email_handler.py, discussions 467, 687, 759)
- Head-of-line blocking (MDN): https://developer.mozilla.org/en-US/docs/Glossary/Head_of_line_blocking

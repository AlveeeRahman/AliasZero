# Version 2: A, B and Line

Version 2 adds AliasZero's own encryption between two AliasZero servers, and a new way to carry mail between them. Since 2.1.0 all three parts are on by default: when the receiving domain publishes AliasZero records, the mail goes over Line and is sealed. Mail to anyone who doesn't run AliasZero goes exactly as before.

The head-of-line blocking work and the QUIC integration in version 2 are Mr. Pirate's gift to his big brother, Dr. Hee-Yong Kwon. The last section of this page says more.

## Two kinds of encryption

**External encryption** is done by the person writing. They encrypt the mail in Outlook, Proton, Apple Mail or a PGP tool, and AliasZero passes it on byte for byte without opening it. An encrypted reply from you is refused by default and comes back with the reason, because AliasZero can't check it for your address ([Settings](configuration.md)).

**Internal encryption** is AliasZero's own. It has two parts, A and B below. The code and settings call it the owner pipe (`ALIASZERO_PIPE`).

A mail can carry both at once. An externally encrypted mail is sealed again by B and still arrives byte for byte.

## Encryption, step by step

Each step below protects the mail at a different place. Steps 1, 2 and 7 are on for everyone, and step 3 whenever AliasZero delivers mail itself. Steps 4 to 6 work only between two AliasZero servers. Since 2.1.0 a server uses them by default when the receiver publishes its records.

1. **TLS on every hop.** Each time the mail moves between two machines, the link is wrapped in TLS 1.2 or later. The two sides first agree on a fresh secret key, then encrypt everything with it, so someone on the network sees only noise.
2. **A post-quantum key exchange.** AliasZero offers the hybrid group X25519MLKEM768 when it opens TLS. It runs a classic exchange (X25519) and a post-quantum one (ML-KEM, NIST FIPS 203) at once and mixes both results into the key, so an attacker has to break both. That guards against traffic recorded today and decrypted by a quantum computer later. A server that doesn't support it gets the classic exchange.
3. **STARTTLS that can't be stripped.** Mail servers meet on port 25 in plain text and switch to TLS with a STARTTLS command. Someone in the middle could delete that offer and read the mail. When AliasZero delivers mail itself, STARTTLS is required and the certificate is checked, with MTA-STS and DANE where the receiving domain publishes them. If TLS fails, the mail waits in the queue and is tried again. It is never sent in clear.
4. **A, keys you can trust through DNS.** Each server publishes its keys, so the other can find and check them.
5. **B, the sealed envelope.** The sender seals the whole mail so only the receiving AliasZero server can open it.
6. **Line, QUIC without head-of-line blocking.** Each message gets its own stream, so a lost packet holds up only its own message.
7. **Sealed storage.** Addresses, names and tokens are sealed in SQLite with AES-256-GCM. Backups are sealed to an offline key with ML-KEM-1024 and P-384 and signed with ML-DSA-87.

The sections below explain 4, 5 and 6.

## A, keys you can trust through DNS

An encryption key is only worth something if you know whose it is. If someone in the middle can hand you their own key in place of the real one, they can open the mail, read it, seal it again and pass it on, and neither side notices.

A gives each AliasZero server a public place to name its keys:

- a TXT record, `_aliaszero.<domain>`, that says the domain publishes a policy
- a policy file served over HTTPS at `https://aliaszero.<domain>/.well-known/aliaszero.txt`, which names the server's Line key and its sealing keys
- a TLSA record (DANE), if the zone is signed with DNSSEC

The sender trusts a key through one of three routes, in this order: a pin you set by hand, then DANE, then the policy file. A pin needs nobody else. DANE rests on DNSSEC signatures, and the policy file rests on the HTTPS certificate of its host, as MTA-STS does (RFC 8461). So DANE is what protects a domain against someone who takes over its DNS and gets a certificate for its policy host. Without DANE, a new key in the policy is taken, so a real key change works, and the sender logs a warning and tells its owner.

## B, the sealed envelope

With a trusted key, the sender seals the whole mail with HPKE (RFC 9180), in four moves:

1. The sender takes the receiver's public sealing key and runs a key agreement with it. Two run side by side, ML-KEM-768 and X25519, and both results go into one shared secret. Only the matching private key can work out the same secret, and an attacker has to break both to get it.
2. That secret becomes a one-time key for this one mail.
3. AES-256-GCM encrypts the mail with that key. GCM also adds a tag, so any change to the sealed bytes is caught when the mail is opened.
4. Each sealing key is signed twice, by the domain's Ed25519 Line key and by its ML-DSA-65 key (NIST FIPS 204), so a sealing key is trusted exactly as far as the Line key is, and a forger has to break both signatures.

Relays and mail servers on the way carry an attachment they can't read. If a mail falls back from Line to SMTP, it stays sealed.

B protects the path between the two AliasZero servers. The receiving server opens the mail and hands it to its owner's mailbox provider, which can read it. So B isn't end-to-end encryption. Since 2.1.0 the policy, every sealing key and every sealed mail carry an ML-DSA-65 signature beside the Ed25519 one. A 2.1.0 server refuses a sealed mail whose ML-DSA signature is missing or wrong when the sender's policy publishes an ML-DSA key. A 2.0 server ignores the new signatures and still opens the mail.

`sudo aliaszero pipe setup` makes the keys and prints what to publish. The steps are in [V2-OWNER-PIPE.md](https://github.com/AlveeeRahman/AliasZero/blob/main/docs/V2-OWNER-PIPE.md).

## Line and head-of-line blocking

### The problem

TCP hands bytes to the receiving program strictly in order. If one packet is lost, every byte after it waits in the receiver's buffer until the lost packet is sent again, even bytes that belong to a different message. That wait is head-of-line blocking.

The wait grows fast when the same packet is lost more than once, because TCP doubles its retransmission timeout after each failed try (RFC 6298). The paper below writes the delivery time of a command as

$$
T_{\text{del}} = t_{\text{prop}} + \sum_{k=1}^{N_{\text{retx}}} t_{\text{RTO}} \cdot 2^{k-1}
$$

Here $t_{\text{prop}}$ is the normal travel time, $t_{\text{RTO}}$ is the retransmission timeout and $N_{\text{retx}}$ is how many times the packet was lost. With a 1 s timeout and three losses in a row, the command waits 1 + 2 + 4 = 7 s longer.

HTTP/1.1 adds a second line on top. On one connection, requests are answered in the order they were sent, so a heavy request holds up a small one behind it even when no packet is lost.

### What the paper found

Dr. Hee-Yong Kwon and his co-authors tested this on IEEE 2030.5, the standard a utility uses to control distributed energy resources such as solar inverters and battery storage. It runs HTTP/1.1 over TCP. On a commercial 3 kW solar inverter:

- Dropping packets delayed the inverter's monitoring data more as the loss rate rose.
- A control command sent behind four heavy monitoring requests on one connection finished about 1.8 s after the first request. On separate connections it finished earlier, with more spread.
- Suricata, an intrusion detection system, ran with the open Emerging Threats rules and raised no alert specific to either attack. The traffic was encrypted and followed the protocol, so it looked normal.

One fix the paper names is to give each message its own stream, as QUIC does, so a lost packet holds up only the stream it belongs to.

### How Line uses it

Line carries mail between two AliasZero servers over QUIC. QUIC runs many streams inside one connection, and each stream keeps its own order. Line puts each message on its own stream, so a lost packet holds up only its own message, and a large message doesn't hold up a small one.

Line requires TLS 1.3 with X25519MLKEM768 by default. Since 2.1.0 a server whose policy publishes an ML-DSA key also proves itself in the handshake with an ML-DSA-65 certificate, and a 2.1.0 sender accepts nothing less from it. It doesn't open or change the message. Encrypted mail passes through byte for byte. When Line can't reach a peer, it falls back to SMTP for the reasons listed in [V2-LINE.md](https://github.com/AlveeeRahman/AliasZero/blob/main/docs/V2-LINE.md), and with `ALIASZERO_LINE=require` it never falls back.

Our own lab ran tests like the paper's, with mail in place of inverter commands:

| Test | Line, median | One TCP connection, median |
| --- | --- | --- |
| A 16 KiB message behind four 1 MiB messages, 20 Mbit/s, no loss | 37 ms | 1,765 ms |
| The same at 2% packet loss | 63 ms | 9,810 ms |
| A small message behind one the receiver takes 3 s to answer | 23 ms | 3,039 ms |

The TCP column is one TCP connection with CUBIC, the usual default. With BBR at 2% loss it was 1,779 ms. Every run, the BBR results and the fallback tests are in [V2-LINE.md](https://github.com/AlveeeRahman/AliasZero/blob/main/docs/V2-LINE.md). These numbers come from a cloud lab, not from the paper's inverter setup.

| Setting | Values |
| --- | --- |
| `ALIASZERO_LINE` | `off`, `prefer` (default since 2.1.0), `require` |
| `ALIASZERO_LINE_PQ` | `require` (default), `prefer` |

Mail to Gmail, Outlook and other big providers stays on SMTP over TCP. Line is only for mail between two AliasZero servers.

## A gift to his big brother

AliasZero version 2 is a tribute from the future Pirate King to his big brother, Dr. Hee-Yong Kwon. The head-of-line blocking work and the QUIC integration in version 2 are Mr. Pirate's gift to his big brother, Dr. Hee-Yong Kwon.

> H.-Y. Kwon, A. Kareti, K.-T. Kim, B. Ahn, A. R. Akash and T. Kim, "Disrupting IEEE 2030.5 Standard Distributed Energy Resources (DER) Networks: Head-of-Line Blocking," in 2026 IEEE International Conference on Smart Grid Communications (SmartGridComm), 2026. DOI: [10.1109/SMARTGRIDCOMM69338.2026.11801632](https://doi.org/10.1109/SMARTGRIDCOMM69338.2026.11801632)

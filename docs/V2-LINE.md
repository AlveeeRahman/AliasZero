# AliasZero Line

Line is a secure line between two AliasZero servers. It carries each message on its own QUIC stream inside one QUIC connection, with TLS 1.3 and the X25519MLKEM768 post-quantum hybrid key exchange. It is part of version 2. Since 2.1.0 it sends in `prefer` mode by default, and it receives once you set `ALIASZERO_LINE_LISTEN` and publish your records.

Line answers the head-of-line blocking problem in this paper:

> H.-Y. Kwon, A. Kareti, K.-T. Kim, B. Ahn, A. R. Akash and T. Kim, "Disrupting IEEE 2030.5 Standard Distributed Energy Resources (DER) Networks: Head-of-Line Blocking," in 2026 IEEE International Conference on Smart Grid Communications (SmartGridComm), 2026. DOI: [10.1109/SMARTGRIDCOMM69338.2026.11801632](https://doi.org/10.1109/SMARTGRIDCOMM69338.2026.11801632)

The paper shows three ways to stall every request on one TCP connection: drop a few packets, queue a few large requests ahead of a small one, and read slowly. On one TCP connection a lost packet holds up every byte behind it until it is sent again. With one QUIC stream per message, a lost packet holds up only the message it belongs to. Large messages go at a lower priority than small ones, and a peer that reads too slowly is cut off.

## What Line keeps the same

Line moves the message from one AliasZero server to another. It does not open or change the message.

- Encrypted mail (S/MIME, Outlook Encrypt, PGP, Proton) passes through byte for byte. The lab run checked this for plain, S/MIME and PGP bodies.
- Subject start, owner rules, MTA-STS, `aliaszero doctor` and DKIM signing work as before. The receiving server runs the same relay code it runs for mail from the Cloudflare Email Worker.
- Mail to anyone who is not a Line peer goes by SMTP exactly as before, delivered by AliasZero itself on port 25 with STARTTLS required (see `docs-src/sending.md`). Gmail, Outlook and other big providers stay on SMTP over TCP.

## Settings

| Setting | Values | What it does |
|---|---|---|
| `ALIASZERO_LINE` | `off`, `prefer` (default since 2.1.0, see below the table), `require` | `prefer` sends to Line peers over Line and falls back to SMTP for the reasons below. `require` never falls back: the message waits and is tried again. |
| `ALIASZERO_LINE_FALLBACK` | `protected` (default), `any` | Which peers `prefer` may fall back to SMTP for. `protected` falls back only when the peer's domain has an MTA-STS policy in `enforce` mode that covers its MX, or DANE (usable DANE-TA or DANE-EE TLSA records, DNSSEC-validated by the `ALIASZERO_DANE_RESOLVER` resolver, for every MX host). For any other peer the message waits and is tried again, as with `require`. `any` falls back for every peer, and `doctor` warns about it. |
| `ALIASZERO_LINE_PQ` | `require` (default), `prefer` | `require` accepts only the X25519MLKEM768 hybrid. `prefer` also accepts plain X25519 from a peer that has no hybrid, and `doctor` warns about it. |
| `ALIASZERO_LINE_KEY` | absolute path, default `line.key` next to the database | This server's Line key. The service makes it on first start when Line is on by default, or make it with `aliaszero line keygen FILE`. The file must not be readable by group or others. |
| `ALIASZERO_LINE_LISTEN` | `host:port`, often `0.0.0.0:7443` | The UDP address that takes Line mail from peers. Leave it empty to send only. |
| `ALIASZERO_LINE_PEERS` | `domain=pin[@host:port],...` | The other AliasZero servers you trust, each with the pin of its key. `aliaszero line pin FILE` prints a pin. A server with several domains (`ALIASZERO_MORE_DOMAINS`) uses one key, so list each of its domains with the same pin. |
| `ALIASZERO_LINE_CLIENTS` | `name=pin,...` | Mail programs that may hand mail to this server over Line. |

Since 2.1.0, when neither `ALIASZERO_LINE` nor `ALIASZERO_PIPE` is set and `ALIASZERO_DB_PATH` is a full path, Line runs in `prefer` mode and the pipe is on: mail to a domain that publishes AliasZero records goes over Line, its keys checked through DNS (A) and sealed (B), and all other mail takes the normal path. The service makes the Line key next to the database on first start. If it can't, both turn off with a warning in the log and mail still goes out. Set `ALIASZERO_LINE=off` to turn this off. To receive over Line and get sealed mail yourself, publish your records with `sudo aliaszero pipe setup`.

`aliaszero line status` prints delivery counts, fallback counts per reason and fallback rates per peer. `aliaszero doctor` checks the key, warns when `ALIASZERO_LINE_PQ=prefer`, and warns when more than 5% of mail to a peer fell back.

## How a peer is found and trusted


A peer publishes one DNS record: `_aliaszero-line._udp.<domain>` of type SRV ([RFC 2782](https://www.rfc-editor.org/rfc/rfc2782)), pointing at its Line host and port. SRV was picked over SVCB because SVCB for a new protocol needs its own mapping document ([RFC 9460](https://www.rfc-editor.org/rfc/rfc9460), sections 2.4.3 and 9) and the Go standard library has no SVCB lookup. You can also skip DNS and write `@host:port` in `ALIASZERO_LINE_PEERS`.

Trust never comes from DNS. Each side checks the other's key against the pin in its own settings, in both directions. There is no certificate authority. A changed DNS record can send Line to the wrong address, and the handshake then fails on the pin and the message falls back to SMTP. DNS is only asked about domains listed in `ALIASZERO_LINE_PEERS`, so mail to everyone else causes no extra lookups. Answers are kept for 10 minutes.

With `ALIASZERO_PIPE=on`, a server can also find peers that publish their Line key, through DANE or an HTTPS policy, and then DNS is asked about every domain mail goes to. See [V2-OWNER-PIPE.md](V2-OWNER-PIPE.md). With the pipe off, everything above holds as written.

### A post-quantum handshake (2.1.0)

Each Line key also has an ML-DSA-65 key (FIPS 204), derived from the Line key's seed, so there is still one key file. A 2.1.0 listener holds two certificates. A client that asks for the protocol `aliaszero-line/2` gets the ML-DSA-65 one, so the handshake is signed with a post-quantum key as well as keyed with X25519MLKEM768. A 2.0 client asks for `aliaszero-line/1` and gets the Ed25519 certificate it has pinned, as before.

The sender asks for `aliaszero-line/2` only when the receiver's owner pipe policy publishes a `pq-key`, and then asks for nothing else and checks the ML-DSA pin. A server or an attacker that answers with the older protocol makes the handshake fail, which is a fallback reason like a wrong pin, never a quiet step down to Ed25519. Peers listed only in `ALIASZERO_LINE_PEERS`, with an Ed25519 pin, use `aliaszero-line/1`. The tests are in `internal/line/pq_test.go`.

## When Line falls back to SMTP

Fallback happens only for these reasons. Each one is written to the log with its reason code and counted per peer.

| Reason code | When |
|---|---|
| `udp_timeout` | No answer to the QUIC handshake within 3 s. |
| `udp_cooldown` | The peer timed out in the last 5 minutes, so it is not tried again yet. |
| `udp_unreachable` | The network refused the UDP packets (no route, port closed). |
| `handshake_failed` | The handshake failed: wrong pin, unknown client, a broken peer. |
| `pq_not_met` | The peer cannot do X25519MLKEM768 and `ALIASZERO_LINE_PQ=require`. |
| `dns_error` | The SRV lookup itself failed. |

These are not fallbacks and are counted apart:

- Mail to a domain that is not in `ALIASZERO_LINE_PEERS`. It was never going to use Line. The log says "not a Line peer".
- A peer in the list that publishes no SRV record and has no `@host:port`. The log says it publishes no Line record.

Rules that keep fallback safe:

- With `ALIASZERO_LINE=prefer` and the default `ALIASZERO_LINE_FALLBACK=protected`, a fallback goes ahead only when the peer's domain asks senders to use checked TLS: MTA-STS in `enforce` mode covering at least one of its MX hosts, or DANE for every MX host. Otherwise someone who can block UDP could push the message onto SMTP that a sender may deliver without checked TLS, so the message gets a temporary error and is tried again later. The log says why, and the attempt counts as failed in `aliaszero line status`. The answer is kept for 10 minutes. This shows what the receiving domain asks for. Whether your SMTP relay honours it is up to the relay: Resend's docs, for one, do not say that it checks MTA-STS or DANE.
- The DANE check trusts the AD (authenticated data) bit only from the validating resolver set in `ALIASZERO_DANE_RESOLVER`, the same one direct sending uses, such as Unbound on the same machine, so the bit cannot be set by someone on the network. Only DANE-TA and DANE-EE records count (RFC 7672 section 3.1.3). With `ALIASZERO_DANE_RESOLVER` unset, DANE is not counted and only MTA-STS is checked over HTTPS with a certificate.
- A peer that publishes no Line record is not a fallback (see above) and goes by SMTP as before. Pin the address with `@host:port` in `ALIASZERO_LINE_PEERS` when that matters to you.
- Fallback never lowers the protection asked for. With `ALIASZERO_LINE=require` the message is not sent by SMTP. It gets a temporary error and is tried again later.
- Once a message has been handed to the peer, a later error is a temporary error and never a fallback, because the peer may already have it and SMTP would deliver it twice.
- Line and SMTP are never raced against each other. Sending mail is not idempotent, so a race could deliver a message twice. The 3 s handshake limit plays the role that a race plays in Happy Eyeballs ([RFC 8305](https://www.rfc-editor.org/rfc/rfc8305)).
- About 3% to 5% of networks block all UDP ([RFC 9308](https://www.rfc-editor.org/rfc/rfc9308), section 2), so the SMTP path stays.

## Values and why

| Value | Setting | Why |
|---|---|---|
| Handshake limit | 3 s | QUIC sends its first handshake packet again after about 1 s on a new path, so 3 s allows one resend and 2 s to hear back before SMTP takes over. The 1 s figure is from RFC 9002's initial round-trip time of 333 ms and was not measured here. |
| Cooldown | 5 min | A peer behind a UDP block would otherwise cost every message 3 s. |
| Idle close | 60 s, keep-alive every 20 s | Keeps one connection open while mail flows, and lets a dead path end in at most a minute. |
| Small message | up to 256 KiB | Sent at urgency 1, one after another, so a small message never waits behind a large one (the paper's second way). |
| Large message | over 256 KiB | Sent at urgency 5, shared fairly among large messages. |
| Slowest allowed | 32 KiB/s after a 30 s grace | Ends the paper's third way, the slow reader, on either side. |
| Largest message | 25 MiB | Same limit as the SMTP path. |
| Streams per connection | 32 | A peer cannot open unlimited streams. |
| Large messages per peer at once | 4 | A fifth large message gets a temporary error. Small ones are not blocked. |
| Receive buffer budget | 8 × 25 MiB | Bounds memory under load. |
| Stream window | 256 KiB, up to 2 MiB | Bounds memory for one message. |
| Connection window | 512 KiB, up to 8 MiB | Bounds memory for one peer. |

## What the receiving server checks

- The sender's key matches a pin in `ALIASZERO_LINE_PEERS` or `ALIASZERO_LINE_CLIENTS`, or the connection is closed.
- The envelope sender of peer mail is in that peer's domain, or the message gets a 550.
- Peer mail gets an `Authentication-Results` header with result `none` and the peer's name. The relay never takes it as a Cloudflare result, so a peer cannot claim DKIM results it did not earn.
- Mail from a client in `ALIASZERO_LINE_CLIENTS` goes in unchanged, as mail from the Worker does.

## Two servers side by side

`test/linelab` runs two real `aliaszero` servers in two Linux network namespaces, A for `example.net` and B for `example.org`, joined by a link that can drop and delay packets. Each namespace has made-up DNS with the SRV records and an SMTP stand-in that records the TLS version and key exchange of each message it gets. All domains are made up.

The kernel in this cloud environment has no `netem`, so the link is a small user-space program between two TUN devices (`test/linelab/wire.go`). It drops each packet at random with the set chance, in each direction on its own, and holds each packet for the set one-way delay, in order. That is the same loss and delay model `tc netem` gives with `loss` and `delay` and no jitter. It is a stand-in for `netem`, not `netem` itself.

### Delivery between the two servers

A customer message to `support@example.net` on A, whose inbox is `desk@example.org` on B, went over Line and reached B's SMTP stand-in. A message to `help@example.org` on B went the other way. Bodies arrived byte for byte for a plain message, an S/MIME message and a PGP/MIME message with trailing spaces and raw bytes. Every SMTP hand-off out of both servers used TLS 1.3 with X25519MLKEM768.

### Every fallback trigger

`test/linelab/triggers.sh` runs each case against the two servers.

| Case | Expected | Result | Time |
|---|---|---|---|
| Baseline | over Line | over Line | 88 ms |
| UDP blocked while a connection was open | held, temporary error | held, temporary error after the 60 s idle close | 60 s |
| No route to the peer's address | fallback `udp_unreachable` | fallback `udp_unreachable` | 103 ms |
| Wrong pin for the peer | fallback `handshake_failed` | fallback `handshake_failed` | 96 ms |
| DNS server down | fallback `dns_error` | fallback `dns_error` | 78 ms |
| Peer publishes no SRV record | SMTP, counted as no Line record | as expected | 89 ms |
| `ALIASZERO_LINE=require`, UDP blocked | held, temporary error | held, temporary error | 3.1 s |
| UDP blocked, new connection | fallback `udp_timeout` | fallback `udp_timeout` | 3.1 s |
| Next message | fallback `udp_cooldown` | fallback `udp_cooldown` | 70 ms |
| UDP open again, inside the cooldown | fallback `udp_cooldown` | fallback `udp_cooldown` | 81 ms |

Every fallback reached the SMTP stand-in over TLS 1.3 with X25519MLKEM768. `pq_not_met` cannot happen between two real AliasZero servers, because every Line build offers the hybrid first. It is tested in `internal/line` against a stand-in peer that offers only X25519, from both sides.

### Line against one TCP connection

`test/linelab/sweep.sh` and `sweep2.sh` send the same messages two ways from namespace A to a test receiver in namespace B: over Line, and as the same frames one after another on one TLS 1.3 TCP connection, both with X25519MLKEM768. The kernel here uses BBR for TCP by default, while most servers use CUBIC, so the TCP baseline was run with both. Each point is 1,000 messages of 16 KiB unless the table says otherwise. Delivery time runs from handing the message over to getting the receiver's answer. The raw numbers are in `docs/images/line/summary.csv`.

**The paper's second attack: four large messages ahead of a small one.** Four 1 MiB messages, then one 16 KiB message, on a 20 Mbit/s link with 10 ms one-way delay, 50 rounds.

| Loss | Line median / p99 | TCP CUBIC median / p99 | TCP BBR median / p99 |
|---|---|---|---|
| 0% | 37 ms / 42 ms | 1,765 ms / 1,793 ms | 1,764 ms / 1,983 ms |
| 2% | 63 ms / 165 ms | 9,810 ms / 11,685 ms | 1,779 ms / 2,056 ms |

On TCP the small message waits for all 4 MiB ahead of it, about 1.8 s at 20 Mbit/s. That is close to the 1.8 s the paper measured for a control command behind four heavy requests on one connection, though the paper's setup was different (HTTP/1.1 to a solar inverter). On Line it goes first.

**Like the paper's third attack, which the paper describes but does not test: a slow message ahead of a small one.** The receiver takes 3 s to answer one message. A small message sent right after it, 30 rounds, no loss.

| | Line | TCP CUBIC | TCP BBR |
|---|---|---|---|
| Median / p99 | 23 ms / 24 ms | 3,039 ms / 3,040 ms | 3,025 ms / 3,028 ms |

**The paper's first attack: packet loss.** Messages arrive every 100 ms whatever happens to earlier ones, as mail does. Random loss each way, 10 ms one-way delay.

![Median and p99 delivery time per loss level](images/line/loss.png)

| Loss | Line median / p99 | TCP CUBIC median / p99 | TCP BBR median / p99 |
|---|---|---|---|
| 0% | 23 / 24 ms | 21 / 23 ms | 28 / 30 ms |
| 2% | 43 / 94 ms | 43 / 208 ms | 47 / 200 ms |
| 4% | 44 / 117 ms | 64 / 484 ms | 48 / 188 ms |
| 6% | 64 / 162 ms | 134 / 898 ms | 56 / 313 ms |
| 8% | 66 / 263 ms | 2,851 / 4,783 ms | 61 / 932 ms |
| 10% | 91 / 390 ms | 25,110 / 42,723 ms | 69 / 493 ms |

Line has the lowest p99 at every loss level from 2%. Its median is about the same as TCP at 2% and a little above TCP BBR from 6%. TCP CUBIC has a higher median from 4%, and from 8% it can no longer keep up with one message every 100 ms, so messages queue.

The same messages at 2% loss with the one-way delay set from 0 to 25 ms, against TCP CUBIC:

![Median and p99 delivery time per one-way delay](images/line/delay.png)

| One-way delay | Line median / p99 | TCP CUBIC median / p99 |
|---|---|---|
| 0 ms | 1 / 30 ms | 1 / 107 ms |
| 5 ms | 22 / 63 ms | 22 / 154 ms |
| 10 ms | 43 / 94 ms | 43 / 208 ms |
| 15 ms | 63 / 124 ms | 62 / 306 ms |
| 20 ms | 83 / 183 ms | 83 / 337 ms |
| 25 ms | 103 / 205 ms | 104 / 759 ms |

**Sending as fast as possible.** With 8 messages always in flight instead of a steady flow, the test mostly measures congestion control. Line (quic-go's congestion control) was slower than TCP BBR at every loss level from 2% and faster than TCP CUBIC at every loss level from 2% (10 ms delay). With no delay at all, TCP CUBIC was faster. At 2% loss, 10 ms delay: Line 155 / 312 ms, TCP CUBIC 233 / 572 ms, TCP BBR 43 / 86 ms (median / p99, 2,000 messages because this point is in both the loss and the delay runs). Mail between two servers rarely keeps a link full, so the steady test is the one that matches use. The full numbers are in `summary.csv`.

### Limits of these numbers

- One machine, one run per point, with the user-space link in place of `netem`. Loss is random, not aimed at chosen packets.
- Line uses quic-go's congestion control and the TCP baseline uses the Linux kernel's. Part of any difference comes from that.
- The receiver in the sweep is a test program that answers at once. The two-server runs above use the real relay.

## Not built

- The HTTP/2 over TCP baseline in the research plan. The fallback here is SMTP, and the TCP baseline above uses the same Line frames on one TLS connection.
- Packet loss aimed at chosen packets, as in the paper's first test. The lab drops packets at random.
- A test against real mail providers or real DNS. Everything above ran in the lab with made-up domains.

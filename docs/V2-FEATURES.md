# AliasZero version 2 feature register

This file lists every feature asked for in version 2, where each one stands, and the proof for that status. The user guide ([V2-GUIDE.md](V2-GUIDE.md)) says how each feature works. This file says what proves it, and it wins where the two differ.

Version 2 first shipped as 2.0 (tag `v2.0`). The current release is 2.2.2 (tag `v2.2.2`), and every row below is on `main`. The commits named in the last column are where each feature was built.

## Status words

| Status | What it means |
|---|---|
| Tested live | Real mail or a real connection went through a running server and the result was checked. |
| In progress | Code exists on its own branch and is not in `zero_v2` yet. No row is in this state today. |
| Tested in CI only | The code is in and its automated tests pass. No real mail has been through it yet. |
| Untested | The code is in, but no test covers the claim in this row. |
| Planned | Designed or asked for, and not built. |
| Dropped | No longer a goal. Any code that exists stays off by default. |

## At a glance

| # | Feature | Status | Where |
|---|---|---|---|
| 1 | Subject start | Tested live (from Outlook.com and Proton Mail, Dec 17, 2026) | `zero_v2` 3933268 |
| 2 | Several support-style addresses per user | Tested live (two support addresses, Dec 17, 2026) | `zero_v2` b814672 |
| 3 | Each address lands in its own mailbox, and replies go out as that address | Tested live (return path, Dec 13, 2026) | `main` (PR 29), merged into `zero_v2` |
| 4 | Pass-through of mail the sender encrypted | Inbound on by default, tested live with an Outlook Encrypt mail on Dec 13, 2026. Outbound off unless the owner opts in, tested in CI only. | `zero_v2` 60c72fd |
| 5 | Post-quantum TLS that a man in the middle can't read | Own delivery on port 25 (STARTTLS required, MTA-STS and DANE checks, hybrid ML-KEM offered, queued instead of sent in clear): tested in CI only. MTA-STS and TLS-RPT for your own domain: tested live in testing mode. Other hops: out of AliasZero's hands or planned. | `zero_v2` 60c72fd, 9150717 and later |
| 6 | PGP forwarding | Dropped | `zero_v2` (off by default) |
| 7 | Relay key and its rotation | Dropped with PGP. Code tested in CI only and off by default. | `zero_v2` 994374c and later |
| 8 | Post-quantum protection for stored data and backups | Tested in CI only | `zero_v2` 48ae515 to 0870176 |
| 9 | Works with any site backend | Go, Python and Django, TypeScript and Node, PHP and Laravel, WordPress and Ruby: tested in CI only. Shopify and other hosted shops by mail route, live test owed. | `zero_v2`, merged from `feat/v2-backend-compat` at fc508f7 |
| 10 | AliasZero Line over QUIC | Built, on by default since 2.1.0 (`prefer`, used only for domains that publish AliasZero records). Tested in CI and with two servers in a cloud lab. Not tested live. | `zero_v2`, merged from `feat/v2-line` |
| 11 | Tribute README | Written | `zero_v2`, merged from `docs/v2-docs` |
| 12 | Gaps against paid mail services | Gap 2 (bounces and spam complaints): reworked for own delivery, refusals come back at send time, later bounces as bounce mail. Gap 1 (spam scoring with rspamd): tested in CI and against a local rspamd 3.8.1. Gap 3 (DMARC label, hold or reject): tested in CI only. Gap 5 (counts and failed sends): tested in CI only. Gap 8 (a forward goes out once): reworked, a temporary failure now waits in AliasZero's own queue, so the inbound side never sends it twice. Gap 7 (list headers): tested in CI only. Gap 9 (MIME edge cases): tested in CI only. Gap 10 (pause, disable and block): tested in CI only. Gap 6 (replies to everyone on the conversation): tested in CI only. Gap 4 (many domains on one install, also added without a restart): tested in CI only. | `zero_v2` 9c58754, 47ccf42, 1684497, a03abfa, [V2-PRO-GAP.md](V2-PRO-GAP.md) |
| 13 | Internal encryption: sealed mail between AliasZero owners (A, trusted keys through DNS, and B, the sealed envelope) | Built. Tested in CI only. Not tested live between two real domains. On by default since 2.1.0. | `zero_v2`, merged from `feat/v2-owner-pipe` |

## 1. Subject start

What it does: the owner writes a new mail to the support-style address itself (for example `support@example.com`) and puts the person's address at the front of the Subject, like `jane@example.org: About your order`. AliasZero sends it to Jane from `support@example.com`. Nothing has to be saved in an address book first.

Checks in the code (`internal/relay/subjectstart.go`): the sender must be an owner, the owner's mailbox must answer for that address, DKIM must cover the Subject, the person can't be the relay's own domain or an owner, the person can't also be in To or Cc, a replayed copy goes out once, and a mail whose To the signature does not cover (Outlook) gets a confirm mail first. Mail that fails the owner checks is forwarded like a stranger's.

Evidence: 14 tests in `internal/relay/subjectstart_test.go`, among them `TestASpoofedOwnerSubjectStartIsOnlyForwarded`, `TestASubjectChangedOnACapturedCopyIsRefused`, `TestAReplayedSubjectStartGoesOutOnce` and `TestProtonSubjectStartGoesOutAsSupport`. `TestSubjectStartMatchesTheOtherClients` in `clients/go` checks the clients build the same Subject. `go test ./...` passed on 3933268 on Dec 13, 2026.

Tested live on Dec 17, 2026: a Subject start sent from Outlook.com reached a Gmail mailbox from the support address, with the prefix removed and no owner address in it.

Tested live on Dec 17, 2026 on the rebuilt 2.0: a Subject start sent from Proton Mail, which Proton encrypted to the relay key, was opened and went out with no bounce.

Not yet done: a live send from Apple Mail.

## 2. Several support-style addresses per user

What it does: one server answers for as many addresses as the owner wants (`support@`, `founder@`, `billing@` and so on). The installer takes `--alias` and `--inbox` more than once, and a start address can pick which address the mail comes from.

Evidence: commit b814672. `TestAStartCanPickWhichSupportAddressItComesFrom` and the other tests in `internal/relay/inbox_test.go` pass.

Tested live on Dec 17, 2026 with two support addresses, each with its own mailbox. Not yet done: a live run with more than two addresses.

## 3. Each address lands in its own mailbox

What it does: `ALIASZERO_ALIAS_INBOXES` sends mail for one address to one mailbox and mail for another address to a different one. A reply from that mailbox goes out as its own address and can't answer as the other one. Without the setting, every address shares one inbox, as in 1.x.

Live test, Dec 13, 2026 (the return path): one address delivered to a Proton mailbox and another to an Outlook mailbox. A reply from Outlook reached a Gmail mailbox from its own alias, with no Outlook address anywhere in it. The server log shows the Proton reply went out as the other alias, and the iCloud mailbox that got it confirmed that. New mail from iCloud to the support address also reached Proton, and nothing bounced.

CI evidence: PR 29 on `main` (07a4b9c), merged into `zero_v2` at 15be133. Tests: `TestFounderMailLandsInItsOwnInboxAndSupportMailInTheShared`, `TestAnOutlookReplyGoesOutAsFounderAndNeverNamesTheOwner`, `TestOneInboxCannotAnswerAsTheOther`, `TestMailToOneAddressDoesNotContinueTheOthersConversation`, plus three tests in `internal/config/inbox_test.go`.

## 4. Pass-through of mail the sender encrypted

Decision: inbound pass-through is on by default. Outbound pass-through stays off unless the owner opts in, because the owner's personal address must never show and an encrypted reply can reveal it.

- Inbound, on by default: mail a customer encrypts reaches the owner untouched. No setting is needed. Tests cover PGP/MIME, S/MIME (enveloped, opaque signed and detached signed), Outlook's Encrypt (`message.rpmsg`) and Proton's password-protected notices: `TestEncryptedCustomerMailIsForwardedUnchanged`, `TestCustomerEncryptionFromOtherProvidersIsForwardedUnchanged`.
- Outbound, off by default: an owner's encrypted reply that the relay can't open is refused, because AliasZero can't remove the owner's own address from inside it and the encryption can name the owner's key. The bounce tells the owner to send it without encryption. An owner who accepts that risk can opt in with `ALIASZERO_ENCRYPTED_REPLIES=pass`, and the reply then goes out unchanged. Test: `TestEncryptedRepliesPassThroughUnchanged`.
- A reply locked with Outlook's Encrypt or Do Not Forward is refused, and the bounce gives the reason. Test: `TestAnOwnerReplyLockedByOutlookEncryptIsRefusedWithAReason`.

Tested live, inbound, Dec 13, 2026: a mail locked with Outlook's Encrypt (`message_v4.rpmsg`) was sent to a support address on a version 2 server. It reached the owner's inbox with a reply address, the encrypted part intact and no bounce, and the owner opened it. AliasZero did not decrypt it. It passed the encrypted part on untouched.

Not yet done: a live test with PGP/MIME or S/MIME mail, and a live owner reply with `ALIASZERO_ENCRYPTED_REPLIES=pass`. The iCloud mail sent on Dec 13 was not encrypted by its sender (the lock Proton shows means Proton encrypted it after it arrived), so it doesn't count.

## 5. Post-quantum TLS on every hop

Goal: every hop the mail travels is encrypted so a man in the middle can't read it, with NIST post-quantum key exchange (ML-KEM) and ML-DSA wherever something is signed.

Where it stands, hop by hop:

| Hop | What AliasZero does | Status |
|---|---|---|
| Sender's mail server to the domain's inbound mail service | `aliaszero mta-sts` prints the `_mta-sts` and `_smtp._tls` records, the policy file and the settings for a free Worker (`workers/mta-sts`) that serves it, in testing mode unless you pass `--mode enforce`. `aliaszero doctor` fetches the policy, checks it names every MX (a failure in enforce mode) and shows where TLS reports go. The key exchange itself is the two mail services' choice. | Tested in CI (`internal/mtasts`, `cmd/aliaszero/mtasts_test.go`, the Worker's node tests). Checked live on one domain in testing mode, Dec 13, 2026. |
| Inbound mail service (Worker) to the relay | The relay listens on plain HTTP and expects TLS in front of it. Each post carries an HMAC-SHA256 signature (5 minute window, each signature used once), so a changed or replayed post is refused. Whether that TLS is post-quantum depends on what the operator puts in front. | Planned |
| Relay to the person's mail server, port 25 | AliasZero delivers itself, through an exit server over WireGuard or SOCKS5 where the host blocks port 25. STARTTLS is required with TLS 1.2 or later. The certificate is checked: valid for the MX name by default, matched to MTA-STS where published, and to DANE TLSA where published and `ALIASZERO_DANE_RESOLVER` is set. The hybrid groups X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 are offered first. A failed check leaves the mail in the queue, tried again on the usual mail server timing, never sent in clear. | Tested in CI only (`internal/directsend`, `internal/outqueue`) |

ML-DSA: Go 1.27.5's TLS code lists no ML-DSA signature scheme, so no TLS hop uses ML-DSA today. AliasZero uses ML-DSA-87 only to sign backups (section 8).

Not yet done: a live MTA-STS policy in enforce mode on a test domain, with TLS reports read back, and post-quantum TLS checks for the Worker to relay hop. [ENCRYPTION.md](ENCRYPTION.md) has the full hop table and the setup steps.

## 6. PGP forwarding

Status: dropped from the version 2 goals. Encrypting each hop (section 5) is the plan instead.

The code stays in and is off by default (`ALIASZERO_PGP=off`). With it on, forwards are encrypted to the key of their own mailbox (`ALIASZERO_PGP_INBOX_KEYS`). Tests: `TestForwardsAreEncryptedToTheOwnerKey`, `TestForwardsAreEncryptedToTheKeyOfTheirOwnMailbox`. The user guide will drop it when it is rewritten.

## 7. Relay key and its rotation

Status: dropped along with PGP forwarding (section 6), unless PGP comes back. The code stays in and is off by default.

What it does when turned on: with `ALIASZERO_PGP_RELAY_KEY=on` (which needs `ALIASZERO_PGP=on`), the relay keeps its own OpenPGP key: an Ed25519 primary key with X25519 subkeys, published through Web Key Directory for the support and reply addresses. A subkey lives `ALIASZERO_PGP_ROTATE_DAYS` (default 10, from 2 to 365). A new one is made at half-life, and the old secret is deleted one lifetime after it expires. An owner can encrypt a reply to this key, and the relay opens it, cleans it and sends it on.

Evidence: commits 994374c, 48d1a6c, 7a067ed. Tests: `TestRelayKeyRotatesAndForgets`, `TestReplyEncryptedToTheRelayIsOpenedAndCleaned`, `TestReplyIsEncryptedAndSignedForAKnownCustomerKey`, `TestEncryptedReplyTheRelayCantOpenIsRefusedByDefault`.

The user guide marks the relay key and PGP forwarding as dropped in 2.0. Both stay off by default.

## 8. Post-quantum protection for stored data and backups

What it does:

- Values stored in the database are sealed with AES-256-GCM under a key ring with key ids. `key rotate` re-seals with a new key and drops the old one.
- The key lives away from the database, in an encrypted systemd credential (TPM2 when the machine has one).
- The offline recovery copy of the key and every backup (`.azbackup`) are sealed with ML-KEM-1024 plus P-384, and each backup is signed with ML-DSA-87 (`.sig`). Backups run every 24 hours by default and the last 7 are kept.

ML-KEM protects the backups and the recovery copy. It does not seal the live database, which uses AES-256-GCM.

Evidence: commits 48ae515 to 0870176. Tests: `TestAnEnvelopeOpensOnlyWithTheOfflineKey`, `TestAChangedEnvelopeIsRefused`, `TestRotationReSealsWithTheNewKeyAndDropsTheOld`, `TestABackupRestoresToAWorkingDatabase`, `TestABackupNeedsTheOfflineKey`, `TestBackupRecoverAndRestoreDrill`. The built binary's `key recovery-new --out` wrote the key and its `.pub` file on Dec 13, 2026.

Not yet done: a backup and restore on a real server.

## 9. Works with any site backend

| Backend | How it plugs in | Status |
|---|---|---|
| Go | `clients/go`, with a ready contact-form handler | Tested in CI only (`go test` passed Dec 13, 2026) |
| Python and Django | `clients/python`, with a Django app, form and view | Tested in CI only (`examples/django_site`) |
| TypeScript, Node and Express | `clients/js` | Tested in CI only (`examples/node`) |
| React | Front end that posts to one of the backends above | Example only (`examples/react-astryx`) |
| PHP and Laravel | PHP client, plain PHP endpoint and Laravel controller | Tested in CI only (`clients/php`) |
| WordPress | Plugin with its own form, and a Contact Form 7 switch | Tested in CI only (`integrations/wordpress`) |
| Ruby and Rails | Ruby client with a Rack app | Tested in CI only (`clients/ruby`) |
| Shopify and other hosted shops | Mail route: the shop's contact mail goes to the support address. No code. | Live test with a real store still owed |

A site's own form mailer often writes From the support domain with the visitor in Reply-To. 1.x dropped that mail as a loop. The fix that forwards it is in `zero_v2` (36e7a48, then fe5c59e, which forwards such mail only when it is authenticated for the site's domain). The 11 recorded site form and spoof mails in `testdata/platforms` are replayed through a dev server by `scripts/platform_replay.py` on every CI run. Tested in CI only.

[V2-BACKEND-COMPAT.md](V2-BACKEND-COMPAT.md) puts websites in eight groups by how AliasZero plugs in.

## 10. AliasZero Line over QUIC

What it is: a secure line between AliasZero servers that gives each message its own QUIC stream, so one lost packet holds up only its own message. It answers the head-of-line blocking attack in Dr. Hee-Yong Kwon's paper, which the version 2 README honours.

Status: built, and since 2.1.0 on by default in `prefer` mode, used only for domains that publish AliasZero records. `ALIASZERO_LINE=off` turns it off. Tested in CI and with two real AliasZero servers side by side in a cloud lab. Not tested live. Full details, settings and numbers are in [V2-LINE.md](V2-LINE.md).

- Each message gets its own QUIC stream. TLS 1.3 with the X25519MLKEM768 hybrid is required unless `ALIASZERO_LINE_PQ=prefer`.
- Peers are listed with the pin of their key. A peer publishes an SRV record `_aliaszero-line._udp.<domain>`.
- Fallback to SMTP happens only for a named reason (UDP timeout or unreachable, handshake failure, no post-quantum key exchange, DNS error), is counted per peer and shows in `aliaszero line status` and `aliaszero doctor`. With `ALIASZERO_LINE=require` it never falls back. With `prefer` it falls back only to peers whose domain has MTA-STS in enforce mode or DANE (`ALIASZERO_LINE_FALLBACK=protected`, the default).
- Two servers in the lab: plain, S/MIME and PGP bodies arrived byte for byte, and every fallback case behaved as designed.
- The paper's second test (four 1 MiB messages ahead of a small one, 20 Mbit/s): the small one took 37 ms on Line and about 1.76 s on one TCP connection. At 2% packet loss it took 63 ms on Line, 9.8 s on TCP CUBIC and 1.8 s on TCP BBR, each against one TCP connection. The third test (a slow message ahead): 23 ms against about 3.0 s.
- Random loss with a steady flow of messages: Line had the lowest p99 at every loss level from 2% to 10%, for example 94 ms against 208 ms (TCP CUBIC) and 200 ms (TCP BBR) at 2%.

## 11. Tribute README

The README opens with the tribute to Dr. Hee-Yong Kwon, in the approved words, followed by the paper's citation. A short paragraph under it says AliasZero Line is on by default since 2.1.0, with its lab numbers. The citation's DOI and author list still need a check against the published paper.

## 12. Gaps against paid mail services

[V2-PRO-GAP.md](V2-PRO-GAP.md) lists what paid forwarding services offer that AliasZero doesn't yet. Each gap that is built and tested on `zero_v2` gets an entry below, with the tests that cover it. Gaps still open stay in the gap list.

### Bounces and spam complaints (gap 2)

Reworked for own delivery in 2.0. The old provider event path (`POST /events` with `ALIASZERO_EVENTS_SECRET`) is gone, since a mail that fails now goes back to the Worker (relay) or waits in the queue (direct). `ALIASZERO_EVENTS_SECRET` stays retired and turns nothing on. 2.2.2 brings back an opt-in event path for sending services, `POST /events/{service}` with `ALIASZERO_EVENTS_SERVICE`, for Resend, Postmark, Mailgun and SendGrid (see Delivery events in `docs-src/http-api.md`).

- A 5xx refusal from the receiving server comes back at send time. It is not retried, and the owner's mail app gets the reason back, without the address.
- A temporary failure waits in the queue (see the sending section of `docs-src/sending.md`).
- A bounce that arrives later, after the receiving server first took the mail, reaches you with own server or exit server. There each reply leaves with a bounce address for its conversation and recipient, and AliasZero passes the report on to you with the report attached. A report that comes to the support address instead and quotes your reply's Message-ID is passed on the same way. When reports to a recipient's own bounce address say the mail to that address failed for good at least a day apart, later replies to it are held back until `aliaszero unsuppress ADDRESS`. A single report, or one that came to the support address, only reaches you. With a sending service, the service sends from its own bounce address, so late bounces go to the service and are handled there, and reach AliasZero through the service's delivery events when they are on. Amazon SES is different: it mails the report back, and AliasZero passes it on to you in the same way.
- `aliaszero suppressed` and `aliaszero unsuppress ADDRESS` still list and clear addresses AliasZero stopped.

Tests: `internal/outqueue` (a 5xx is returned at once, a 4xx is queued), `internal/store/suppress_test.go`.

Not yet done: a live bounce from a real receiving server.

### Spam scoring with rspamd (gap 1)

Off by default. `ALIASZERO_SPAM_URL` turns it on. Free and self-hosted, no outside service.

- Each customer mail goes to rspamd's `POST /checkv2` with `From` (envelope sender) and `Rcpt` (support address) headers, before it is forwarded. One check has a 10 second limit and a 1 MiB answer limit.
- `add header`, `rewrite subject`, `soft reject` and `reject` count as spam. The forward gets `X-Spam: Yes`, `X-AliasZero-Spam` with the score, the required score, the action and up to 5 rules that added most, and `[Spam]` before the Subject once. Rule names are kept to letters, digits and `_`, so the scanner can't add text to a header.
- `ALIASZERO_SPAM_ACTION=reject` refuses mail rspamd says to reject, and the sender gets a bounce. Everything milder is labelled. The default, `label`, refuses nothing.
- An answer with `is_skipped` and an action, such as GTUBE or another pre-filter, keeps that action.
- The relay never knows the sending host's name from reverse DNS, so it sends `Settings: {"groups_disabled":["hfilter","spamhaus"]}`, or only `hfilter` while `ALIASZERO_SPAM_SPAMHAUS` is on, which is the default since 2.1.0. Without `hfilter` off, every mail got 2.5 points for an unknown host.
- `ALIASZERO_SPAM_SENDER_IP=on` (off by default) sends rspamd the sending server's IP address and HELO name as the `IP` and `Helo` headers. They come from the first `Received` field only, and only when its `by` host is `mx.cloudflare.net` or a name under it, its address is in brackets, and the address is public. Cloudflare's Worker API has no sender IP, and Cloudflare doesn't document this line, so it is opt-in.
- `ALIASZERO_SPAM_SPAMHAUS` (on by default since 2.1.0) lets rspamd's `spamhaus` group run. Spamhaus's free public lists are for non-commercial, low-volume use through your own resolver, so set it to `off` if your use doesn't fit. When rspamd answers with a Spamhaus `BLOCKED` symbol, the relay logs one warning and counts `spam-list-refused`.
- A failed, slow or bad answer forwards the mail unlabelled and counts `spam-check-failed`. Labelled and refused mail is counted too.
- Owner replies are not scored.
- `ALIASZERO_SPAM_URL` takes plain `http` only to `localhost`, `127.0.0.1` or `::1`, and no user name, query or fragment.

Tests: `internal/spam/rspamd_test.go` (a fake rspamd over HTTP: verdict, top rules, skipped mail with and without an action, bad and missing answers, an unreachable scanner, address checks), `internal/relay/spam_test.go`, `internal/relay/senderip_test.go` (a look-alike host, a forged lower line, private and loopback addresses), `internal/spam/senderip_test.go`, `internal/spam/spamhaus_test.go`, `internal/config` (`ALIASZERO_SPAM_URL`, `ALIASZERO_SPAM_ACTION`), `cmd/aliaszero/spam_test.go`.

Local check, Dec 13, 2026: rspamd 3.8.1 from Ubuntu's packages on the build machine. The GTUBE test mail came back `reject` with score 15. A plain question came back `no action` with score -0.1. Before the two fixes in 47ccf42, GTUBE read as clean and the plain question scored 3.9.

Local check, Dec 16, 2026: the same rspamd with a logging DNS server and no `IP` header sent. Stock rspamd asked `zen.spamhaus.org` about the address in the mail's `Received` line and `dbl.spamhaus.org` about domains in it. With the `spamhaus` group off it asked Spamhaus nothing. Answering `127.255.255.254`, the code Spamhaus gives a public resolver, made rspamd add `RBL_SPAMHAUS_BLOCKED_OPENRESOLVER` and `DBL_BLOCKED_OPENRESOLVER` with no score.

Not yet done: a run with real customer mail, and a check of the `Received` line on a real mail through Cloudflare, so `ALIASZERO_SPAM_SENDER_IP` stays off by default. There is no hold folder on the server.

### Mail that fails DMARC (gap 3)

Off by default. `ALIASZERO_DMARC_ACTION=label` keeps today's behaviour.

- The result is read from the topmost Authentication-Results header, and only when Cloudflare's `mx.cloudflare.net` added it, as the `Unverified:` label already did. Only a plain `fail` is held or refused. `none`, `temperror`, `permerror` and a missing header are labelled or left alone as before.
- `hold` keeps the whole mail sealed in the database, with the envelope sender and the From address, and answers the Worker so it doesn't retry. The owner gets a note from the support address, marked `Auto-Submitted: auto-generated`, with the claimed sender, the held mail's id and the commands. The note doesn't carry the mail's text. At most 20 notes in 24 hours. Held mail is still counted past that.
- A retry of the same mail, known by its Message-ID or its hash, is held once.
- `aliaszero held` lists held mail, with the sender masked. `aliaszero release ID` marks it, and the running service forwards it within a minute through the normal path, still marked `Unverified:`, with the usual limits and spam check. An outage keeps it for the next pass. `aliaszero drop ID` deletes it. Held mail is deleted after 30 days.
- `reject` refuses the mail, so the sender gets a bounce.
- `aliaszero key rotate` re-seals held mail.

Tests: `internal/relay/dmarc_test.go` (label default, reject only on `fail`, another server's header, hold and note, retry, release, outage, drop, the note cap), `internal/store/quarantine_test.go` (sealed on disk, held once, release list, prune), the reseal tests in `internal/store/keys_test.go`, `internal/config` (`ALIASZERO_DMARC_ACTION`), `cmd/aliaszero/held_test.go`.

Not yet done: a live mail that fails DMARC through Cloudflare.

### Counts and failed sends (gap 5)

- `aliaszero failures` lists the last 50 sends the mail provider did not take, newest first: forwards, owner replies, starts and notes to the owner. Each shows the time, the kind, the address masked and the provider's answer with addresses masked. A send that never reached the provider says `not sent:` and the error. Rows are sealed and kept 30 days. `aliaszero key rotate` re-seals them.
- `GET /metrics` serves the Prometheus text format when `ALIASZERO_METRICS_TOKEN` is set, and only to `Authorization: Bearer` with that token. Without it the route doesn't exist. It shows `aliaszero_events_last_24h` by kind, `aliaszero_held_mail`, `aliaszero_stopped_addresses` by reason and `aliaszero_up`. The main kinds show at zero from the start. Counts only, no address, subject or per-customer key.
- Held mail is listed by `aliaszero held` (gap 3).

Tests: `internal/relay/metrics_test.go` (a refused forward and an unreachable provider listed with the address masked, metrics carry counts and no address), `internal/server/metrics_test.go` (token required, wrong scheme and wrong token refused, store error hidden, off without a token), `internal/store/metrics_test.go` (sealed on disk, newest first, limit, prune, counts by kind), the reseal tests in `internal/store/keys_test.go`, `internal/config` (`ALIASZERO_METRICS_TOKEN`), `cmd/aliaszero/held_test.go`.

Not yet done: DMARC aggregate reports (`rua`). Reading them needs a report address added to the domain's DMARC record, which is the owner's DNS change. A live scrape by Prometheus.

### A forward goes out once (gap 8)

Reworked in 2.0. The idempotency key of the 1.x relay (`ALIASZERO_SMTP_IDEMPOTENCY`) is gone.

- A temporary failure no longer goes back to the inbound side as "try again later". The mail is sealed into AliasZero's own queue and the send counts as done, so the inbound side never hands the same mail over twice.
- The queue tries each mail once at a time, in order, and removes it as soon as one MX host accepts it.

Tests: `internal/outqueue` (`TestATemporaryFailureIsQueuedAndAPermanentOneIsNot`, `TestRetriesThenGivesUpAfterFourDaysButKeepsOwnerMail`), `internal/store/outqueue_test.go`.

Not yet done: a live run where a receiving server takes the mail but the answer is lost, which could still deliver it twice, as with any mail server.

### Newsletters keep their unsubscribe button (gap 7)

- A forward keeps `List-Id`, `List-Unsubscribe` and `List-Unsubscribe-Post` only when a valid DKIM signature aligned with the From domain lists the header in `h=` and the header appears once. A second copy added in transit, which DKIM would leave unsigned, drops it. The check runs only for mail that has one of these headers, so other mail costs no DNS query.
- `List-Unsubscribe` keeps only `<https:...>` links up to 900 characters. A `mailto` link is dropped, because the owner's mail app would send it from the owner's own address. `List-Unsubscribe-Post: List-Unsubscribe=One-Click` is kept only with such a link.

Tests: `internal/relay/listheaders_test.go` (signed headers kept and mailto dropped, unsigned headers dropped, an added second link dropped, an unaligned signature, the link filter).

Not yet done: a live newsletter through Cloudflare and a check of the unsubscribe button in Gmail and Outlook. Gmail shows the button only for senders it trusts, which also depends on how the provider signs the forward.

### Mail that fits every SMTP server (gap 9)

- `internal/mimefix` runs on every message just before DATA. A leaf part with a line over 998 characters, or with a byte above 127 when the server did not offer 8BITMIME, is decoded and written again as quoted-printable (`text/*`) or base64 (anything else), wrapped at 76 characters. Its `Content-Transfer-Encoding` is replaced, folded lines included. Parts inside `message/rfc822` are fixed too and the outer part becomes `7bit`. Other parts, and the whole message when nothing breaks a rule, are sent byte for byte as before.
- `multipart/signed`, `multipart/encrypted` and S/MIME parts are never re-encoded, because that would break the signature. A preamble or epilogue that breaks a rule is dropped. Nesting is followed 20 levels deep. `MIME-Version: 1.0` is added at the top when a fix needs it.
- When the sender or the recipient address has non-ASCII letters and the server does not offer SMTPUTF8, the send stops before `MAIL FROM` with `553 5.6.7`, the reply RFC 6531 gives. The customer's bounce shows `553 5.6.7`, and `aliaszero failures` shows the full reason.

Tests: `internal/mimefix/mimefix_test.go` (8-bit text, an 8BITMIME server left alone, a 2,500 character line, a long base64 line, a mixed multipart with text, binary and ASCII parts, a signed message left alone, an attached message, a folded header), `internal/smtpout/mime_test.go` (a 7-bit and an 8BITMIME server over TLS, `BODY=8BITMIME`, the SMTPUTF8 refusal and `MAIL ... SMTPUTF8`).

Not yet done: raw UTF-8 in headers (RFC 6532) to a server without SMTPUTF8 is still sent as it is, since rewriting those headers is a larger change.

### Pause, disable and block (gap 10)

- `aliaszero pause`, `disable` and `enable` set the state of one support address from `ALIASZERO_ALIASES`, kept in a new `alias_state` table. `aliaszero addresses` lists every address with its state. A command for an address that is not configured is refused.
- A disabled address refuses customer mail with a 5xx answer once bounces and delivery reports are set aside, and the count `alias-disabled` goes up. A paused address keeps customer mail in the quarantine with the reason `paused` after the duplicate check, so a retried delivery is held once. No note goes to the owner. `aliaszero release` forwards it through the normal path, even while the address is still paused, and it is marked `Unverified:` only when DMARC failed. Replies and starts from the address are not affected.
- `aliaszero block` takes an address or `@domain`, stored sealed in a new `blocked` table and found by a blind index. Customer mail whose From, Reply-To or envelope sender matches the address or its exact domain is dropped without a bounce, before the loop check and the duplicate check. A released mail is not checked again. Each entry counts the mails it dropped, and `/metrics` shows `sender-blocked`, `alias-paused` and `alias-disabled`.

Tests: `internal/relay/controls_test.go` (a disabled address refuses and turns back on, a paused address holds once and a released mail goes out unmarked, blocks by address, domain, envelope sender and Reply-To, and no match on a similar domain), `internal/store/controls_test.go` (states, block input checks, exact-domain matching, counts, nothing readable on disk), `cmd/aliaszero/controls_test.go` (the commands, masked addresses in `blocks`), and the key rotation round trip in `internal/store/keys_test.go`.

Not yet done: a live test on a running server. A disabled address could also stop replies and starts from it, as Fastmail does for a disabled masked address. That was left out, since it would change what owners can send.

### Replies to everyone on the conversation (gap 6)

- `ALIASZERO_REPLY_CC=on` (off by default) keeps the other To and Cc addresses of a customer's mail in a new sealed `thread_cc` table, found by a blind index and deleted with the conversation. Only mail that passed DMARC adds addresses. Our own addresses, the owners, the customer and addresses already kept are left out, and a conversation keeps at most 19.
- Each forward names the others in `X-AliasZero-Cc`. The owner's reply goes to the customer in To and the others in Cc, as one SMTP transaction with one RCPT per address. The customer must be taken or the reply fails. Another address the provider refuses, or a non-ASCII address without SMTPUTF8, is logged as a failed reply and the rest go out. Stopped addresses are skipped. The owner's own Cc line is not used.
- A kept address can write on the same conversation as the customer can, and its new To and Cc addresses join up to the cap.

Tests: `internal/relay/cc_test.go` (off by default, the reply's To, Cc and recipients, no owner or own address, a Cc member continues the conversation, no DMARC or a forged Authentication-Results keeps nobody, a stranger can't join, the cap of 19, a stopped address skipped, one send with a refused Cc), `internal/store/cc_test.go` (cap, order, lookup, deleted on prune), `internal/smtpout/sendto_test.go` (one transaction over TLS, a refused and a non-ASCII Cc, a refused customer stops the send), the key rotation round trip in `internal/store/keys_test.go`, and the config check.

Not yet done: a live test with a real mail provider and real mail apps. Bcc can't be kept, since a customer's Bcc never reaches the relay.

### Many domains on one install (gap 4)

- `ALIASZERO_MORE_DOMAINS` (empty by default) adds domains to `ALIASZERO_DOMAIN`. Support addresses may be on any of them. Owners, `ALIASZERO_FORWARD_TO` and inbox owners may be on none, and a repeat of the main domain is refused.
- A conversation's reply address and the Message-IDs of its forwards and replies use the domain of its support address. A reply token is only taken at that domain. A start picks a support address on the domain it was sent to. Mail to a domain not on the list is refused.
- The Web Key Directory serves each domain, at the host asked for the direct method and at the named domain for the advanced one.
- `aliaszero doctor` checks MX, DMARC, MTA-STS and TLS reporting per domain, and its MTA-STS hints name `--domain`. It also checks the DKIM record of `ALIASZERO_DKIM_KEY` per domain, and warns about more than one SPF record on the domain (a permerror under RFC 7208 section 4.5), an SPF record that passes any server (`all` or `+all`), and a revoked DKIM key (empty `p=`). These are warnings only. Tests: `cmd/aliaszero/outgoing_test.go`.

Tests: `internal/relay/domains_test.go` (a forward and reply stay on the second domain, only listed domains take mail, a start goes out from the domain it was sent to), `internal/config/config_test.go` (the list, case and spaces, an alias off every domain, an owner or forward address on a second domain, a bad entry, a repeat), `internal/server/wkd_test.go` (both WKD methods per domain), and `cmd/aliaszero/cli_test.go` (doctor checks every domain).

- `aliaszero domains add|remove` and `aliaszero addresses add|remove [--owners]` keep extra domains and support addresses sealed in the database (new tables `domains`, `support_addresses` and `directory_rev`, all values sealed, covered by `key rotate`). Each change raises a revision number. The relay reads that number before each message, delivery event and released mail, and loads the directory again only when it changed, so a change is used from the next message without a restart. The settings file always wins. The command line applies the same checks as the settings file, and `pause`, `disable`, `enable`, `relay-key`, `doctor` and the Web Key Directory include the added entries.

Tests for the database directory: `internal/store/directory_test.go` (revision counting, repeats, changed mailboxes, a domain still in use, every value sealed), `internal/store/keys_test.go` (key rotate re-seals the new tables), `internal/relay/domains_test.go` (a domain and address added to a running relay take mail and replies, a changed mailbox takes the next mail, a removed address is refused at once, the settings file wins), `cmd/aliaszero/directory_test.go` (every command and check, and doctor checks an added domain) and `internal/server/wkd_test.go` (a domain added while running is served).

Not yet done: a live test with a second real domain.

## 13. Internal encryption: sealed mail between AliasZero owners

What it does: internal encryption is AliasZero's own encryption, in two parts, A (trusted keys through DNS) and B (the sealed envelope). External encryption, which a person adds themselves, is unchanged. With `ALIASZERO_PIPE=on`, mail to another AliasZero server that publishes a policy is sealed so only that server can open it, even when it goes through an SMTP relay. Servers find each other's Line keys without manual pins, through DANE or an HTTPS policy. `aliaszero pipe setup` makes the keys and prints the records to publish. Setup, limits and the three points still unverified are in [V2-OWNER-PIPE.md](V2-OWNER-PIPE.md).

How a server picks the path for each recipient domain: it checks the Line peers set by hand first, then looks for the domain's `_aliaszero` TXT record and policy. A domain with neither is not an AliasZero server, and its mail goes by the normal path exactly as in 2.0. A domain that also publishes `_aliaszero-line._udp` gets the mail over Line, checked against the Line key in its policy. Since 2.1 mail over Line is also sealed (part B) when the domain publishes a sealing key, so it is sealed on every path. When Line can't be used (no answer on UDP, a listener with another key, or the other server not taking this server's key), the mail goes by the normal path sealed to the domain's sealing key, and a domain that timed out is skipped for 5 minutes. With `ALIASZERO_LINE=require` it never falls back and waits to be tried again. A fallback with no trusted sealing key and no MTA-STS enforce or DANE also waits and never goes out in clear. Tests: `cmd/aliaszero/peer_test.go`.

Evidence: 9 tests in `internal/pipe/pipe_test.go`, among them `TestSealOpen` (a changed byte, another recipient, another domain and another key all fail to open), `TestResolver` (a blocked refetch keeps the kept policy until it runs out) and `TestSealerOpener` (a forged signer and an unsigned message without the receiving server's Authentication-Results are refused). 2 tests in `internal/line/discover_test.go` for published Line keys, 1 in `internal/server/pipe_test.go` for the policy file, 3 in `cmd/aliaszero/pipecmd_test.go` for setup and key renewal. `go test -race ./...` passed on Dec 16, 2026.

Not yet done: two real servers with real DNS and DNSSEC.

## Already on main (1.7), carried into version 2

- Outlook start confirm: a start from Outlook is held and the owner confirms it within 24 hours (`ALIASZERO_OUTLOOK_START`, `ALIASZERO_CONFIRM_DAILY_LIMIT`).
- Each Worker post is signed with HMAC-SHA256, and owner replies must carry DKIM that covers Date, Message-ID and To (Microsoft-signed mail is the one exception).

## How to update this file

Change a row only when there is new proof: a commit, a test name, or a dated live check. Put the proof in the feature's section. Use example.com addresses only.

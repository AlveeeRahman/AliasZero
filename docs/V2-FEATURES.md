# AliasZero version 2 feature register

This file lists every feature asked for in version 2, where each one stands, and the proof for that status. It is the record that the user guide ([V2-GUIDE.md](V2-GUIDE.md)) will be rewritten from once the live tests pass. Until then, treat the guide as a draft and this file as the source of truth.

Version 2 lives on the `zero_v2` branch. Nothing here is on `main` unless the row says so.

## Status words

| Status | What it means |
|---|---|
| Tested live | Real mail went through a running server and the result was checked. |
| Tested in CI only | The code is in and its automated tests pass. No real mail has been through it yet. |
| Untested | The code is in, but no test covers the claim in this row. |
| Planned | Designed or asked for, and not built. |
| Dropped | No longer a goal. Any code that exists stays off by default. |

## At a glance

| # | Feature | Status | Where |
|---|---|---|---|
| 1 | Subject start | Tested in CI only | `zero_v2` 3933268 |
| 2 | Several support-style addresses per user | Tested in CI only | `zero_v2` b814672 |
| 3 | Each address lands in its own mailbox (for example one in Outlook, one in Proton) | Tested in CI only | `main` (PR 29), merged into `zero_v2` |
| 4 | Pass-through of mail the sender encrypted (Outlook's encrypt button, Proton) | Inbound on by default, outbound off unless the owner opts in. Tested in CI only. Untested with Outlook and Proton. | `zero_v2` |
| 5 | Post-quantum TLS that a man in the middle can't read, on every hop | Relay to SMTP provider: tested in CI and checked against one provider. MTA-STS and TLS reporting tools: tested in CI only. Two hops are out of AliasZero's hands. | `zero_v2` 60c72fd, a3b51cd |
| 6 | PGP forwarding | Dropped | `zero_v2` (off by default) |
| 7 | Relay key and its rotation | Dropped with PGP. Code tested in CI only and off by default. | `zero_v2` 994374c and later |
| 8 | Post-quantum protection for stored data and backups | Tested in CI only | `zero_v2` 48ae515 to 0870176 |
| 9 | Works with any site backend (Shopify, WordPress, Django and others) | Tested in CI only for Go, Python and Django, TypeScript and Node. Planned for Shopify and WordPress. | `main` clients and examples |
| 10 | AliasZero Line over QUIC | Planned | `docs/v2-encryption-research` |
| 11 | Tribute README | Written, waiting on review | `docs/v2-docs` |

## 1. Subject start

What it does: the owner writes a new mail to the support-style address itself (for example `support@example.com`) and puts the person's address at the front of the Subject, like `jane@example.org: About your order`. AliasZero sends it to Jane from `support@example.com`. Nothing has to be saved in an address book first.

Checks in the code (`internal/relay/subjectstart.go`): the sender must be an owner, the owner's mailbox must answer for that address, DKIM must cover the Subject, the person can't be the relay's own domain or an owner, the person can't also be in To or Cc, a replayed copy goes out once, and an Outlook mailbox that answers for two addresses gets a confirm mail first.

Evidence: 14 tests in `internal/relay/subjectstart_test.go`, among them `TestASpoofedOwnerSubjectStartIsRefused`, `TestASubjectChangedOnACapturedCopyIsRefused`, `TestAReplayedSubjectStartGoesOutOnce` and `TestProtonSubjectStartGoesOutAsSupport`. `TestSubjectStartMatchesTheOtherClients` in `clients/go` checks the clients build the same Subject. `go test ./...` passed on 3933268 on Dec 13, 2026.

Not yet done: a live send from Outlook, Proton, Gmail and Apple Mail.

## 2. Several support-style addresses per user

What it does: one server answers for as many addresses as the owner wants (`support@`, `founder@`, `billing@` and so on). The installer takes `--alias` and `--inbox` more than once, and a start address can pick which address the mail comes from.

Evidence: commit b814672. `TestAStartCanPickWhichSupportAddressItComesFrom` and the other tests in `internal/relay/inbox_test.go` pass.

Not yet done: a live run with more than two addresses.

## 3. Each address lands in its own mailbox

What it does: `ALIASZERO_ALIAS_INBOXES` sends mail for one address to one mailbox and mail for another address to a different one. A reply from that mailbox goes out as its own address and can't answer as the other one. Without the setting, every address shares one inbox, as in 1.x.

Evidence: PR 29 on `main` (07a4b9c), merged into `zero_v2` at 15be133. Tests: `TestFounderMailLandsInItsOwnInboxAndSupportMailInTheShared`, `TestAnOutlookReplyGoesOutAsFounderAndNeverNamesTheOwner`, `TestOneInboxCannotAnswerAsTheOther`, `TestMailToOneAddressDoesNotContinueTheOthersConversation`, plus three tests in `internal/config/inbox_test.go`.

Not yet done: a recorded end-to-end live test with one address in Outlook and another in Proton.

## 4. Pass-through of mail the sender encrypted

Decision: inbound pass-through is on by default. Outbound pass-through stays off unless the owner opts in, because the owner's personal address must never show and an encrypted reply can reveal it.

- Inbound, on by default: mail a customer encrypts (S/MIME or PGP) reaches the owner untouched. No setting is needed. Test: `TestEncryptedCustomerMailIsForwardedUnchanged`, which runs with the default settings.
- Outbound, off by default: an owner's encrypted reply that the relay can't open is refused, because AliasZero can't remove the owner's own address from inside it and the encryption can name the owner's key. The bounce tells the owner to send it without encryption. An owner who accepts that risk can opt in with `ALIASZERO_ENCRYPTED_REPLIES=pass`, and the reply then goes out unchanged. Test: `TestEncryptedRepliesPassThroughUnchanged`.

Not yet done: no test uses real Outlook encrypted mail (Microsoft Purview Message Encryption) or real Proton encrypted mail. Those formats are untested.

## 5. Post-quantum TLS on every hop

Goal: every hop the mail travels is encrypted so a man in the middle can't read it, with NIST post-quantum key exchange (ML-KEM) and ML-DSA wherever something is signed.

Where it stands, hop by hop:

| Hop | What AliasZero controls | Status |
|---|---|---|
| Sender's mail server to the inbound mail service | MTA-STS and TLS reporting for the owner's domain. `aliaszero mta-sts` prints the two TXT records and the policy, `workers/mta-sts/` serves the policy from a free Worker, and `aliaszero doctor` fetches the policy the way a sender does and checks it names every MX host. The key exchange on this hop is chosen by the two mail services. | Tested in CI only (`internal/mtasts`, `cmd/aliaszero/mtasts_test.go`, `workers/mta-sts/worker.test.mjs`). Post-quantum: out of AliasZero's hands |
| Inbound mail service (Worker) to the relay | The relay listens on plain HTTP and expects TLS in front of it. Each post carries an HMAC-SHA256 signature (5 minute window, each signature used once), so a changed or replayed post is refused. Whether that TLS is post-quantum depends on what the operator puts in front. | Depends on the operator's setup |
| Relay to the outbound SMTP service | TLS is required and the certificate is checked. The connection offers X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 first, even when `GODEBUG` turns Go's defaults off. `ALIASZERO_SMTP_PQ=require` sends only over TLS 1.3 with one of them. `aliaszero doctor` connects without logging in and shows the key exchange the provider agreed. | Tested in CI (`internal/smtpout/pq_test.go`). A check against smtp.resend.com on Dec 13, 2026 agreed TLS 1.3 with X25519MLKEM768 on ports 465 and 587 |
| Outbound SMTP service to the person's mail server | Nothing. | Out of AliasZero's hands |

ML-DSA: Go 1.27.4's TLS code lists no ML-DSA signature scheme, so no TLS hop uses ML-DSA today. AliasZero uses ML-DSA-87 only to sign backups (section 8).

Not yet done: a live MTA-STS policy in enforce mode on a test domain, with TLS reports read back. [ENCRYPTION.md](ENCRYPTION.md) on `zero_v2` has the full hop table and the setup steps.

## 6. PGP forwarding

Status: dropped from the version 2 goals. Encrypting each hop (section 5) is the plan instead.

The code stays in and is off by default (`ALIASZERO_PGP=off`). With it on, forwards are encrypted to the key of their own mailbox (`ALIASZERO_PGP_INBOX_KEYS`). Tests: `TestForwardsAreEncryptedToTheOwnerKey`, `TestForwardsAreEncryptedToTheKeyOfTheirOwnMailbox`. The user guide will drop it when it is rewritten.

## 7. Relay key and its rotation

Status: dropped along with PGP forwarding (section 6), unless PGP comes back. The code stays in and is off by default.

What it does when turned on: with `ALIASZERO_PGP_RELAY_KEY=on` (which needs `ALIASZERO_PGP=on`), the relay keeps its own OpenPGP key: an Ed25519 primary key with X25519 subkeys, published through Web Key Directory for the support and reply addresses. A subkey lives `ALIASZERO_PGP_ROTATE_DAYS` (default 10, from 2 to 365). A new one is made at half-life, and the old secret is deleted one lifetime after it expires. An owner can encrypt a reply to this key, and the relay opens it, cleans it and sends it on.

Evidence: commits 994374c, 48d1a6c, 7a067ed. Tests: `TestRelayKeyRotatesAndForgets`, `TestReplyEncryptedToTheRelayIsOpenedAndCleaned`, `TestReplyIsEncryptedAndSignedForAKnownCustomerKey`, `TestEncryptedReplyTheRelayCantOpenIsRefusedByDefault`.

The user guide will drop the relay key along with PGP forwarding when it is rewritten.

## 8. Post-quantum protection for stored data and backups

What it does:

- Values stored in the database are sealed with AES-256-GCM under a key ring with key ids. `key rotate` re-seals with a new key and drops the old one.
- The key lives away from the database, in an encrypted systemd credential (TPM2 when the machine has one).
- The offline recovery copy of the key and every backup (`.azbackup`) are sealed with ML-KEM-1024 plus P-384, and each backup is signed with ML-DSA-87 (`.sig`). Backups run every 24 hours by default and the last 7 are kept.

ML-KEM protects the backups and the recovery copy. It does not seal the live database, which uses AES-256-GCM.

Evidence: commits 48ae515 to 0870176. Tests: `TestAnEnvelopeOpensOnlyWithTheOfflineKey`, `TestAChangedEnvelopeIsRefused`, `TestRotationReSealsWithTheNewKeyAndDropsTheOld`, `TestABackupRestoresToAWorkingDatabase`, `TestABackupNeedsTheOfflineKey`, `TestBackupRecoverAndRestoreDrill`. The built binary's `key recovery-new --out` wrote the key and its `.pub` file on Dec 13, 2026.

Not yet done: a backup and restore on a real server.

## 9. Works with any site backend

What exists:

| Backend | How it plugs in | Status |
|---|---|---|
| Go | `clients/go`, with a ready contact-form handler | Tested in CI only (`go test` passed Dec 13, 2026) |
| Python and Django | `clients/python`, with a Django app, form and view | Tested in CI only (`examples/django_site`) |
| TypeScript, Node and Express | `clients/js` | Tested in CI only (`examples/node`) |
| React | Front end that posts to one of the backends above | Example only (`examples/react-astryx`) |
| Shopify | Not built | Planned |
| WordPress | Not built | Planned |

Planned next: group backends by how they plug in (a library inside the site, a plugin for a hosted platform, or a plain form that posts to the relay), then build Shopify and WordPress.

## 10. AliasZero Line over QUIC

What it is: a secure line between AliasZero servers that gives each message its own QUIC stream, so one lost packet holds up only its own message. It answers the head-of-line blocking attack in Dr. Hee-Yong Kwon's paper, which the version 2 README honours.

Status: planned. The design is in section 7 of `docs/V2-E2EE-PQ-RESEARCH.md` on the `docs/v2-encryption-research` branch. No code exists.

## 11. Tribute README

The README on `docs/v2-docs` opens with the tribute to Dr. Hee-Yong Kwon, in the approved words, followed by the paper's citation. A short paragraph under it says AliasZero Line is designed and not built. The citation's DOI and author list still need a check against the published paper.

## Already on main (1.7), carried into version 2

- Outlook start confirm: a start from Outlook is held and the owner confirms it within 24 hours (`ALIASZERO_OUTLOOK_START`, `ALIASZERO_CONFIRM_DAILY_LIMIT`).
- Each Worker post is signed with HMAC-SHA256, and owner replies must carry DKIM that covers Date, Message-ID and To (Microsoft-signed mail is the one exception).

## How to update this file

Change a row only when there is new proof: a commit, a test name, or a dated live check. Put the proof in the feature's section. Use example.com addresses only.

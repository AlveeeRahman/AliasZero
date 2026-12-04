# Changelog

Changes that matter to someone running AliasZero. Every release is built from `main` and listed on the [releases page](https://github.com/AlveeeRahman/AliasZero/releases).

## 1.6.0 (2026-12-04)

Your own mailbox address can no longer reach a customer by way of the support address.

- A forward's From is now the conversation's `reply+` address, the same as its Reply-To. Some mail apps answer to From rather than Reply-To, so plain Reply now goes back through AliasZero in either case. The forward still shows the customer's name and address in the display name.
- Start addresses. Write to `reply+new.jane=customer.example@example.com` from your own mailbox and AliasZero sends your message to `jane@customer.example` from the support address, with the same owner checks as a reply (your mailbox, DKIM, date window, daily cap). Use it to write first, or to move someone who mailed your own address over to the support address. Their answer comes back with a `reply+` address. The Go, TypeScript and Python clients have a `StartAddress` helper.
- New [docs/REPLY-ROUTING.md](docs/REPLY-ROUTING.md) on both routes, the 4 December leak on the live install and how to check routing, and [AGENTS.md](AGENTS.md) with the rules for AI agents.
- The Email Worker no longer forwards raw mail around the relay by default. When the server can't take a message, the Worker tells the sender's server to retry later, so nothing arrives in your inbox without a `reply+` address. `ALIASZERO_FALLBACK=retry` is the new default, and the old setting `forward` now means retry too. The old raw forward is still there as `forward-unsafe`, for those who would rather get the mail late than have it held.

## 1.5.0 (2026-12-02)

AliasZero is live. This release is the build that carries buildforpeople.dev's `support@` mail. The full loop was tested there with real mail: a customer wrote from iCloud Mail to `support@`, AliasZero forwarded it to the owner's Proton inbox with a `reply+` address, and the owner's reply reached the customer from `support@buildforpeople.dev` in the same thread. On a test thread, the relayed reply's headers showed DKIM, SPF and DMARC passing for the domain and no owner address.

- Out of beta. The README, the Pages site and the status badge say live, and the beta section is now "Status and limits".
- The Go, TypeScript and Python clients move from 0.1.0 to 1.5.0 with the server, so every part of a release carries the same number.
- The installer stamps the binary with the release it was built from, so `aliaszero version` shows it.
- The README and CONTRIBUTING say which client paths are maintainer-tested, and how a client change is carried to the others.
- Fixes found while setting up the live install: the installer's closing notes name the Worker setting `ALIASZERO_URL` (they said `ALIASZERO_ENDPOINT`), and say that reply addresses reach the Worker through Subaddressing and a `reply@` rule (they said `reply+*`, while the setup guide and the live install use Subaddressing with a `reply@` rule). The README and setup guide quote the real refusal a stranger's reply gets, "this address only accepts replies from the mailbox owner".
- New troubleshooting notes from the live install: a Cloudflare rate-limit rule on every POST also counts the Worker's posts, some SMTP providers (Resend among them) replace the Message-ID while threading still works through `In-Reply-To` and `References`, and the doctor's DMARC, MTA-STS and TLS-RPT warnings on a new install are expected. Provider footers, Proton's among them, stay in the body until you turn them off in the provider.

## 1.0.1 (2026-11-30)

- Release binaries print their version with `aliaszero version`. The 1.0.0 binaries printed `dev`.

## 1.0.0 (2026-11-30)

First tagged release, in beta.

- A signed owner reply is bound to its own conversation and must be recently dated, and each reply is sent once.
- A reply with a second From header, a broken header line or repeated signed headers is refused.
- Customer addresses, names and tokens are sealed in the database with AES-256-GCM. An existing database is migrated on first start.
- Your owner addresses are removed from quotes and signatures by default (`ALIASZERO_LEAK_POLICY`).
- Forwards show the sender's real address and a label when Cloudflare reports a DMARC failure.
- Per-customer hourly limit and daily send cap.
- Optional PGP/MIME encryption of forwards to your key, and of replies to customers who publish a key through WKD.
- The Worker marks any copy that skipped the relay with `X-AliasZero-Fallback`, and `ALIASZERO_FALLBACK=off` refuses instead.
- New commands: `doctor`, `init`, `threads`, `revoke`, `reopen`, `revoke-customer` and `wkd`, plus a one-command installer.
- A Go client (`clients/go`, standard library only) with a ready `net/http` contact-form handler and an example form.
- TypeScript and Python clients for contact forms, with React, Node and Django examples.
- Release builds with checksums and signed build provenance, pinned workflows, Dependabot, CodeQL and Go fuzz targets.

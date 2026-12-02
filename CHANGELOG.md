# Changelog

Changes that matter to someone running AliasZero. Every release is built from `main` and listed on the [releases page](https://github.com/AlveeeRahman/AliasZero/releases).

## Unreleased

- The installer stamps the binary with the release it was built from, so `aliaszero version` shows it.
- The README and CONTRIBUTING say which client paths are maintainer-tested, and how a client change is carried to the others.
- Two doc fixes: the installer's closing notes name the Worker setting `ALIASZERO_URL` (they said `ALIASZERO_ENDPOINT`), and the README and setup guide quote the real refusal a stranger's reply gets, "this address only accepts replies from the mailbox owner".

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

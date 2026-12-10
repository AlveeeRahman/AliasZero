# Post-quantum AliasZero: build outline

Status: research only, written 2026-12-10. No product code is part of this file. Nothing here is built yet.

## The result in two sentences

AliasZero can honestly become post-quantum safe for what it stores and signs: AES-256-GCM keeps encrypting the database (NIST puts AES-256 in its top post-quantum category), ML-KEM-1024 wraps the AES-256 keys inside recovery files and backups so that only an offline key can open them, and ML-DSA-87 signs releases and backups. The mail on the wire is a different story, because only the hops AliasZero itself dials can use hybrid post-quantum key exchange, and most big mail providers do not support it yet, so the marketing must say "post-quantum stored data, keys, backups and releases", never "post-quantum email".

One correction to the approved idea comes first. Wrapping the live database key with ML-KEM while the ML-KEM private key sits on the same server adds nothing, because anyone who can read one can read the other. So this outline uses ML-KEM where its private key lives somewhere else (the operator's offline recovery key), and keeps the live key in an encrypted system credential away from the database. That still matches the approved architecture: ML-KEM wraps an AES-256 key, and ML-DSA signs.

## How facts were checked

- Go facts were read with `go doc` in the Go 1.26.0 and Go 1.27.4 toolchains on 2026-12-10, and a scratch program (not in this repo) ran HPKE with ML-KEM and ML-DSA round trips in Go 1.27.4.
- NIST, IETF, IANA, Cloudflare, AWS, Resend and Caddy facts were read on the sources listed at the end.
- Anything not confirmed that way is marked "not checked".

## 1. What AliasZero stores at rest today

| Data | Where in the code | How it is kept today | What the new design adds |
| --- | --- | --- | --- |
| Reply token, customer name, customer address (`threads`) | `internal/store/store.go`, `CreateThread` path, lines 262 to 264 | AES-256-GCM via `seal.Seal`, bound to row and column | Same cipher. Key moves out of the database folder, key gets an id and can be rotated |
| Outward Message-ID (`messages`) | `store.go` line 272 | Sealed, searched by HMAC blind index | Same as above |
| Held Outlook start: owner, customer, start address, whole held mail (`held_starts`) | `store.go` lines 512 to 515 | Sealed, mail wiped once sent or expired | Same as above |
| Confirmation token for a held start | `store.go` line 505 (`heldID`) | Not stored. Only an HMAC blind index | No change needed |
| Customers' OpenPGP public keys (`pgp_keys`) | `store.go` line 603 | Sealed | Same as above |
| Relay's own OpenPGP private key (`relay_key`, version 2 branch) | `store.go` line 649 | Sealed | Same as above |
| Support addresses, thread status, timestamps, event and seen rows | `store.go` schema, lines 58 to 113 | Plain text or blind index. Support addresses are public | No change |
| The master data key | `internal/config/config.go` line 174 defaults `ALIASZERO_DATA_KEY_FILE` to `aliaszero.key` beside the database. `internal/seal/seal.go` `LoadOrCreateKeyFile` writes it as 64 hex characters | Plain file, mode 0600, in `/var/lib/aliaszero` next to `aliaszero.db` | Moves to an encrypted system credential. A recovery copy is wrapped with ML-KEM-1024 to the operator's offline key |
| Logs | `log.Info` and friends across `cmd` and `internal` | Plain text in the system journal, addresses masked | No change in this work. Docs say how to keep journal retention short |
| Queue | none | No mail queue on disk. Mail is held in memory while it is sent. When AliasZero cannot send, it answers 503 and the inbound Worker retries (`internal/server/server.go`) | No change |
| Backups | none | AliasZero writes none | New `aliaszero backup` command, encrypted with ML-KEM-1024 plus AES-256-GCM and signed with ML-DSA-87 |

The database already uses `secure_delete` and WAL mode (`store.go` line 122).

## 2. The ML-KEM and AES-256-GCM envelope

### The three keys

1. **Data key (AES-256).** Unchanged in kind: 32 random bytes, split by HKDF-SHA256 into the AES-256-GCM column key and the HMAC index key, exactly as `seal.New` does today. It is the only key the running server needs.
2. **Recovery key (ML-KEM-1024 with P-384, offline).** Made by the operator on their own computer with a new `aliaszero key recovery-new` command. The public half is copied to the server. The private half never goes on the server.
3. **Server signing key (ML-DSA-87).** Made on the server, kept as an encrypted system credential like the data key. It signs backups.

A fourth key, the **release signing key (ML-DSA-87)**, belongs to the maintainer and never touches any server. See section 3.

### Where each key lives

| Key | Daily home | Why there |
| --- | --- | --- |
| Data key | systemd encrypted credential, loaded with `LoadCredentialEncrypted=aliaszero-data-key` and read from `$CREDENTIALS_DIRECTORY`. systemd encrypts it with AES-256-GCM using the TPM2 chip when there is one, the host key in `/var/lib/systemd/credential.secret` otherwise | It is no longer in `/var/lib/aliaszero`, so a copy of the database folder no longer carries its own key. With a TPM2 chip, a copied disk image cannot open it either |
| Data key, fallback for machines without systemd 250 or later (containers, macOS testing) | `/etc/aliaszero/data.key`, owned by the `aliaszero` user with mode 0400, in a folder the service can only read. The existing check in `LoadOrCreateKeyFile` that refuses group or other readable key files keeps working | Still away from the database folder. `aliaszero doctor` warns that this is weaker than a credential |
| Data key, recovery copy | `/var/lib/aliaszero/data-key.recovery`: the data key sealed with HPKE (RFC 9180) using KEM `MLKEM1024-P384`, KDF HKDF-SHA256, AEAD AES-256-GCM, to the recovery public key | Safe to keep beside the database and inside every backup, because only the offline recovery key opens it |
| Recovery private key | The operator's own computer or a USB stick, never the server | This is what makes ML-KEM add real protection |
| Server signing key | systemd encrypted credential `aliaszero-signing-key` | Same reasons as the data key |

Choice of `MLKEM1024-P384`: ML-KEM-1024 is NIST security category 5, the same category NIST gives AES-256 in NIST IR 8547, so the wrap is never weaker than the data it protects. The P-384 half means an attacker has to break both ML-KEM and P-384. Both halves are NIST algorithms, and NIST IR 8547 allows hybrid key establishment as long as one part is approved. The cost is size: the scratch run gave 1,665 bytes for the public key and 1,713 bytes for a wrapped 32-byte key. Go's `crypto/hpke` has this KEM built in (`hpke.MLKEM1024P384()`, ID 0x0051) in Go 1.26 and 1.27.

### File format for every envelope

One self-describing header, so the format can change later without guessing:

`AZPQ1` magic, purpose (`recovery` or `backup`), HPKE KEM ID, KDF ID, AEAD ID, key id of the recipient public key, creation time, then HPKE `enc` and ciphertext. The HPKE `info` string is `aliaszero <purpose> v1`, and the header bytes are passed as AEAD additional data, so a header edited in any way stops decryption.

### Key generation

- Data key: `crypto/rand`, 32 bytes, as today (`seal.NewKeyHex`).
- Recovery key: `hpke.MLKEM1024P384().GenerateKey()`, written as the private key bytes plus the public key bytes and a key id (first 16 hex characters of SHA-256 of the public key).
- Server signing key: `mldsa.GenerateKey(mldsa.MLDSA87())`, stored as its 32-byte seed (`PrivateKey.Bytes`).

### Rotation

- **Data key:** new `aliaszero key rotate`. It makes a new data key, re-seals every sealed column inside one SQLite transaction, writes a new recovery copy, swaps the credential, then wipes the old key. Sealed values change from the current `az1:` prefix to `az2:<key id>:`, so the code always knows which key opened a value. Run it on a schedule the operator picks (the docs suggest yearly) and at once after any suspected break-in.
- **Recovery key:** the operator makes a new one and copies the public half over. The server writes a new recovery copy at once. Old backups still need the old private key, so the docs say to keep it until those backups expire.
- **Server signing key:** `aliaszero key rotate-signing`, yearly or after a break-in. The old public key stays listed as retired so old backups still verify.

### Moving existing installs (1.x to 2.x)

1. The new binary still reads `az1:` values with the same HKDF labels, so no data is re-encrypted on upgrade and nothing breaks if the operator stops here.
2. On first start, if the data key is still a file inside the database folder, the server starts as before but `aliaszero doctor` and the start log both say so plainly.
3. `aliaszero key migrate` (run as root, which `deploy/install.sh` can call) copies the key into an encrypted credential with `systemd-creds encrypt`, updates the unit, writes the recovery copy if a recovery public key is set, restarts, checks that the database opens, and only then overwrites and deletes the old plain key file.
4. `aliaszero key rotate` is optional after that. It moves every value from `az1:` to `az2:`.

The existing convert-in-place code for plain columns (`store.go` `Open` and `migrate`) is the model for step 1.

### If the server is taken over while running

This needs to be said plainly in the docs, because no cipher changes it. Someone who controls the running server can:

- read the data key from memory, so read everything in the database now,
- read every mail that passes through while they are in,
- make new backups and sign them with the server signing key.

They cannot:

- open any backup made before or after, because that needs the offline recovery key,
- open the recovery copy of the data key,
- sign a release, because the release key is never on a server.

After a break-in the operator runs `key rotate`, `key rotate-signing` and the existing relay key rotation, and marks the old signing key as retired.

## 3. ML-DSA: what it signs and what it does not do

ML-DSA (FIPS 204) proves who signed something and that it was not changed. It does not encrypt anything.

| Use | Real value | Decision |
| --- | --- | --- |
| Releases: sign `SHA256SUMS` with ML-DSA-87, context string `aliaszero release v1` | A user can check that downloads came from the maintainer, with a signature a future quantum computer cannot forge. The release key stays offline with the maintainer, so a stolen server cannot sign a release. Signing runs on the maintainer's computer, so no GitHub Actions minutes are needed | Build |
| Backups: sign the backup header and ciphertext with the server signing key, context `aliaszero backup v1` | HPKE in its base mode does not say who encrypted a file, so anyone holding the recovery public key could make a fake backup. The signature proves a backup came from that server. It stops being proof for backups made while an attacker controlled the server | Build |
| Database rows | AES-256-GCM with row and column bound as additional data already refuses edited values. A signing key on the same server adds nothing that GCM does not already give | Do not build |
| Outgoing mail | DKIM is the signature on mail, and its keys are set by the sending provider. A post-quantum DKIM algorithm was not checked | Do not build, do not claim |
| TLS certificates | Certificates on every hop are still RSA or elliptic curve. Cloudflare lists post-quantum certificate signatures for visitors as planned, not available | Do not claim |

`aliaszero verify-release SHA256SUMS SHA256SUMS.mldsa` checks a release offline against the public key kept in the repo at `provenance/release-mldsa87.pub` and printed on the docs site. Existing SHA-256 sums stay as they are.

## 4. Library choice

| Need | Go 1.26 (the current `go 1.26.0` in `go.mod`) | Go 1.27 |
| --- | --- | --- |
| ML-KEM | `crypto/mlkem` (ML-KEM-768 and ML-KEM-1024) | Same |
| HPKE with ML-KEM | `crypto/hpke`: `MLKEM768`, `MLKEM1024`, `MLKEM768X25519`, `MLKEM768P256`, `MLKEM1024P384`, with `AES256GCM` and `HKDFSHA256` | Same |
| ML-DSA | Not in the standard library (`go doc crypto/mldsa` reports it missing) | `crypto/mldsa` with ML-DSA-44, -65 and -87 and a context string option. The Go 1.27 release notes list it as a new package |
| SLH-DSA (FIPS 205) | Not in the standard library | Not in the standard library |

Decision: raise `go.mod` to Go 1.27 and use only the standard library. No new dependency, and the Go team maintains it. The Go 1.27 `crypto/mldsa` doc says it is unavailable when built against the Go FIPS 140-3 module v1.0.0, so AliasZero must not be built in that mode. Plan B, if Go 1.26 support has to stay, is `github.com/cloudflare/circl` `sign/mldsa/mldsa87`. It is BSD 3-Clause licensed (read from its LICENSE file, v1.6.3) and already in the module graph through the OpenPGP library.

SLH-DSA (FIPS 205) is a hash-based signature that rests only on hash functions. It would be a fine second release signature for extra caution, but Go has no package for it, so it is left out.

## 5. Network hops

Post-quantum key exchange on a hop protects that hop against someone who records traffic now to decrypt it later. It does not change the RSA or elliptic-curve certificates, so it is no defence against an active quantum attacker in the future. Every hop uses it only when both ends support it.

| Hop | Post-quantum key exchange today? | Source |
| --- | --- | --- |
| Customer's mail server to the inbound MX (Cloudflare Email Routing) | Not documented for Email Routing. Cloudflare documents it only for its Email Security product. Do not claim | Cloudflare product page and 2026-08-17 changelog |
| Email Worker to the AliasZero origin | Cloudflare says a Worker's `fetch()` to an outside origin follows its Cloudflare-to-origin rules, which list X25519MLKEM768 and prefer it when the origin supports it. Caddy 2.10 and later offers X25519MLKEM768 by default. So it should be post-quantum with a current Caddy. Not checked on a running server | Cloudflare product page, Cloudflare origin page, Caddy 2.10 release |
| AliasZero to the outgoing SMTP provider | AliasZero's client (`internal/smtpout/smtp.go` line 39) sets no `CurvePreferences`, so Go offers X25519MLKEM768 by default (since Go 1.24), plus SecP256r1MLKEM768 and SecP384r1MLKEM1024 (since Go 1.26). Resend's post of 2026-12-07 says its SMTP relay uses X25519MLKEM768. AWS lists hybrid post-quantum TLS for SES only on its API endpoints. The SES SMTP endpoints are not listed, so treat them as not post-quantum | Go `crypto/tls` docs, Resend, AWS PQ readiness page |
| SMTP provider to the owner's inbox, and the owner's reply back to the MX | Decided by the providers. A measurement study (data from August and September 2026) found Proton and Microsoft accept no post-quantum key exchange on inbound MX, and Google, Microsoft and Proton offered none on outbound. AliasZero cannot change this | arXiv 2610.36145 |
| Visitor's browser to Cloudflare | Cloudflare lists X25519MLKEM768 for visitor connections, when the browser offers it | Cloudflare product page |

Build items for this section:

- `aliaszero doctor` connects to the configured SMTP host and prints the key exchange it got (`tls.ConnectionState.CurveID`), so an operator can see it instead of trusting it.
- New opt-in setting `ALIASZERO_SMTP_REQUIRE_PQ=1`: the SMTP client then sets `CurvePreferences` to the three hybrid groups and TLS 1.3 only, and refuses to send otherwise. Off by default, because a provider without it would stop all mail.
- Docs show how to check the origin from outside with a TLS client that supports X25519MLKEM768. Which OpenSSL version first supports it was not checked here.

## 6. Marketing claims

### True once this is built

1. "AliasZero encrypts the support data it stores with AES-256-GCM. NIST places AES-256 in its highest post-quantum security category."
2. "Its database key is kept apart from the database, and its recovery copy and every backup are locked with ML-KEM-1024 (NIST FIPS 203) to a key you keep offline."
3. "Backups and releases are signed with ML-DSA-87 (NIST FIPS 204), so you can check they were not changed."
4. "AliasZero's own outgoing connections offer hybrid post-quantum key exchange (X25519MLKEM768) and use it whenever the other side supports it. `aliaszero doctor` shows which one your mail provider used."
5. "Mail between other providers, for example your inbox provider and your customer's, uses whatever those providers support."
6. For buildforpeople.dev, only if checked live in a browser first: "Connections to buildforpeople.dev support post-quantum key exchange in browsers that offer it."

Short headline that stays true: "Post-quantum protection for stored data, keys, backups and releases."

### Must not be said

- "Post-quantum email" or "end-to-end post-quantum". Most hops belong to other providers, and several big ones do not support it.
- "Every hop is post-quantum" or anything that implies the SES SMTP hop is.
- "Can't be penetrated", "unbreakable", "quantum-proof" or "hack-proof". A running server that is taken over can read what passes through it.
- "FIPS validated" or "NIST certified". AliasZero uses NIST algorithms, which is not the same as a FIPS 140-3 validation.
- "Post-quantum signed mail". Mail signatures (DKIM) are set by the provider.
- Anything that says the website's own stored data is post-quantum encrypted. This work covers AliasZero, not the website's database.
- Any line about BuildForPeople's own setup: its server, hosting, Worker, mail provider, versions or owner details.

## 7. Build plan

All on branch `feat/v2-encrypted-replies` (pull request 28). Checkpoints pushed after each step. Nothing goes to main without the owner's go.

1. **Go 1.27.** Raise `go.mod` and the Go version in `repro/Dockerfile`. Run the full checks in the cloud environment. Test: `go vet`, `go test ./...`, the repro script.
2. **Key ids and `az2:`.** `seal` reads `az1:` and `az2:<id>:`, writes `az2:`. Tests: old fixture database opens, mixed `az1` and `az2` rows open, a value moved to another row still refuses.
3. **Key loading.** Read the data key from `$CREDENTIALS_DIRECTORY`, then `ALIASZERO_DATA_KEY`, then the file. New default file path `/etc/aliaszero/data.key`. Unit file gets `LoadCredentialEncrypted=`. Tests: each source, wrong permissions refused, a key file inside the database folder gives the warning.
4. **Envelope package** (`internal/envelope`): header, HPKE `MLKEM1024P384`, HKDF-SHA256, AES-256-GCM, header as additional data. Tests: round trip, edited header, edited ciphertext, wrong recipient key, wrong purpose, unknown KEM ID, truncated file, all refused.
5. **Recovery key commands:** `key recovery-new` (runs on the operator's computer), `key set-recovery` (server stores the public key and writes `data-key.recovery`), `key recover` (offline, gets the data key back). Test: full recovery drill on a fresh directory.
6. **Migration and rotation:** `key migrate`, `key rotate`, `key rotate-signing`. Tests: crash in the middle of a rotation leaves the database readable with the old key (transaction), every row re-sealed, old key wiped, old signing key still verifies old backups.
7. **Backups:** `backup` (a consistent SQLite snapshot, for example with `VACUUM INTO`, then envelope, then ML-DSA-87 signature) and `restore` (checks signature against a pinned public key, then opens with the recovery key). Large files use the HPKE `Sender` in chunks. Tests: round trip, tampered file, wrong signing key, wrong recovery key, restore on a second machine directory.
8. **Release signing:** `release-sign` (maintainer only, offline) and `verify-release`. Release key public half committed in `provenance/`. Test: sign and verify, wrong context refused, edited sums refused.
9. **TLS reporting and strict mode:** `doctor` shows the key exchange per hop it dials. `ALIASZERO_SMTP_REQUIRE_PQ`. Tests with a local TLS test server offering only X25519, and one offering X25519MLKEM768.
10. **Docs and installer:** setup, security model, recovery drill, "what a server takeover exposes", the claim list from section 6. `install.sh` calls `key migrate`. Clients (Go, Python, JavaScript) talk to the HTTP API only, so they need no change. Confirm with their test suites.
11. **Hallucination Hunter** on code comments, docs and the copy before the pull request is marked ready.

### Risks

- **Losing the offline recovery key** means backups can never be opened. The docs have to say this in plain words and walk through a restore drill.
- **TPM-bound credentials** stop opening if the machine or its TPM is replaced. The recovery copy exists for exactly this.
- **HPKE post-quantum KEM IDs** come from documents that are still IETF drafts (draft-ietf-hpke-pq-05, July 2026), though IANA already lists them. Every file stores its KEM ID, so a later change can be handled.
- **Go 1.27 requirement** drops anyone building with Go 1.26. Plan B is circl.
- **systemd 250 or later** is needed for encrypted credentials. Other systems use the fallback file.
- **Overclaiming** in marketing. Section 6 is the guard.

## Hallucination Hunter check

Run on this file on 2026-12-10. Checked: every `store.go`, `config.go` and `seal.go` line reference, every Go API name (`go doc` in Go 1.27.4), the FIPS module note on `crypto/mldsa`, NIST IR 8547's AES-256 category and wording, and Cloudflare's product page for signatures and Email Routing. Fixed after the check: the queue row (the inbound Worker retries, not a sending server), the fallback key file mode (0640 would be refused by the existing permission check, so 0400 owned by the service user), the repro step (there is a Dockerfile, not a lock), an unchecked OpenSSL version, and the backup method. The other sources below were read earlier in this research and not opened a second time.

## Not covered here

- Post-quantum OpenPGP keys for the version 2 relay key (ML-KEM in OpenPGP). Not checked.
- The Signal-style end-to-end encryption with forward secrecy the owner asked for. Separate research.
- Live checks of the origin, the SMTP provider and buildforpeople.dev from a real browser. This cloud environment reaches the web through a proxy, so a key exchange measured here is with the proxy, not the real server.

## Sources

- NIST FIPS 203, ML-KEM: https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.203.pdf (security categories 1, 3, 5 for ML-KEM-512, -768, -1024)
- NIST FIPS 204, ML-DSA: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf (categories 2, 3, 5 for ML-DSA-44, -65, -87, sizes, context string)
- FIPS 203, 204, 205 approval notice, effective 2024-08-14: https://www.govinfo.gov/content/pkg/FR-2024-08-14/html/2024-17956.htm
- NIST IR 8547, October 2026: https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf (AES-256 category 5, RSA and elliptic curve deprecated after 2030 and disallowed after 2035, hybrids allowed)
- Go 1.27 release notes: https://go.dev/doc/go1.27
- Go package docs read with `go doc` in Go 1.26.0 and 1.27.4: `crypto/mlkem`, `crypto/hpke`, `crypto/mldsa`, `crypto/tls`
- RFC 9180, HPKE: https://www.rfc-editor.org/rfc/rfc9180.html
- draft-ietf-hpke-pq-05: https://www.ietf.org/ietf-ftp/internet-drafts/draft-ietf-hpke-pq-05.txt
- IANA HPKE registry: https://www.iana.org/assignments/hpke/hpke.xhtml
- systemd-creds manual: https://man7.org/linux/man-pages/man1/systemd-creds.1.html
- Cloudflare post-quantum by product: https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-cloudflare-products/
- Cloudflare post-quantum to origin: https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-to-origin/
- Cloudflare Email Security changelog, 2026-08-17: https://developers.cloudflare.com/changelog/post/2026-08-17-post-quantum-key-exchange-mx/
- AWS post-quantum readiness (SES row): https://aws.amazon.com/security/post-quantum-cryptography/aws-pq-readiness-confidentiality/
- Resend and post-quantum cryptography, 2026-12-07: https://resend.com/blog/resend-and-post-quantum-cryptography-for-email
- Caddy 2.10 release: https://newreleases.io/project/github/caddyserver/caddy/release/v2.10.0
- Measurement study of post-quantum cryptography across email delivery paths: https://arxiv.org/pdf/2610.36145

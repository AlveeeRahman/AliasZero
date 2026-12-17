# Post-quantum encryption inside AliasZero: research note

Short answer: AliasZero already encrypts the sensitive data it stores with AES-256-GCM, and NIST expects AES-256 to stay safe against quantum computers. Its logs are masked but not encrypted, and a backup that includes the key file can be opened. A lattice layer (ML-KEM) on stored mail would add nothing while the server has to read that mail back itself. The places where post-quantum cryptography helps are the network hops, where Go already uses the hybrid X25519MLKEM768 key exchange by default, and any future archive that the server writes but never reads, which could be encrypted to an offline ML-KEM key with Go's standard library. This note was written on 2026-12-10 and describes version 1.x. Version 2 adds the offline recovery key it suggests, see [RECOVERY.md](RECOVERY.md).

Facts were read on the sources listed at the end on 2026-12-10, or checked in the Go 1.26.0 toolchain on that day. Anything not confirmed there is marked "not checked".

## Two different things

1. **Encrypted mail.** The sender encrypts the message before it leaves their app (OpenPGP, S/MIME). `V2-ENCRYPTED-REPLIES.md` describes a relay key for this. Version 2.0 dropped it, and it stays off by default.
2. **Encryption by AliasZero.** AliasZero encrypts mail and data itself, whatever the sender did. That is the subject of this note.

## Three corrections to the idea as first described

- **Dilithium does not encrypt.** Dilithium was standardised as ML-DSA in FIPS 204, a digital signature scheme. It proves who signed something. The lattice scheme for confidentiality is ML-KEM (FIPS 203, formerly Kyber), a key-encapsulation mechanism. ML-KEM agrees a 32-byte shared key, and a symmetric cipher such as AES-256-GCM encrypts the data with it. NIST SP 800-227 (September 2025) gives the rules for using a KEM this way.
- **"RSA 128" is not a key size in use.** RSA keys are 2048 bits or more. The 128 most likely meant AES-128. NIST IR 8547 (October 2026) lists AES-128, AES-192 and AES-256 as meeting post-quantum security categories 1, 3 and 5, and says NIST does not expect to move away from its symmetric standards for the post-quantum migration. The parts it marks deprecated after 2030 and disallowed after 2035 are RSA and elliptic-curve signatures and elliptic-curve and finite-field Diffie-Hellman key exchange.
- **Encryption inside AliasZero does not stop a man in the middle.** A man in the middle sits on the network between two machines. What AliasZero stores on its own disk never crosses that network. The bytes on the wire are protected by TLS on each hop, so post-quantum protection against a man in the middle means post-quantum TLS on those hops.

## What AliasZero already does at rest

`internal/seal/seal.go` (`seal.New`, `Sealer.Seal`, `Sealer.Open`, `Sealer.Index`), added in commit `d04519c` and shipped in 1.0.0, encrypts sensitive SQLite columns with AES-256-GCM. The key comes from one 32-byte master key through HKDF-SHA256, every value gets a random nonce, and each value is bound to its row and column. `internal/store/store.go` calls it for every sensitive column.

| Stored data | How it is kept |
| --- | --- |
| Reply tokens, customer names, customer addresses | Sealed with AES-256-GCM |
| Outward Message-IDs | Sealed. Searched by an HMAC blind index |
| Held Outlook starts: owner, customer, start address and the whole held mail | Sealed. The held mail is wiped once it is sent or expires |
| Confirmation tokens for held starts | Not stored at all. Only an HMAC blind index of each token is kept, as the row's id |
| Customers' OpenPGP keys and the relay's own private key | Sealed |
| Support addresses, thread status and timestamps | Plain text. The support addresses are public |
| A queue of mail | There is none. Each forward and reply is handled in memory during its HTTP request. When the server can't take a message, the Worker answers with a temporary SMTP error by default, and the sending server keeps the mail and tries again |
| Logs | Plain text in the system journal, not encrypted. Customer and owner addresses are masked (first letter and domain), tokens show at most four characters, and support addresses appear in full |
| Backups | Before version 2, AliasZero made none itself, and the key file `aliaszero.key` sat in the same folder as the database, so a backup of that folder held the key too. Version 2 keeps the key in an encrypted system credential away from the database, and makes its own backups, sealed to an offline recovery key with ML-KEM-1024 + P-384 and signed with ML-DSA-87. See [RECOVERY.md](RECOVERY.md) |

The database uses `secure_delete`, so deleted rows are overwritten.

This protects a copy of the database taken without the key file. It does not protect a backup that includes the key file, or anyone who controls the running server, because the server has to decrypt to forward. That holds for any cipher, lattice-based or not.

## Where each option helps

| Option | Protects | Does not protect | Cost |
| --- | --- | --- | --- |
| Keep AES-256-GCM at rest (today) | Database copies without the key, now and against a future quantum computer | A running server, or a copy that includes the key file | None |
| Add ML-KEM to the stored data the server reads back | Nothing more. The ML-KEM private key would sit on the same server as the data, next to the AES key | Same as above | New key handling and a format change for no gain |
| Archive to an offline ML-KEM key (only if an archive feature is added) | Old archived mail, even after the whole server is taken, because the private key is never on the server | Mail passing through while the server is controlled | A key the operator keeps offline, and an archive feature AliasZero does not have today |
| Post-quantum hybrid TLS on each hop | Mail on the wire, including "record now, decrypt later" by someone who stores traffic for a future quantum computer | The two ends of each connection | Mostly a setting. Go already does it |
| Keep the master key off the disk (for example sealed to the machine's TPM) | A stolen disk image or a full-disk backup, because the key no longer sits beside the database | A running server | Small, but depends on the operator's machine. Not checked |

## The hops AliasZero controls

| Hop | Post-quantum today? |
| --- | --- |
| Sender's mail server to the inbound MX | Decided by the sender's server and the MX. AliasZero does not control it |
| Cloudflare Worker to the AliasZero server | Cloudflare's documentation says a Worker's `fetch()` to an outside origin follows its edge-to-origin rules, which list X25519MLKEM768. It is used only if the origin offers it |
| Reverse proxy in front of AliasZero | Caddy is written in Go, and Go has offered X25519MLKEM768 by default since Go 1.24, so a Caddy built with Go 1.24 or later should offer it. Not checked on a running server |
| AliasZero to the outgoing SMTP server | AliasZero's SMTP client uses Go's default key exchanges (no `CurvePreferences` set), so it offers X25519MLKEM768. The SMTP server has to support it too. Whether common providers' SMTP endpoints do was not checked in full |

Go 1.26 also adds `SecP256r1MLKEM768` to the default list, per the `crypto/tls` documentation.

## Go library options

- **ML-KEM:** `crypto/mlkem` in the standard library, ML-KEM-768 and ML-KEM-1024 (FIPS 203).
- **Hybrid public-key encryption:** `crypto/hpke` (present in Go 1.26.0, missing in Go 1.24) implements RFC 9180 and offers `MLKEM768X25519`, `MLKEM768P256`, `MLKEM1024P384` and plain `MLKEM768` and `MLKEM1024`, with AES-256-GCM. This is the ready-made way to "encrypt to an offline key" without writing any cryptography.
- **TLS:** `crypto/tls` with the defaults. `tls.ConnectionState.CurveID` reports which key exchange a connection used, so `aliaszero doctor` could show it.
- **ML-DSA:** not in the Go 1.26 standard library (`go doc crypto/mldsa` reports it missing). `github.com/cloudflare/circl` has `sign/mldsa` (ML-DSA-44, -65, -87) and is already in AliasZero's module graph as an indirect dependency of the OpenPGP library. AliasZero has no use for it in this note, because nothing here needs a new signature.

## Recommendation

1. Keep AES-256-GCM for stored data. Don't add ML-KEM to it.
2. Make sure every hop offers X25519MLKEM768, and have `aliaszero doctor` report the key exchange each outgoing connection used, so an operator can see it instead of trusting it.
3. Move the default master key file out of the database folder, or at least document keeping it out of backups, and look at sealing it to the machine (for example with a TPM) as an option for operators.
4. If AliasZero ever keeps an archive of mail, encrypt it with `crypto/hpke` and `MLKEM768X25519` to a public key whose private half the operator keeps offline.
5. Post-quantum keys for encrypted mail itself (OpenPGP with ML-KEM) are a separate question for user-side encryption, and depend on mail apps supporting them. Not checked here.

## Not finished from the version 2 research

- Live tests of the relay key with Proton Mail, Gmail and Outlook.
- Whether each mail app sends `l=` in its WKD lookup.
- Firefox Relay's handling of encrypted mail (its help pages could not be read).
- Whether a reply sent from Microsoft's encrypted-mail web portal shows only the support address.
- S/MIME at the relay and forward secrecy towards the owner, left out on purpose.
- Post-quantum OpenPGP keys for the relay key.

## Sources

- FIPS 203, ML-KEM: https://doi.org/10.6028/NIST.FIPS.203
- FIPS 204, ML-DSA: https://doi.org/10.6028/NIST.FIPS.204
- NIST SP 800-227, Recommendations for Key-Encapsulation Mechanisms (final, September 2025): https://csrc.nist.gov/pubs/sp/800/227/final
- NIST IR 8547, Transition to Post-Quantum Cryptography Standards (October 2026): https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf
- Cloudflare, post-quantum support by product: https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-cloudflare-products/
- Cloudflare, ML-KEM and ML-DSA in Workers Web Crypto: https://blog.cloudflare.com/workers-ml-kem-ml-dsa-support/
- RFC 9180, Hybrid Public Key Encryption: https://www.rfc-editor.org/rfc/rfc9180.html
- Go 1.26.0 package docs, read with `go doc`: `crypto/mlkem`, `crypto/hpke`, `crypto/tls`

# Third-party notices

AliasZero is MIT licensed. The `aliaszero` server binary is built with the Go modules below, each under its own licence. Their full licence texts are in each module's source, at the version pinned in `go.sum`.

| Module | Version | Licence |
|---|---|---|
| github.com/emersion/go-msgauth | v0.7.1 | MIT |
| github.com/ProtonMail/gopenpgp/v3 | v3.5.2 | MIT |
| github.com/ProtonMail/go-crypto | v1.5.2 | BSD-3-Clause |
| github.com/cloudflare/circl | v1.6.3 | BSD-3-Clause |
| github.com/dustin/go-humanize | v1.1.0 | MIT |
| github.com/google/uuid | v1.6.0 | BSD-3-Clause |
| github.com/quic-go/quic-go | v0.66.0 | MIT |
| github.com/remyoudompheng/bigfft | v0.0.0-20230129092748-24d4a6f8daec | BSD-3-Clause |
| golang.org/x/crypto | v0.60.0 | BSD-3-Clause |
| golang.org/x/image | v0.49.0 | BSD-3-Clause |
| golang.org/x/net | v0.64.0 | BSD-3-Clause |
| golang.org/x/sys | v0.51.0 | BSD-3-Clause |
| golang.org/x/text | v0.45.0 | BSD-3-Clause |
| modernc.org/sqlite | v1.63.0 | BSD-3-Clause, with SQLite itself in the public domain (see its LICENSE-SQLITE and LICENSE-3RD-PARTY.md) |
| modernc.org/libc | v1.80.1 | BSD-3-Clause, with third-party parts listed in its LICENSE-3RD-PARTY.md |
| modernc.org/mathutil | v1.7.1 | BSD-3-Clause |
| modernc.org/memory | v1.12.1 | BSD-3-Clause, with parts under the Go licence and mmap-go's licence |

The Go standard library is BSD-3-Clause.

The JavaScript and Python clients and the examples list their own dependencies in their package files and lockfiles. The React example's build ships the Astryx (MIT) and Figtree (SIL OFL 1.1) licence texts in `dist/licenses/`.

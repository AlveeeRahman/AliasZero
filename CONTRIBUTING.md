# Contributing

Thanks for helping. AliasZero carries other people's mail, so changes are judged first on whether they keep mail flowing and keep the owner's address private.

## Before you start

- **Security problems** go through private reporting, never a public issue. See [SECURITY.md](SECURITY.md).
- **Bigger changes** start as an issue, so we can agree on the approach before you write code.

## Building and checking

You need Go (the version in `go.mod` or newer), Node 20.3 or newer and Python 3.10 or newer.

```
go build ./cmd/aliaszero
scripts/ci.sh
```

`scripts/ci.sh` runs everything: gofmt, go vet, the Go tests, the Worker tests, the JavaScript and Python clients, the examples, the Astryx doctor, the OpenAPI check and a gitleaks scan of the whole git history. The `ci` workflow runs the same script on every pull request, and CodeQL and the OpenSSF Scorecard run alongside it. Run it yourself before you open a pull request. It never talks to Cloudflare, an SMTP provider or a real mailbox.

## Rules the code keeps

- **Nothing stops normal mail.** A new check blocks only a clear attack. Anything that depends on an outside lookup (DNS, WKD, a key server) only warns or logs, and the mail goes through.
- **The owner's address never reaches the customer.** Not in a header, not in the body, not in a log line. Logs mask addresses with `internal/redact`.
- **The Worker signature format stays as it is:** HMAC-SHA256 over `ts\nfrom\nto\nsha256hex(body)`. The Go server and the Worker share a test vector in `internal/server/testdata/signature.json`.
- **Every new defence has a test,** and a line in the ATT&CK and D3FEND table in [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md).
- **New settings are off or safe by default,** documented in `deploy/env.example` and checked by `aliaszero doctor`.
- **No secrets in the repository,** not even in tests. Use obviously fake values and add a test vector's path to `.gitleaks.toml` only when it is public by design.
- **Dependencies** need a licence that fits MIT (MIT, BSD, Apache-2.0, ISC). No AGPL or GPL code.

## Writing

Docs and messages are for people who are not mail experts. Write short, plain sentences, lead with what the reader does, and say which steps are theirs.

## Licence

By contributing you agree that your work is released under the [MIT licence](LICENSE).

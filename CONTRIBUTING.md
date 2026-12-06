# Contributing

Thanks for helping. AliasZero carries other people's mail, so changes are judged first on whether they keep mail flowing and keep the owner's address private.

## Before you start

- **Security problems** go through private reporting, never a public issue. See [SECURITY.md](SECURITY.md).
- **Bigger changes** start as an issue, so we can agree on the approach before you write code.

## Building and checking

You need Go (the version in `go.mod` or newer), Node 22.22.2 or newer (`.nvmrc` has the tested version) and Python 3.10 or newer. The JavaScript test tools need that Node, even though the built JavaScript client runs on Node 20.3.

```
go build ./cmd/aliaszero
scripts/ci.sh
```

To check on a clean machine with exactly the tested versions (Ubuntu 22.04 pinned by digest, Go 1.26.0, Node 22.23.5, Python 3.10), run `scripts/reproduce_clean_env.sh`. It needs Docker, builds `repro/Dockerfile`, runs `scripts/ci.sh` inside it and writes `provenance/clean_env_run.json`. [docs/REPRODUCIBILITY.md](docs/REPRODUCIBILITY.md) explains what it measures.

Python versions are pinned in `clients/python/requirements-dev.lock`. After you change a Python dependency, run `scripts/reproduce_clean_env.sh --refresh-lock`.

`scripts/ci.sh` runs everything: gofmt, go vet, the Go tests, the Worker tests, the JavaScript and Python clients, the examples, the Astryx doctor, the OpenAPI check and a gitleaks scan of the whole git history. The `ci` workflow runs the same script on every pull request, and CodeQL and the OpenSSF Scorecard run alongside it. Run it yourself before you open a pull request. It never talks to Cloudflare, an SMTP provider or a real mailbox.

## Rules the code keeps

- **Nothing stops normal mail.** A new check blocks only a clear attack. Anything that depends on an outside lookup (DNS, WKD, a key server) only warns or logs, and the mail goes through.
- **The owner's address never reaches the customer.** Not in a header, not in the body, not in a log line. Logs mask addresses with `internal/redact`.
- **The Worker signature format stays as it is:** HMAC-SHA256 over `ts\nfrom\nto\nsha256hex(body)`. The Go server and the Worker share a test vector in `internal/server/testdata/signature.json`.
- **Every new defence has a test,** and a line in the ATT&CK and D3FEND table in [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md).
- **New settings are off or safe by default,** documented in `deploy/env.example` and checked by `aliaszero doctor`.
- **No secrets in the repository,** not even in tests. Use obviously fake values and add a test vector's path to `.gitleaks.toml` only when it is public by design.
- **Dependencies** need a licence that fits MIT (MIT, BSD, Apache-2.0, ISC). No AGPL or GPL code.

## Clients stay in step

The Go client in `clients/go` is the reference, because it is the one the maintainer runs with real mail. The TypeScript client in `clients/js` and the Python client in `clients/python` must behave the same way. When you change one client, carry the change to the others in the same pull request:

- [ ] The signature still matches `internal/server/testdata/signature.json` in Go, TypeScript and Python.
- [ ] Field limits, email checks, header cleaning and the honeypot are the same in all three.
- [ ] The handlers (Go `ContactHandler`, the JavaScript handler, the Django view) give the same JSON: `ok`, `status` and field `errors`.
- [ ] Each client has a test for the change, and `scripts/ci.sh` passes.
- [ ] `api/openapi.yaml` and `clients/README.md` describe the new behaviour.

If you use the TypeScript or Python client in a real project, an issue that says how it went helps as much as code.

## Writing

Docs and messages are for people who are not mail experts. Write short, plain sentences, lead with what the reader does, and say which steps are theirs.

## Licence

By contributing you agree that your work is released under the [MIT licence](LICENSE).

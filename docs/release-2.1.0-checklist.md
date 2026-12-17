# Release checklist for 2.1.0

Every line below has its evidence: a test name and its result, a command and its output, or a file. A line without evidence stays open, and the release waits for it. Test results come from `go test -count=1 -v ./...` and `scripts/ci.sh` on the release branch, December 17, 2026.

## Full CI

`bash scripts/ci.sh` on commit 94e3478: 44 of 44 steps PASS, none skipped, exit 0. That covers gitleaks over the whole history, gofmt, go vet, `go test`, the Workers, every client, every example and the platform replay.

## Open

- Live mail over Line between two separate AliasZero owners has not been run. The two-server tests in CI and the lab cover it. This does not block the release.
- A Cloudflare Email Worker that answers 4xx when the server is down has unit tests only. Cloudflare's own retry was not seen live.

## What can't be done, and why

- **Post-quantum DKIM.** DKIM keys are RSA or Ed25519 (`internal/directsend/dkim.go`, "the DKIM key must be RSA or Ed25519"). No mail standard has a post-quantum DKIM algorithm, and receivers would not check one.
- **ML-DSA client certificate on Line.** The client side of the Line handshake stays Ed25519, because receivers, 2.0 servers included, identify the sending server by the Ed25519 key pin it publishes (`internal/line/server.go`, `VerifyPeerCertificate`). Every message over Line is still sealed with design B and carries an ML-DSA-65 signature the receiver checks (`TestSealedMailIsSignedWithMLDSAToo`: PASS).
- **npm publish.** The first publish of `@aliaszero/client` is the maintainer's step on npmjs.com, as is adding the trusted publisher. Everything before it is done (below).

## 1. The eight backends work through one layer

One `aliaszero serve` takes every form through `POST /inbound`. With both an SMTP relay such as Resend and a DKIM key set up, `ALIASZERO_SEND=auto` sends directly when port 25 answers at start and through the relay when it doesn't (`TestAutoFallsBackToTheRelayWhenPort25IsBlocked`: PASS, `TestAutoHasBothWays`: PASS). `docs/V2-BACKEND-COMPAT.md` has the section "One layer for every backend".

| Backend | Way in | Evidence |
| --- | --- | --- |
| WordPress | AliasZero Contact plugin, Contact Form 7, WPForms, Gravity Forms | ci.sh `wordpress`: plugin files parse, plugin zip builds and loads its client, hook tests with fakes |
| Node.js and Express | `clients/js`, `createNodeContactHandler` | ci.sh `node-example`: node:http + Express + dev server |
| Next.js and React | `clients/js` in a route handler | ci.sh `nextjs-example`: `next build` without the secret, ci.sh `react`: jsdom tests and vite build |
| Shopify | Mail route, no code | ci.sh `platforms`: shop and site form mail replayed against the dev server |
| Django, FastAPI, Flask | `clients/python` | ci.sh `python`: pytest, ci.sh `django-example`: `manage.py check` and pytest |
| Laravel and plain PHP | `clients/php` | ci.sh `php` tests with the dev server, ci.sh `laravel`: adapter on Illuminate |
| Static sites | Host form service on the mail route, or a Netlify Function with `clients/js` | ci.sh `netlify-example`: function + dev server, ci.sh `platforms`: Netlify Forms replay |
| Rails | `clients/ruby`, `AliasZero::ContactApp` | ci.sh `ruby`: minitest with the dev server |

## 2. Line with A and B, found through DNS, with fallback

- On by default with an absolute `ALIASZERO_DB_PATH`: `TestLineAndPipeAreOnByDefault`: PASS. The key is made on first start or both turn off: `TestDefaultLineMakesItsKeyOrTurnsOff`: PASS.
- A peer found only through DNS goes over Line and its ML-DSA-65 pin comes from its signed policy: `TestPeerFoundOnlyThroughDNSGoesOverLine`: PASS.
- A receiver that doesn't run AliasZero gets normal mail: `TestNonAliasZeroReceiverUsesNormalPath`: PASS.
- A peer with only the pipe gets sealed mail on the normal path: `TestPipeOnlyPeerGetsSealedNormalPath`: PASS.
- A Line peer that can't be reached gets sealed mail on the normal path: `TestLineUnreachablePeerFallsBackSealed`: PASS.
- A wrong Line key never sends plain text: `TestWrongLineKeyNeverLeaksPlaintext`: PASS.
- `ALIASZERO_LINE=require` never falls back: `TestLineRequireNeverFallsBack`: PASS, `TestRequireModeNeverFallsBack`: PASS.
- Sealed envelope between two servers: `TestSealedEnvelopeBetweenTwoServers`: PASS.
- A and B signed with Ed25519 and ML-DSA-65. A receiver that knows the ML-DSA-65 key refuses Ed25519-signed mail without a valid ML-DSA-65 signature, and judges unsigned sealed mail by DMARC as before: `TestSealedMailIsSignedWithMLDSAToo`: PASS, plus the tests in `internal/pipe/pq_test.go`: PASS.
- ML-DSA-65 Line handshake: `TestPQPinTakesTheMLDSACertificate`, `TestOldClientStillGetsTheEd25519Certificate`, `TestPQPinIsNeverDowngraded`, `TestWrongPQPinFallsBack`, `TestPQKeyIsStableForALineKey`: all PASS.
- Fallback reasons: `TestFallbackDNSError`, `TestFallbackUDPUnreachable`, `TestFallbackUDPTimeoutThenCooldown`, `TestFallbackHandshakeWrongPin`, `TestFallbackHandshakeUnknownClient`, `TestFallbackPQNotMet`: all PASS.
- Mail that couldn't be matched to a DNS key falls back instead of bouncing: commit 6442478.

## 3. Ports

- `ALIASZERO_LINE_LISTEN` takes a UDP address. A bad value is refused with "ALIASZERO_LINE_LISTEN must be a UDP address such as :7443" (`internal/config/config.go`, `TestBadLineValuesNameTheVariable`: PASS).
- `aliaszero pipe setup` prints the SRV record for UDP 7443 and the TLSA record for `_7443._udp`: `TestPipeSetupPrintsRecords`: PASS. Its step 4 says to set `ALIASZERO_LINE_LISTEN=:7443` and open UDP 7443 in every firewall.
- Docs: `docs/V2-LINE.md`, `docs/V2-OWNER-PIPE.md` step 4, `docs-src/version-2.md`, `docs-src/configuration.md`.

## 4. EXTERNAL encryption passes through unchanged

- `TestCustomerEncryptionFromOtherProvidersIsForwardedUnchanged`: PASS.
- `TestEncryptedCustomerMailIsForwardedUnchanged`: PASS.

## 5. Hardening

- Limits per client and on headers: `TestFailedSignaturesAreLimitedButSignedMailIsNot`, `TestBadMetricsTokensAreLimited`, `TestKeyDirectoryMissesAreLimited`, `TestPublicRoutesAreLimitedPerSource`, `TestTheClientAddressComesOnlyFromATrustedProxy`, `TestTheHTTPServerHasEveryTimeoutAndAHeaderLimit`, `TestTheHeaderBlockIsBounded`, `TestAHugeHeaderBlockIsRefusedBeforeTheRelay`: all PASS.
- Line limits: `TestConnectionsPerSourceAreLimited`, `TestHandshakesPerSourceAreLimitedOnlyForVerifiedAddresses`: PASS.
- MIME part limits: `TestPartWalkersStopAtMaxParts`: PASS.
- Fuzz targets with their seeds run in `go test`: `FuzzReadHeader`, `FuzzBuildHeader` and the others listed in `docs/HARDENING.md`: PASS.
- By design: a post with well-formed headers is read and its signature checked even from a client over its limit, so the Worker is never refused when a scanner shares its Cloudflare address (`docs/HARDENING.md`).

## 6. Wishes kept from earlier releases

- Any address on the domain routes, Subject start works, and replies from Outlook, Proton Mail, Gmail and Apple Mail go out: they were tested live on 2.0, the relay code changed since then only for the header and MIME limits (`git diff --stat origin/main -- internal/relay`: 11 files, 290 lines, mostly tests), and its tests pass in `go test ./internal/relay`.
- The owner's address stays hidden: `TestLogsNeverHoldTokensOrCustomerAddresses`, `TestPlainReplyToAForwardNeverReachesTheCustomerFromTheOwner`: PASS.
- Spamhaus on by default: `TestSpamhausIsOnByDefault`: PASS.
- The README opens with the tribute to Dr. Hee-Yong Kwon: `README.md` line 1.
- No real addresses or infrastructure: `git diff` of the branch searched for real mail domains and host names, no hits. ci.sh `gitleaks over the git history`.

## 7. Versions and docs

- 2.1.0 in `clients/js/package.json`, `clients/python/pyproject.toml`, `clients/php/src/Version.php`, `clients/ruby/lib/aliaszero/version.rb`, `clients/go/client.go`, the WordPress plugin header and `docs-src/conf.py`.
- The Go client has no 2.1.0 module tag, because a Go module tag of v2 or later needs a `/v2` module path.
- `CHANGELOG.md` and `docs-src/release-notes.md` have a 2.1.0 section.
- Docs site rebuilt with `sh docs-src/build.sh`: "17 pages, every internal link and anchor found". `docs/docs/_static/documentation_options.js` reads `VERSION: '2.1.0'`.

## 8. npm

- `npm pack` in `clients/js`: `aliaszero-client-2.1.0.tgz`, 19 files, 12.7 kB, only `dist/`, `README.md`, `LICENSE` and `package.json`.
- Installed from the tarball in an empty project: version 2.1.0, the main, `/node` and `/browser` entry points import.
- Secret scan of the unpacked tarball: gitleaks 8.30.1 "no leaks found", and no real mail domains.
- `.github/workflows/npm-publish.yml`: started by hand only, `id-token: write`, npm 11.21.3 on Node from `.nvmrc`, typecheck and tests, then `npm publish --provenance --access public`. Started from the `v2.1.0` tag, it also checks that the tag matches the package version. Started from a branch, it skips that check.
- `@aliaszero/client` is not on npm yet (`npm view` answers E404).

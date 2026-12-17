# Limits against scanners and floods

AliasZero 2.1 adds limits that make automated scanners slow and keep a flood from using up memory. None of them refuses a correctly signed post from the Email Worker. This page says what each limit does and what you may need to set.

## What you may need to set

If Caddy or another proxy on the same host passes requests to AliasZero, every request reaches AliasZero from `127.0.0.1`. AliasZero does not limit requests from its own host, so the limits per client only work when you tell it which proxy to believe:

```
ALIASZERO_TRUSTED_PROXIES=127.0.0.1,::1
```

AliasZero then reads the client from `X-Forwarded-For`, from the right, and stops at the first address that is not a listed proxy. A client can't pick its own address by sending that header, because the header is only read when the request came from a listed proxy. Leave the setting empty if nothing sits in front of AliasZero. A range that holds every address, such as `0.0.0.0/0`, is refused.

Nothing else needs a setting. The numbers below are fixed in the code.

## HTTP

| What | Limit | Answer past it |
| --- | --- | --- |
| Failed signatures and wrong metrics tokens, per client | 10, then 1 every 30 seconds | 429 |
| Key directory, pipe policy and health check, per client | 60, then 1 a second | 429 |
| Key directory lookups for addresses the relay does not serve, per client | 20, then 1 every 30 seconds | 429 |
| Request line and headers | 64 KiB | 431 |
| `X-AliasZero-From` and `X-AliasZero-To` | 1024 bytes of UTF-8, no control characters | 400 |
| Message header block | 1 MiB | 422, the Worker bounces the mail |
| Idle connection | 60 seconds | closed |

The body limits from 2.0 stay: 25 MiB a message, 30 seconds for a body to arrive, and a shared budget for bodies whose signature has not been checked yet.

A post with well-formed headers is always read and its signature checked, even from a client that is over its limit. The Worker reaches you from Cloudflare's addresses, which other people's Workers share, so a scanner on the same address must never keep your mail out. Only failures count, and a failure past the limit gets 429 instead of 401.

The key directory answers whether an address has a key, so it could be used to try names. Misses are limited much harder than hits, so mail apps that look up your real addresses are not slowed.

## Line (QUIC)

| What | Limit | Answer past it |
| --- | --- | --- |
| Open connections, per address (per /64 for IPv6) | 16 | connection refused |
| New connections, per address | 30, then 1 every 2 seconds | connection refused |
| New connections before the address must prove itself | 10, then 1 a second, or 8 open | QUIC Retry |
| Refused messages on one connection | 16 | connection closed |
| Envelope addresses | UTF-8, no spaces or control characters | 553 |
| Message header block | 1 MiB | 550 |

A QUIC Retry costs a real peer one extra round trip and stops a spoofed address from using up another address's limits. A peer keeps one connection and sends to addresses that exist, so it stays far below these numbers. A sender that is refused falls back to SMTP as before.

The owner pipe looks up the sender's domain for a key it does not know. A name that is not a host name is not looked up at all, and the cache of answers holds at most 10000 domains.

## Messages

| What | Limit | What happens |
| --- | --- | --- |
| MIME parts in an owner's reply, all depths together | 1000 | refused, the owner is told to send fewer attachments |
| MIME parts read for the preview in a held-mail note | 1000 | no preview |
| MIME parts fixed for a 7-bit or long-line server | 1000 | sent as it is |

A 25 MiB message can hold hundreds of thousands of tiny parts or one huge header. Before these limits such a message could make the server allocate several gigabytes.

## Fuzz tests

The parsers have Go fuzz tests. Run one for a minute with:

```
go test -run='^$' -fuzz=FuzzFix -fuzztime=60s ./internal/mimefix
```

The targets are `FuzzFix` (internal/mimefix), `FuzzReadHeader` and `FuzzReadReply` (internal/line), `FuzzParsePolicy`, `FuzzParseSignal` and `FuzzHostName` (internal/pipe), and `FuzzParse`, `FuzzScrub`, `FuzzMessageIDs`, `FuzzBuildHeader`, `FuzzWords` and `FuzzHTTPSLinks` (internal/relay). Inputs that once failed are kept under `testdata/fuzz` and run with every `go test`.

# Limits against scanners and floods

AliasZero 2.1 adds limits that make automated scanners slow and keep a flood from using up memory. None of them refuses a correctly signed post from the Email Worker. This page says what each limit does and what you may need to set.

## What you may need to set

If Caddy or another proxy on the same host passes requests to AliasZero, every request reaches AliasZero from `127.0.0.1`. AliasZero does not limit requests from its own host, so the limits per client only work when you tell it which proxy to believe:

```
ALIASZERO_TRUSTED_PROXIES=127.0.0.1,::1
```

AliasZero then reads the client from `X-Forwarded-For`, from the right, and stops at the first address that is not a listed proxy. A client can't pick its own address by sending that header, because the header is only read when the request came from a listed proxy. Leave the setting empty if nothing sits in front of AliasZero. A range that holds every address, such as `0.0.0.0/0`, is refused.

Nothing else needs a setting. The limits are fixed in the code.

## What is limited

- **HTTP:** failed signatures, the key directory, the pipe policy and the health check are limited per client, and a client over its limit gets 429. The request line, the headers, the from and to fields and the message header block have size limits, and idle connections are closed.
- **Line (QUIC):** open and new connections are limited per address, a new address may have to prove itself with a QUIC Retry first, and a connection that keeps sending refused messages is closed. A sender that is refused falls back to SMTP as before.
- **Messages:** the number of MIME parts read in an owner's reply and in a held-mail preview is capped, so a crafted message can't make the server use a lot of memory.

A post with well-formed headers is always read and its signature checked, even from a client that is over its limit. The Worker reaches you from Cloudflare's addresses, which other people's Workers share, so a scanner on the same address must never keep your mail out. Only failures count. Misses in the key directory are limited much harder than hits, so mail apps that look up your real addresses are not slowed.

## Fuzz tests

The parsers have Go fuzz tests. Run one for a minute with:

```
go test -run='^$' -fuzz=FuzzFix -fuzztime=60s ./internal/mimefix
```

The targets are `FuzzFix` (internal/mimefix), `FuzzReadHeader` and `FuzzReadReply` (internal/line), `FuzzParsePolicy`, `FuzzParseSignal` and `FuzzHostName` (internal/pipe), and `FuzzParse`, `FuzzScrub`, `FuzzMessageIDs`, `FuzzBuildHeader`, `FuzzWords` and `FuzzHTTPSLinks` (internal/relay). Inputs that once failed are kept under `testdata/fuzz` and run with every `go test`.

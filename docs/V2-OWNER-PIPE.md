# Internal encryption: sealed mail between AliasZero servers

AliasZero has two kinds of encryption, and this page names them the same way everywhere:

- **External encryption** is when the person writing encrypts the mail themselves, with Outlook, Proton, S/MIME, PGP or anything else. AliasZero passes it on untouched.
- **Internal encryption** is AliasZero's own feature, on this page. It has two parts: **A, trusted keys through DNS** (each server publishes its keys so others can find and check them) and **B, the sealed envelope** (the mail is sealed so only the receiving AliasZero server can open it). The code and settings call it the owner pipe (`ALIASZERO_PIPE`).

Mail can carry both at once: an externally encrypted mail is sealed again by internal encryption and arrives byte for byte.

When two people each run AliasZero on their own domain, mail between them can travel sealed. Only the receiving AliasZero server can open it, whether it leaves by AliasZero's own direct delivery or through the optional Cloudflare relay. The pipe works both ways: each server publishes its own keys, so neither owner has to add the other by hand.

Since 2.1.0 it is on by default (set `ALIASZERO_PIPE=off` to turn it off), and mail to anyone who does not run it goes exactly as before.

## Set it up

You need a running AliasZero, a domain you can add DNS records to, and a way to serve one small file over HTTPS. Run:

```
sudo aliaszero pipe setup
```

It makes this server's Line key (if it has none yet) and a sealing key, writes the policy file, and prints everything to publish, with your own domain filled in. On a new server that has no settings file yet, give it the details:

```
sudo aliaszero pipe setup --domain mail.example --line-key /etc/aliaszero/line.key --dir /var/lib/aliaszero/pipe
```

Then do the steps it prints, in order:

1. Since 2.1.0 the pipe is on by default. If your settings file sets `ALIASZERO_PIPE` or `ALIASZERO_LINE`, add `ALIASZERO_PIPE=on` and `ALIASZERO_LINE_KEY=...` and restart the service.
2. Publish one TXT record, `_aliaszero.<your domain>`, with the value printed. It tells other servers that you publish a policy.
3. Make `https://aliaszero.<your domain>/.well-known/aliaszero.txt` reach this server, with a TLS certificate for that name. The service serves the file itself once the pipe is on. If you would rather host it elsewhere, copy the printed file there. Redirects are not followed.
4. To also take mail over Line (QUIC): Line already sends in `prefer` mode by default since 2.1.0. Set `ALIASZERO_LINE_LISTEN=:7443`, open UDP port 7443 in every firewall in front of the server (the host's own and your cloud provider's), and publish the SRV record printed. If your zone is signed with DNSSEC, also publish the TLSA record printed.
5. Check it from any AliasZero, yours included: `aliaszero pipe check <your domain>`. `aliaszero doctor` also checks the keys, the policy file and the TXT record.

A web developer can do steps 2 and 3 from the printed output alone. An agent can run the same commands and read the same output.

## Day to day

Nothing. The service makes a new sealing key 10 days before the old one expires and rewrites the policy file itself. The TXT record does not need to change, because other servers fetch the policy again at least once a day. `sudo aliaszero pipe rotate` makes a new sealing key at once, for example if you think one was copied. Old sealing keys are deleted 10 days after they expire, so a copy of the server taken after that cannot open sealed mail that someone recorded on the way. A sealing key made by an older version that lasts longer than 30 days is no longer published from the first start after an upgrade, and a new 30-day key takes its place. It still opens mail sealed to it until it is deleted.

## What happens to a message

When your server sends to another domain:

1. It looks up `_aliaszero.<their domain>` and fetches their policy. No record means mail goes as before. A failed lookup, or a "no record" answer that your validating resolver did not vouch for, is not taken as "no record": when their Line SRV and TLSA records are DNSSEC signed, or can't be checked either, the mail waits and is tried again, and this is logged.
2. When their policy names a sealing key your server trusts, the message is sealed in the envelope (part B) to that key with HPKE (RFC 9180): ML-KEM-768 with X25519, HKDF-SHA256 and AES-256-GCM. It is signed with your Line key.
3. If both servers have Line turned on and theirs publishes an SRV record, the sealed message goes straight to their server over Line, checked against their published Line key. Otherwise, or when Line falls back to SMTP, the same sealed message goes as an ordinary mail with one attachment, by direct delivery or the optional relay.

When a sealed message reaches your server, it is opened before the relay sees it. The server checks that it was sealed for your domain, that it names the same sender inside and out, and that it is less than 7 days old. When the sender's domain publishes a Line key, the message must be signed with it, and an unsigned one is refused. When the sender's domain publishes no key, the server keeps the Authentication-Results header that Cloudflare added to the outer mail, and only when it says DMARC passed for that domain. A message without that is refused. When the sender's keys can't be looked up just now, the message gets a temporary error and the sender tries again. When its signature does not check with the key your server holds for the domain, the domain may have just changed its key: your server looks it up once more and takes the message if the new key checks, and otherwise answers with a temporary error, never a bounce. The Line listener looks a key up once more in the same way. A copy of a sealed message that was already opened is dropped, also after a restart, since the list of opened messages is kept in the database until they are too old to be taken anyway. Then it goes through the relay like any other mail. If anything does not match, the message is refused with one short reason. The detail goes only to your own log, so the sender cannot use refusals to test guesses about the seal.

## How a key is trusted (part A)

In this order, first match wins:

1. A pin you set by hand in `ALIASZERO_LINE_PEERS`.
2. DANE: a TLSA record checked by a DNSSEC validating resolver on your own server (or the one in `ALIASZERO_PIPE_RESOLVER`). The SRV record that names the Line server and the TLSA record are trusted only when the resolver says it validated both. When DANE and the HTTPS policy name different keys, or the signed zone gives a bad answer, mail to that domain waits and is tried again, and is never sent unsealed. A pin you set by hand is not held up by DANE.
3. The HTTPS policy, trusted through the TLS certificate of `aliaszero.<their domain>`, the same way MTA-STS (RFC 8461) works.

The sealing key is used only when the policy names the same Line key that won above, and it is signed by that key. A policy is kept for as long as it says (one day by default). If a later fetch fails, or the TXT record can't be looked up or seems to be gone, the kept policy is used until it runs out, so someone blocking DNS or the fetch cannot quietly switch sealing off for a domain you already know. Kept policies are saved on disk, so this also holds right after a restart or an upgrade.

## Settings

| Setting | Values | What it does |
|---|---|---|
| `ALIASZERO_PIPE` | `off`, `on` (default since 2.1.0 when `ALIASZERO_LINE` is unset too) | Seals mail to servers that publish a policy, opens sealed mail sent to you, and serves your policy file. |
| `ALIASZERO_PIPE_DIR` | absolute path, default `pipe` next to the database | Where sealing keys (`seal-*.key`, mode 600) and policy files are kept, and the policies fetched from other domains (`known/`). |
| `ALIASZERO_PIPE_RESOLVER` | `host:port` | A DNSSEC validating resolver for DANE, on this machine (a loopback address). Another address is refused unless `ALIASZERO_PIPE_RESOLVER_REMOTE=on` says the path to it is secured, because the resolver's "validated" flag is not protected on the network (RFC 7672 section 2.1.1). Up to three can be listed, comma separated, and the next is asked when one gives no answer or SERVFAIL, so a second validating resolver on this machine (such as a second Unbound on `127.0.0.1@5353`) keeps pipe mail moving while the first is down. Every one must validate, and `aliaszero doctor` checks each. When empty, the first loopback resolver in `/etc/resolv.conf` (such as 127.0.0.1) is used if there is one. Without one, DANE is skipped and the HTTPS policy still works. While none of them answers, mail to and from domains that use internal encryption waits and is tried again, and other mail is not affected. |
| `ALIASZERO_LINE_KEY` | absolute path, default `line.key` next to the database | Needed with the pipe on, even when Line itself is off, because it signs your policy and your sealed mail. |

With the pipe on, the Line listener also takes keys that are not in `ALIASZERO_LINE_PEERS`. It then accepts each message only when the sender's domain publishes that key, and refuses it otherwise. With `ALIASZERO_LINE=require`, mail to servers found this way also never falls back to SMTP. With `ALIASZERO_LINE_FALLBACK=protected` (the default), Line falls back to SMTP only for peers whose mail stays protected: MTA-STS in enforce mode, DANE, or, with the pipe on, a sealing key this server trusts. A fallback of that last kind always goes sealed. If sealing fails, the message waits and is tried again, and it is never sent plain.

## What it does not protect

- The outer From and To stay readable, because SMTP needs them to deliver the mail. The subject and body are sealed, and the sealed part is padded so messages of close sizes look the same size.
- The receiving AliasZero opens the mail to remove the owner's address, as it does with all mail. It then passes it on to the owner's mailbox, and the owner's mailbox provider can read it, as it can today. If that server uses the optional Cloudflare relay, Cloudflare can read it on that last step too. Only the trip between the two AliasZero servers is sealed.
- Since 2.1.0 every signature in the pipe is a pair: Ed25519 and ML-DSA-65 (NIST FIPS 204), so a forger has to break both. The sealing itself is post-quantum hybrid. The Line client certificate stays Ed25519.
- Without DNSSEC, trust rests on the TLS certificate of `aliaszero.<domain>`. Someone who controls the domain's DNS can get a certificate for that name and publish a fake policy, also in place of one your server keeps, the same way MTA-STS can be replaced. Publishing DANE is what protects against this. When a kept policy's Line key changes without DANE, the service logs a warning and sends the owner a note.
- The first time your server meets a domain that publishes no signed DANE records, someone who blocks the policy fetch makes that mail go unsealed. The service logs a warning and counts it in the daily pipe line of its log. After that the kept policy protects you until it runs out. For a domain with signed DANE records, the mail waits instead.
- Only owners who run AliasZero with the pipe on get sealed mail.
- A sealed message stays readable to anyone who later gets the receiving server's sealing key while that key exists, that is up to 30 days plus 10. There is no forward secrecy per message.

## Not checked yet

These points could not be checked against a primary source and are UNVERIFIED:

- With `ALIASZERO_SEND=relay` (the default) the next hop is the SMTP relay over TLS. With `direct`, AliasZero delivers itself and requires STARTTLS on every hop it controls. REQUIRETLS (RFC 8689) on later hops is not set.
- UNVERIFIED: how the optional Cloudflare relay and the mail servers on the way treat a sealed attachment of type `application/aliaszero-sealed`. If one changes or strips it, the receiving server refuses the message.
- UNVERIFIED: whether Proton runs its diverted-ECDH forwarding in production.

The claim that no SMTP-over-QUIC draft exists and that no other mail system does what this pipe does rests only on our own searches in December 2026, not on proof that none exists.

The sealed envelope follows the lessons of IACR ePrint 2026/1911 (CCS 2026) on encrypted mail forwarding: authenticated encryption only, both domains bound into the seal, and no detail in refusals.

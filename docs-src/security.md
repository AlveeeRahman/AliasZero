# Security

AliasZero makes three promises:

1. Nobody else can send as support. Only your mailboxes, proven by an aligned DKIM signature, can make the relay send.
2. Your private address never reaches a customer. It stays out of headers, quotes, signatures and logs.
3. Customer data stays private at rest. Addresses and names are sealed in the database.

This page says how the code keeps each promise, and where it stops. The repository's `SECURITY.md` says how to report a problem privately.

```{image} ../docs/images/workflow/trust-boundaries.png
:alt: Where each check happens. Mail crosses four zones, top to bottom. The internet: anyone can write to support@, and nothing there is trusted. MX records point to Cloudflare Email Routing. Cloudflare: Email Routing checks spam and DMARC and hands the mail to the Email Worker, which posts only to an https address with a secret of at least 32 characters. The post is signed with HMAC-SHA256, made in the last 5 minutes, each signature used once, and Caddy lets in Cloudflare's addresses only. Your server: AliasZero listens on 127.0.0.1:8090 with only /aliaszero/inbound open to the web, the database is sealed with AES-256-GCM, its key is in an encrypted system credential away from the database, and settings are in /etc/aliaszero/env, mode 0640. Inside your server, optional: the mail shield runs in a locked process of its own that gets one mail, no settings and no keys, has a time limit and a fixed amount of memory, can't open files on Linux 5.13 and newer, and can't open network connections from Linux 6.7. SMTP goes over TLS 1.2 or later, and a reply needs aligned DKIM. Your mail accounts: your SMTP provider sends as your domain, or AliasZero delivers the mail itself, and only your owner mailboxes can write as support@. Beside them, optional: the scan room, a second machine of yours reached over SSH from your server only. It opens documents the shield can't build again, each in a gVisor container of its own with no network and no key, thrown away afterwards. Only pixels come back, and AliasZero makes a new PDF from them. Out of reach: a taken-over mailbox, Cloudflare account, SMTP provider or server. Use two-step sign-in on each.
:width: 100%
```

An SMTP relay is the default way to send. AliasZero can instead sign and deliver mail itself on port 25, over TLS, from your server or through your exit server ([Sending mail](sending.md)). [Mail shield](mail-shield.md) explains the two optional parts, the shield's locked process and the scan room.

## Who it plans for

| Who | What they can do |
| --- | --- |
| Any outsider | Send mail to `support@` or to a reply address they learned, and post to your website's contact form. |
| A customer | Keep copies of your signed replies and try to send them again. |
| Someone on a network hop | Read or change traffic on any hop that isn't TLS. |
| Someone who takes over your mailbox, Cloudflare, the host or the exit server | Out of scope for the relay. Turn on two-step sign-in everywhere and keep your keys private. |

## What the code does

Each line below is something the code does, with the folder that does it.

### Only you can send as support

In `internal/relay`:

- A reply goes out only when its From is one of your owner mailboxes and it carries a valid DKIM signature from that mailbox's own domain.
- A reply must have exactly one From and no repeated signed headers, so a second From can't ride on someone else's signature.
- Your provider's DKIM signature must cover Date, Message-ID and To. The reply address or start address must be in the signed To, or in a Cc the signature covers. So nobody can move a signed copy to another conversation by adding an unsigned To or Cc.
- Outlook.com and Microsoft 365 don't sign To. Their replies are accepted with the reply address in To or Cc alone, and only when Microsoft made the signature. That gives up the protection above for Outlook replies. `ALIASZERO_ALLOW_OUTLOOK=0` refuses them. Their mail to a start address waits for your confirmation.
- Each owner mail goes out once. Its Message-ID is recorded right before the send, so two copies arriving at the same moment can't both pass. The record is kept 30 days, longer than the 7 day window, even when `ALIASZERO_KEEP_DAYS` is shorter.
- A reply older than 7 days, or dated more than a day ahead, is refused.
- The server reads only the `Authentication-Results` header that Cloudflare adds, from `mx.cloudflare.net`. A copy the sender wrote in is ignored.

### Your address stays private

In `internal/relay`:

- The message a customer gets is rebuilt from scratch. Only the MIME headers survive, and threading ids are mapped to ids the customer has already seen.
- Your owner addresses are replaced with the support address in quotes and signatures, and your name in quote lines with the support name. This covers attached contact cards, calendar files and attached emails too. `ALIASZERO_LEAK_POLICY=block` refuses such a reply instead.
- A signed reply goes out unsigned. That covers PGP/MIME, inline PGP and S/MIME with a separate signature. The signature, its certificate and any attached public key are left out, because they would tie the reply to your address. The signed text is checked and rewritten like any other. Proton Mail's "Attach public key" file is left out the same way.
- A reply is refused when an attached file, or a block of encoded text in it, shows your private address: in the file's text or properties, a picture's text fields, or the text a PDF prints. A file can't be rewritten without breaking it.
- An opaque S/MIME message (`smime.p7m`) can't be taken apart, so it is refused when it names your private address.
- A reply with a part AliasZero can't decode, or with Outlook's `winmail.dat`, is refused. An encrypted reply the relay can't open is refused too, because it can't be checked. `ALIASZERO_ENCRYPTED_REPLIES=pass` lets it through unchanged. A reply encrypted to the relay's own key is opened and checked like any other. See [Encryption](encryption.md).

### Every hop is checked

In `internal/server`, `workers/inbound` and `internal/smtpout`:

- The Worker signs each post with HMAC-SHA256 over a timestamp, the envelope and a hash of the body. The server accepts it only within 5 minutes and remembers each signature, so a captured post can't be sent again.
- The Worker posts only to an `https` address, with a secret of 32 characters or more. It never follows a redirect.
- When the server can't be reached, the Worker by default tells the sender's server to try again later. No copy reaches your inbox without a `reply+` address unless you choose `forward-unsafe`.
- Outgoing mail needs TLS 1.2 or later and a certificate that passes the checks (MTA-STS and DANE where published, with direct delivery). Without it, the mail waits and is never sent in clear.
- Posts that are too large or badly formed are refused before or while the body is read.
- A per-customer hourly limit and a daily send cap stop floods.

### Stored data is sealed

In `internal/seal`, `internal/store` and `internal/redact`:

- Customer addresses, names and reply tokens are sealed in SQLite with AES-256-GCM, using keys made with HKDF, and found again by a blind index.
- Message bodies and subjects are stored only for mail that is held or waiting, and always sealed. A start mail held for your confirmation goes once it is sent, or at the next daily clean-up after its 24 hour hold ends. A customer's mail held for your decision and an original the [mail shield](mail-shield.md) kept go after 30 days. Mail in the queue, when AliasZero delivers it itself, goes once it is delivered or given up.
- Logs mask addresses and tokens.

### Contact forms are safe by default

In `clients/`:

- The secret never reaches the browser. The test run builds the React example and fails if the secret shows up in the bundle.
- Every client strips line breaks and control characters from names, addresses and subjects, so a form can't add mail headers.
- Forms carry a hidden honeypot field, and the Go handler refuses posts from other sites unless you list them.

### The code itself is watched

In `.github/` and `scripts/ci.sh`:

- Every GitHub Action is pinned to a commit. Dependabot watches the Go modules, the client packages and the Actions. CodeQL and the OpenSSF Scorecard run on every push to `main`.
- gitleaks scans the whole git history. Go fuzz tests cover the relay, the PGP code and log masking.
- Releases carry `SHA256SUMS`, signed with ML-DSA-87 (`SHA256SUMS.sig`), and `aliaszero verify-release --pub release-signing.pub SHA256SUMS` checks it against the public key in the repository.

The [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/AlveeeRahman/AliasZero) grades how safely a project is built and kept. For today's score and each check, open the viewer. Checks that stay at 0 need project history rather than code: the repository's age, reviewed pull requests, and an OpenSSF Best Practices badge.

## The maths behind it

Each formula below is what the code computes, with the file that computes it.

Some notation first. $\Vert$ joins two byte strings end to end. $\text{hex}$, $\text{b32}$ and $\text{b64}$ write bytes as text. $R_n$ is $n$ fresh bits from the operating system's random source (Go's `crypto/rand`). $\langle\text{LF}\rangle$ is a newline.

### 1. The reply token

File: `internal/relay/relay.go`

Each conversation gets its own reply address, $\texttt{reply+}t\texttt{@example.com}$, with

$$
t = \text{b32}_{\text{lower}}\big(R_{104}\big)\big[1..20\big]
$$

The server draws 13 random bytes, which is 104 bits. Base32 spends 5 bits per letter, so the first 20 letters keep exactly $20 \times 5 = 100$ bits. The letters are lower case, because some mail systems change the case of the part before the `@`.

The token is how a reply finds its customer, so two conversations must never share one. With $N$ conversations, the birthday bound gives the chance that any two tokens are equal:

$$
P_{\text{same}} \le \binom{N}{2} \cdot 2^{-100} < \frac{N^2}{2^{101}}
$$

For a million conversations that is below $4 \times 10^{-19}$. Guessing a token gains a stranger nothing either, because a reply also has to pass the check in part 3.

### 2. The Worker's signature

Files: `workers/inbound/worker.js` and `internal/server/server.go`

The Worker posts every message to the server with this signature:

$$
\sigma = \text{HMAC-SHA256}\Big(K,\ ts \Vert \langle\text{LF}\rangle \Vert f \Vert \langle\text{LF}\rangle \Vert r \Vert \langle\text{LF}\rangle \Vert \text{hex}\big(\text{SHA-256}(B)\big)\Big)
$$

$K$ is the shared secret `ALIASZERO_SECRET`, 32 characters or more. $ts$ is the Unix time in seconds. $f$ and $r$ are the envelope sender and recipient, and $B$ is the raw message. The server accepts the post only when all three of these hold:

$$
\big|t_{\text{now}} - ts\big| \le 300\ \text{s}, \qquad \sigma = \sigma_{\text{expected}}, \qquad \sigma \notin S
$$

The HMAC ties the body, the sender and the recipient together. Changing any byte of them changes $\sigma$, and without $K$ nobody can make a valid one. The comparison uses `hmac.Equal`, which takes the same time no matter how many characters match, so timing tells an attacker nothing.

The 300 second window makes an old captured post useless. $S$ is the set of signatures seen recently, and it closes the window itself. A signature stays in $S$ until it is at least 600 seconds old, twice the window, so a copy sent again inside the window is already in $S$. It is answered as a duplicate and nothing more is done. $S$ holds at most 20,000 signatures. When it is full of fresh ones, the server answers "busy" rather than forget one early, and the Worker falls back as it does when the server is down.

### 3. Proving a reply is yours

Files: `internal/relay/auth.go` and `internal/relay/relay.go`

A reply from mailbox $m$, whose From domain is $d_F$, goes out only when

$$
m \in O \ \wedge\ \exists\, v :\ \text{valid}(v)\ \wedge\ \texttt{from} \in h(v)\ \wedge\ \text{aligned}(d_v, d_F)
$$

$O$ is your list of owner mailboxes, `ALIASZERO_OWNERS`. $v$ runs over the DKIM signatures on the message. $h(v)$ is the list of headers that $v$ signs, and $d_v$ is its signing domain. Alignment follows DMARC's relaxed rule:

$$
\text{aligned}(a, b) \iff a = b\ \ \vee\ \ \big(\text{the shorter of } a, b \text{ contains a dot}\ \wedge\ \text{the longer ends in "." followed by the shorter}\big)
$$

So `mail.example.com` aligns with `example.com`, and `com` aligns with nothing.

Your mail provider makes a DKIM signature with a private key that only it holds. The server checks it against the public key the provider publishes in DNS for $d_v$. A stranger can copy your From address but can't make a valid signature for your domain, so $\text{valid}(v)$ fails for them. This check is on by default, with `ALIASZERO_REQUIRE_DKIM=true`.

Three more rules stop a signed reply from being used twice or in the wrong place.

The right conversation. The signature must cover Date, Message-ID and To:

$$
\texttt{date}, \texttt{message-id}, \texttt{to} \in h(v)
$$

This conversation's reply address must sit in a header the signature covers: the To, or a Cc when $\texttt{cc} \in h(v)$. A reply must also hold exactly one From, and none of Sender, Reply-To, To, Cc, Bcc, Date, Message-ID, In-Reply-To, References, Subject, Mime-Version, Content-Type or Content-Transfer-Encoding more than once. So To and Cc each appear once, and a name in $h(v)$ covers that one copy.

How the big providers sign:

- Gmail and Proton sign To and Cc.
- iCloud signs To but not Cc. An iCloud reply with a Cc goes out as long as the reply address is in To.
- Outlook.com and Microsoft 365 sign Date and Message-ID but never To. Outlook.com signs `From:Date:Subject:Message-ID:Content-Type:MIME-Version:X-MS-Exchange-SenderADCheck`.

Replies from Microsoft are accepted by default when Microsoft made the signature. That means the signing domain is `outlook`, `hotmail`, `live` or `msn` at `.com` or a country domain, or it ends in `.onmicrosoft.com`, or its selector record `s._domainkey.d` is a CNAME into `.onmicrosoft.com` or `.dkim.mail.microsoft`. The last one is how Microsoft 365 signs for your own domain. For those replies the reply address only has to be in To or Cc. `ALIASZERO_ALLOW_OUTLOOK=0` turns this off.

`ALIASZERO_ALLOW_UNSIGNED_TO=1` gives every other provider that doesn't sign To the same rule. Either way there is a risk. Someone who holds a recent signed mail of yours from such a provider and one of your secret reply addresses can send that mail there while its Date is inside the 7 day window. Start addresses aren't secret, so a start mail from such a provider is held until you answer a note about it. See [Concepts](concepts.md#outlook-and-start-addresses).

A signature with no `t=` tag is fine. When it has one, the signature must be no older than 7 days too.

Recent. The reply's Date header must fall inside this window:

$$
-24\ \text{h} \le t_{\text{now}} - t_{\text{Date}} \le 7\ \text{d}
$$

Once only. The key is $k = \text{Message-ID}$. When the reply has none, the key is

$$
k = \texttt{sha256:} \Vert \text{hex}\big(\text{SHA-256}(\text{raw message})\big)
$$

A reply whose $k$ is already stored for this conversation is not sent again. One stored under another conversation is refused.

### 4. Threading without your ids

Files: `internal/relay/relay.go` and `internal/relay/message.go`

Every reply AliasZero sends to a customer gets a fresh id, $\langle \text{hex}(R_{128}) \texttt{@example.com} \rangle$, so your provider's ids never leave. The store keeps a map $\mu$ from each id it has seen to the id the customer got, filed under the conversation's token $t$. When your reply lists ids $m_1, \dots, m_k$ in References and In-Reply-To, the customer's copy carries

$$
\text{References}' = \big(\, \mu(m_i)\ :\ \text{token}(m_i) = t \,\big)
$$

in the same order, with repeats removed. Ids from other conversations, and ids the customer never saw, are dropped. In-Reply-To becomes $\mu$ of the id you answered. When that id is unknown, it becomes the last id this conversation sent, and that id is added to the end of References too. The customer's mail app sees only ids it has seen before, so the answer joins the thread.

### 5. Sealing the database

Files: `internal/seal/seal.go` and `internal/store/store.go`

One 32 byte master key $M$ is kept apart from the database, in the encrypted system credential `/etc/aliaszero/data-key.cred`. Without `systemd-creds` it is in `/etc/aliaszero/data.key`, and `ALIASZERO_DATA_KEY` can hold it too. It gives two keys through HKDF ([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)) with SHA-256. No salt is passed, which HKDF treats as 32 zero bytes:

$$
K_{\text{enc}} = \text{HKDF}\big(M,\ \text{"aliaszero column encryption v1"}\big), \qquad K_{\text{idx}} = \text{HKDF}\big(M,\ \text{"aliaszero blind index v1"}\big)
$$

The two labels give two independent 32 byte keys, so the encryption key and the index key are never the same. Reply tokens, customer names, customer addresses and outgoing Message-IDs are each stored as

$$
\texttt{az1:} \Vert\ \text{b64}\Big(n \Vert \text{AES-256-GCM}_{K_{\text{enc}}}\big(n,\ p,\ ad\big)\Big), \qquad n = R_{96}
$$

$p$ is the value. $ad$ names its row and column, for example `thread:<row id>:customer_addr`. GCM checks $ad$ when it decrypts, without storing it, so a value copied into another row or column fails to open.

The server still has to find a conversation by its token or by a customer's address without decrypting every row. Those columns also get a blind index:

$$
I(\kappa, v) = \text{hex}\Big(\text{HMAC-SHA256}\big(K_{\text{idx}},\ \kappa \Vert \texttt{0x00} \Vert v\big)\Big)
$$

$\kappa$ names the kind of value, such as `token`, so the same text in two columns never gives the same index. Someone with only the database file sees random-looking strings, and testing a guess needs $K_{\text{idx}}$. Someone with the running server and its key can read everything, as the server itself must.

Because $n$ is random, two seals could in theory draw the same nonce. NIST [SP 800-38D](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf), section 8.3, keeps that risk negligible by capping random-nonce GCM at $2^{32}$ encryptions per key. Even at 10,000 sealed values a day, $2^{32}$ is more than a thousand years away.

### 6. Limits

Files: `internal/relay/relay.go`, `internal/config/config.go` and `internal/store/store.go`

A new message from customer $c$ is accepted while

$$
\#\{\text{messages from } c \text{ forwarded in the last hour}\} < r
$$

It is counted by the blind index of $c$'s address, with $r = 20$ by default (`ALIASZERO_RATE_PER_HOUR`). Only forwarded messages count, so retries of one message during an outage don't use the limit up. A message over the limit gets HTTP 429, and the sender's server tries again later.

Every send counts toward one total for the last 24 hours, $S$, which is forwards plus your replies and starts. With $D$ set by `ALIASZERO_DAILY_SEND_LIMIT`, the relay sends your replies and start mails only while

$$
S < D
$$

and forwards customer mail only while

$$
S < D - \lfloor D/5 \rfloor
$$

so strangers writing to the support address can't use up your ability to answer, and the total never passes what your sending service allows in a day. Setting $r$ or $D$ to 0 turns that limit off. A conversation with no activity for 180 days (`ALIASZERO_KEEP_DAYS`) is deleted.

## Defences, mapped to ATT&CK and D3FEND

Technique ids follow ATT&CK Enterprise v20 and D3FEND 1.6.0.

| ATT&CK technique | Defence | D3FEND | Status |
| --- | --- | --- | --- |
| T1684.002 Social Engineering: Email Spoofing | Exactly one From, aligned DKIM, repeated signed headers refused | D3-MAN, D3-TAAN | In place |
| T1684.001 Social Engineering: Impersonation | The real sender address and a DMARC label on every forward | D3-SRA, D3-HD | In place, warns only |
| T1566.001, T1566.002 Phishing: Attachment, Link | Forwards labelled, not filtered. With `ALIASZERO_SHIELD=on`, forwards a copy rebuilt from its harmless parts | D3-EF | Partly, spam filtering is Cloudflare's |
| T1598 Phishing for Information | Your address removed from replies, quotes and signatures | D3-MH | In place |
| T1557 Adversary-in-the-Middle | TLS on every hop, no redirects, HMAC-signed posts with a replay window | D3-ET, D3-MAN | In place, the origin TLS mode is your setting |
| T1040 Network Sniffing | https only from the Worker, TLS required on port 25, queued instead of sent in clear | D3-ET | In place |
| T1190 Exploit Public-Facing Application | Strict header parsing, size checks before the body is read | D3-ITF | In place |
| T1190 (server-side request forgery through a customer's domain) | Key lookups reach only public addresses, https only, size and time limits | D3-OTF | In place |
| T1114.002 Email Collection: Remote Email Collection | Optional PGP/MIME, so a copy taken from a provider is ciphertext. Off by default | D3-MENCR | In place, opt-in |
| T1114.003 Email Collection: Forwarding Rule | Conversations expire and can be closed | D3-ACH | Partly |
| T1528 Steal Application Access Token | Logs mask tokens, keys and addresses | D3-CRO | In place |
| T1552.001 Unsecured Credentials: Credentials In Files | Settings and key files private to the service user, secret scanning of the whole history | D3-LFP | In place |
| T1059.004 Command and Scripting Interpreter: Unix Shell | The installer reads settings as plain text, never as shell | D3-ACH | In place |
| T1195.001 Supply Chain Compromise: Software Dependencies | Pinned dependencies and Actions, clean pinned builds, signed release checksums | D3-SU | In place |
| T1583.001 Acquire Infrastructure: Domains | The real sender address is shown. No look-alike domain check | D3-HD | Partly |
| T1586.002 Compromise Accounts: Email Accounts | Out of scope: a taken-over mailbox passes every check | D3-CH | Your setting, two-step sign-in |
| T1078 Valid Accounts | Out of scope: Cloudflare, host and exit server logins | D3-CH | Your setting |
| T1584.001 Compromise Infrastructure: Domains | Out of scope: registrar and DNS takeover | D3-CH | Your setting |
| T1499 Endpoint Denial of Service | A byte budget for unsigned posts, read deadlines, per-customer and daily limits | None, D3FEND has no rate-limit technique | In place |

## Block or warn

AliasZero blocks only what a real mail app would never send. Anything that depends on an outside service only warns, so normal mail keeps flowing.

| Check | What happens | Switch |
| --- | --- | --- |
| One From and aligned DKIM on your reply | Blocks | `ALIASZERO_REQUIRE_DKIM`, for testing only |
| Repeated signed headers, broken header lines | Blocks | Always on |
| Date, Message-ID and To signed, the reply or start address in a signed To or Cc, and a recent date | Blocks | `ALIASZERO_ALLOW_OUTLOOK`, `ALIASZERO_ALLOW_UNSIGNED_TO`, `ALIASZERO_OUTLOOK_START` |
| Worker signature and clock window | Blocks | Always on |
| Your address in your reply text | Rewrites by default | `ALIASZERO_LEAK_POLICY`: rewrite, block or off |
| Your name in quote lines, contact cards and calendar files | Rewrites by default | `ALIASZERO_LEAK_POLICY`, `ALIASZERO_OWNER_NAMES` |
| Your address inside an opaque S/MIME reply, a signed part nested in the reply, or its S/MIME certificate | Blocks, and the bounce says which | On unless `ALIASZERO_LEAK_POLICY=off` |
| Hourly limits per customer and per sender domain, and a daily limit on all sending. Mail that proved no domain has lower limits of its own, and part of the day is kept for open conversations | Asks the sender to try again later | `ALIASZERO_RATE_PER_HOUR`, `ALIASZERO_DOMAIN_RATE_PER_HOUR`, `ALIASZERO_DMARC_FAIL_RATE_PER_HOUR`, `ALIASZERO_DAILY_SEND_LIMIT` |
| Sender address and DMARC label on forwards | Warns | `ALIASZERO_SENDER_NOTICE` |
| Worker fallback when the relay is down | Tells the sender to try again. A raw forward happens only with `forward-unsafe` | `ALIASZERO_FALLBACK`, `ALIASES` |
| Owner PGP key that runs out | Forwards go out plain with a note, and the doctor warns 30 days ahead | `ALIASZERO_PGP` |
| Customer key lookup fails or finds nothing | The reply goes out plain | `ALIASZERO_PGP_WKD` |

## Settings that are yours

Some defences live in your own accounts, so the code can't turn them on: the web server's Cloudflare-only rule, the Cloudflare TLS mode, Authenticated Origin Pulls and the Worker's fallback. The [deploy checklist](deploy-checklist.md) gives each one a safe default, a check and an undo.

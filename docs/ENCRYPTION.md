# Encryption with AliasZero

AliasZero works the same whether or not you use encryption. Everything on this page is optional, and plain mail keeps working at every step.

Provider facts on this page were read on the providers' own help pages on 2026-11-30. The list of pages is at the end. Anything not confirmed there is marked "not checked".

## What is already on, with nothing to set up

- **Every hop uses TLS.** The Email Worker only posts to an `https://` address. The server only sends through SMTP with STARTTLS and TLS 1.2 or later, and checks the certificate.
- **The database is sealed.** Customer addresses, names and reply tokens are stored with AES-256-GCM. Since version 2 the key is kept away from the database, in an encrypted system credential, so a copy of the database folder can't be opened. Backups are sealed to an offline recovery key with ML-KEM-1024 + P-384 and signed with ML-DSA-87. Without the key the stored conversations cannot be read, and replies to old threads stop working. [RECOVERY.md](RECOVERY.md) has the details.
- **Mail bodies are not stored**, except an Outlook start mail held for the owner's confirmation, which is sealed and deleted once sent or after its 24 hour hold. Only the ids needed to thread replies are kept, and they expire after `ALIASZERO_KEEP_DAYS`.

## Level 1: make senders use TLS to reach you (MTA-STS and TLS-RPT)

Without MTA-STS, a sending server may fall back to plain SMTP if someone in the middle strips the STARTTLS offer. MTA-STS tells senders that check it to deliver only over TLS with a valid certificate, and only to the MX hosts you list. TLS-RPT asks senders to mail you a daily report of TLS failures, so you see a problem before you enforce.

`aliaszero mta-sts` writes everything for your own domain:

```
aliaszero mta-sts --domain example.com
```

It reads your MX records (or takes `--mx mx1.example.com,mx2.example.com`) and prints what follows. When every MX host sits one level under the same provider name, such as `route1.mx.example.net` and `route2.mx.example.net`, the policy lists `*.mx.example.net` instead. A `*.` pattern matches exactly one label (RFC 8461, section 4.1), so it covers no other host, and the policy keeps working when the provider adds a route host. `--exact-mx` lists each host by name instead. With Cloudflare Email Routing this gives `*.mx.cloudflare.net`, the same pattern Cloudflare's own policy uses.

1. Two TXT records, `_mta-sts.example.com` with a new policy id and `_smtp._tls.example.com` with the report address (`mailto:tls-reports@example.com` unless you give `--report`).
2. The policy file to serve at `https://mta-sts.example.com/.well-known/mta-sts.txt`, and the same policy as variables for the Worker below.

Make sure the report address reaches a mailbox you read. With Cloudflare Email Routing that is one more routing rule. Use an address on your own domain, so your private mailbox does not appear in public DNS.

### Serving the policy file

Senders fetch the file over HTTPS and accept it only when:

- the certificate is valid for `mta-sts.example.com`,
- the answer is `200` with `Content-Type: text/plain`,
- there is no redirect (senders do not follow one).

On Cloudflare, `workers/mta-sts/worker.js` serves it from a free Worker. Copy `workers/mta-sts/wrangler.toml.example` to `wrangler.toml`, put in the `MODE`, `MX` and `MAX_AGE` values that `aliaszero mta-sts` printed, set the route to `mta-sts.example.com`, and deploy. Or paste `worker.js` into a new Worker in the dashboard, set the same variables, and add `mta-sts.example.com` as its custom domain. If the variables are wrong, the Worker serves no policy, which senders treat as no MTA-STS.

Any other web server or static host works too, as long as it meets the three rules above. Save the printed file as `.well-known/mta-sts.txt` on the `mta-sts` host name.

Cloudflare Email Routing users can also use Cloudflare's own policy, which follows Cloudflare's MX hosts for you: a CNAME from `_mta-sts.example.com` to `_mta-sts.mx.cloudflare.net` (DNS only) and a Worker that passes on `https://mta-sts.mx.cloudflare.net/.well-known/mta-sts.txt`. Cloudflare's MTA-STS page has the Worker code. Add the TLS-RPT record yourself either way.

### Testing first, then enforce

`aliaszero mta-sts` starts in `testing` mode with a one-day `max_age`. Senders then report TLS problems and still deliver. When the reports have been clean for a few weeks, run it again with `--mode enforce` (a one-week `max_age` by default), publish the new policy, then the new id in the `_mta-sts` record. Change the id each time you change the policy, or senders keep the old one until its `max_age` runs out.

`aliaszero doctor` checks all of it: that the `_mta-sts` record has a valid id, that the policy file can be fetched the way a sender fetches it, that it names every MX host of your domain (a missing host is a `FAIL` in enforce mode), and where TLS reports go.

## Level 1b: post-quantum TLS to your SMTP provider

AliasZero sends every reply through your SMTP provider over TLS, and offers the hybrid post-quantum key exchanges X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 first. Whether one is used depends on the provider. `aliaszero doctor` connects to the provider without logging in or sending and prints what it agreed, for example:

```
ok   SMTP relay smtp.example.net: TLS 1.3, key exchange X25519MLKEM768 (post-quantum)
```

If it shows a classical key exchange instead, mail still goes out, and the log warns once. To send only over a post-quantum key exchange, set:

```
ALIASZERO_SMTP_PQ=require
```

AliasZero then checks the TLS version and key exchange before it logs in, and sends nothing when the provider offers none of the three. The send fails as a temporary error, so with the Worker's default fallback (`retry`) the sending server is asked to try again later. Run `aliaszero doctor` before you turn it on: a `FAIL` line there means your provider would stop all replies. The default, `prefer`, uses post-quantum when the provider has it.

## Level 1c: TLS from your SMTP provider to the customer

Your SMTP provider carries each reply the last step, to the customer's mail server. Many providers use TLS there only when the receiver offers it, and send in plain text when it does not. Resend calls this opportunistic TLS and it is the default for each domain. Its other setting, enforced TLS, sends nothing to a server without TLS: the message bounces instead.

If you send through Resend, `aliaszero doctor` reads the setting for your domain:

```
ok   Resend to receiving servers: TLS enforced: mail is not sent to a server without TLS
```

To show or change it:

```
aliaszero resend-tls
aliaszero resend-tls --set enforced
```

Reading and changing the setting needs a Resend API key with full access. A key that can only send mail is refused, and `doctor` then says so as an info line. Either run the command once with `--key-env NAME`, where `NAME` is an environment variable that holds a full-access key, or set it in the Resend dashboard under Domains, your domain, Configuration, TLS. Gmail and Outlook publish MTA-STS policies in enforce mode, so they take mail over TLS. A server with no TLS at all, usually a small self-run one, is what enforced TLS stops.

Resend's docs do not say whether it checks MTA-STS, DANE or the receiver's certificate. Enforced TLS means the mail is encrypted, not that the server on the other end was checked. With another provider, look for a setting called enforced or required TLS.

## Every hop, and what each one is protected against

Mail passes five hops, six with Line. Only some of them are AliasZero's to set.

| Hop | Encrypted | Safe from someone in the middle | Post-quantum key exchange | Who sets it |
|---|---|---|---|---|
| Customer's mail server to Cloudflare's MX | STARTTLS when the sender offers it | Only when the sender checks DANE or MTA-STS. Cloudflare's Email Routing MX hosts publish DANE (TLSA) records in a DNSSEC-signed zone, so a sender that checks DANE is protected when your own domain is DNSSEC-signed too. MTA-STS (Level 1) covers senders that check MTA-STS instead | Not documented for Email Routing, not checked | The sender and Cloudflare. You add MTA-STS and DNSSEC |
| Cloudflare Email Worker to your server | HTTPS, and the Worker refuses anything that isn't `https://` | Yes when Cloudflare checks your server's certificate: SSL/TLS mode "Full (strict)". "Full" does not check it. Each post is also signed with `ALIASZERO_SECRET`, so a changed or made-up post is refused | Cloudflare's docs say it offers X25519MLKEM768 to origins by default, but they do not say whether a Worker's own `fetch()` does unless the zone requires post-quantum. Your web server has to offer it too | You, in Cloudflare and your web server |
| Web server to AliasZero | Plain HTTP on 127.0.0.1, never leaves the machine | Yes, nothing else can reach the loopback port | Not needed | You |
| AliasZero to the SMTP relay (Resend) | TLS, implicit on 465 or STARTTLS on 587, never plain | Yes: the certificate is checked, and the password and mail go only inside TLS | Offered first on every connection. `ALIASZERO_SMTP_PQ=require` refuses to send without it. `aliaszero doctor` shows what the relay agrees | AliasZero |
| SMTP relay to the customer's mail server | STARTTLS when the receiver offers it. With Resend's enforced TLS (Level 1c), never plain | Only when the relay checks DANE or MTA-STS for that receiver. Resend's docs do not say it does | Depends on the relay and the receiver | The relay and the receiving provider. You set enforced TLS |
| Line, AliasZero to another AliasZero server (optional, [V2-LINE.md](V2-LINE.md)) | QUIC with TLS 1.3, never plain | Yes: each side checks the other's pinned key, both ways, with no certificate authority | X25519MLKEM768 required by default | You and the other server's owner. With `prefer`, a fallback to SMTP happens only for peers whose domain has MTA-STS enforce or DANE |

AliasZero itself signs nothing on the wire. ML-DSA-87 signs backups, the recovery copy of the key and release checksums. TLS certificates with ML-DSA keys are not issued by public certificate authorities yet, so no hop above can use one.

## Level 2: end-to-end encryption with customers

Two things to know before you turn it on, whichever provider you use:

1. **AliasZero cannot read inside an encrypted message, so it cannot clean it.** Normally it removes your private address from quotes and signatures. Inside an encrypted part it can't. Delete the quoted text and your signature before you encrypt a reply. The test `TestEncryptedRepliesPassThroughUnchanged` shows an encrypted reply reaches the customer byte for byte.
2. **A signature names the key or certificate that made it.** If you sign with a key or certificate made for your personal address, the customer can see that address in the signature details. Use a key or certificate made for the support address instead. Whether your mail app lets you sign mail from your personal address with a key for another address depends on the app, and was not checked here.

What AliasZero does with encrypted and signed mail:

| Direction | What happens | Test |
|---|---|---|
| You send a reply encrypted to the customer's own key, PGP/MIME or S/MIME | Refused by default, because the relay can't check it for your address. With `ALIASZERO_ENCRYPTED_REPLIES=pass`, passed through unchanged | `TestEncryptedReplyTheRelayCantOpenIsRefusedByDefault`, `TestEncryptedRepliesPassThroughUnchanged` |
| You send a reply encrypted to the relay key (Level 4) | Opened and cleaned, then encrypted and signed for the customer when their key is known, plain otherwise | `TestReplyEncryptedToTheRelayIsOpenedAndCleaned`, `TestReplyIsEncryptedAndSignedForAKnownCustomerKey` |
| A customer sends mail encrypted to a key AliasZero doesn't hold | Forwarded to you unchanged. Your mail app needs the support key's private half to open it | TestEncryptedCustomerMailIsForwardedUnchanged |
| A customer sends mail encrypted to the relay key (Level 4) | Opened and forwarded to you, encrypted to your key when `ALIASZERO_PGP_OWNER_KEY` is set | `TestCustomerMailEncryptedToTheRelayReachesTheOwnerReadable` |
| Your mail app adds an Autocrypt header with your own address | Dropped, so it never reaches the customer | TestAnAutocryptHeaderFromTheOwnerIsDropped |
| You send a signed reply (PGP/MIME, inline PGP, or S/MIME with a separate signature) | Sent on unsigned. The signature, its certificate and an attached public key are left out, because they name your key and with it your address, and the text is rewritten like any other reply | TestAPGPSignedReplyGoesOutUnsigned, TestASignedProtonReplyWithItsPublicKeyGoesOut, TestAnInlinePGPSignatureIsStripped |
| You send an opaque S/MIME signed reply (`smime.p7m`) that names your address | Refused with a message telling you to send it unsigned, because it can't be taken apart | TestASignedPartWithAHiddenLeakIsRewrittenOrRefused |
| A customer sends S/MIME encrypted or signed mail, mail locked with Outlook's Encrypt (`message.rpmsg`), or a Proton password-protected notice | Forwarded to you unchanged. With an owner PGP key set (Level 3), mail that is not already encrypted arrives inside that PGP encryption, unchanged within it | TestCustomerEncryptionFromOtherProvidersIsForwardedUnchanged |
| You send a reply with Outlook's Encrypt or Do Not Forward | Refused, the bounce says why. The lock is tied to the reply address, so the customer could not open it, and it can name your Microsoft account | TestAnOwnerReplyLockedByOutlookEncryptIsRefusedWithAReason |

### Gmail

- **S/MIME** is available for work or school accounts on Google Workspace Frontline Plus, Enterprise Plus, Education Fundamentals, Education Standard and Education Plus.
- An admin turns it on in Apps > Google Workspace > Gmail > User settings, with "Enable S/MIME encryption for sending and receiving emails". Users can upload their own certificate (PKCS #12) only if the admin allows it.
- "Send mail as" addresses don't inherit the main account's certificate.
- A red open lock on a message means it was not encrypted.
- Google's pages describe no OpenPGP support for personal Gmail accounts. If you want PGP with a personal Gmail address, use a desktop mail app that supports it. Which apps do this well was not checked here.

### Proton Mail

- Proton supports PGP/MIME and PGP/Inline. It advises PGP/MIME, because PGP/Inline can't send HTML.
- To encrypt to a customer, add their public key: open the contact, click **Show advanced PGP settings**, then **Upload** under **Public Keys**.
- Proton looks up keys for outside domains through WKD, according to its 2019 security update. So a customer who publishes a key that way can be found without you uploading anything.
- Proton receives PGP mail from any other PGP user and decrypts it automatically.
- Plain mail from outside is stored with zero-access encryption once it arrives, so the copy AliasZero forwards to your Proton inbox is encrypted at rest even when the customer sent plain mail.

### Apple Mail

- Apple Mail supports S/MIME on iPhone, iPad and Mac, per message.
- On iPhone or iPad: Settings > Mail > Accounts > your account > Advanced > Encrypt by Default.
- On a Mac, the certificate goes in Keychain Access under My Certificates. In a new message, the checkmark icon signs and the lock icon encrypts.
- To encrypt to a customer, their certificate must be in your keychain.
- Whether Apple Mail has any OpenPGP support of its own was not confirmed.

### Outlook (for reference)

S/MIME works in new Outlook, classic Outlook and Outlook on the web for work or school accounts. Microsoft Purview Message Encryption sends Gmail and Yahoo recipients a wrapper mail that links to a portal, so the message itself does not reach the customer's inbox encrypted.

## Level 3: AliasZero encrypts for you with PGP (optional)

AliasZero can do the encryption itself, so you don't need a PGP mail app for the customer's side. It is off until you turn it on, and when a key can't be used, the mail goes out plain. The one exception is `ALIASZERO_PGP_REPLY_FALLBACK=refuse` in Level 4.

| Setting | What it does |
|---|---|
| `ALIASZERO_PGP=on` | The main switch. `off` (the default) turns everything below off. |
| `ALIASZERO_PGP_OWNER_KEY=/etc/aliaszero/owner.asc` | Forwards to you are encrypted to this public key, so your mail provider stores only the encrypted copy. |
| `ALIASZERO_PGP_WKD=on` | Before a reply goes out, AliasZero looks for a key the customer publishes through WKD (Web Key Directory). If it finds one, the reply is encrypted to it. If not, the reply goes out plain. |

**To encrypt forwards to you:**

1. Export your public key, never the private one: `gpg --export --armor you@proton.me > owner.asc`. In Proton Mail, the public key is under Settings > Encryption and keys.
2. Copy it to the server: `sudo install -m 0640 -o root -g aliaszero owner.asc /etc/aliaszero/owner.asc`.
3. Add `ALIASZERO_PGP=on` and `ALIASZERO_PGP_OWNER_KEY=/etc/aliaszero/owner.asc` to `/etc/aliaszero/env`, then `sudo systemctl restart aliaszero`.
4. Run `sudo aliaszero doctor`. It shows `ok owner PGP key ... can encrypt`, or what is wrong.

Each forward then carries an `X-AliasZero-PGP` header that says whether it was encrypted and to which key. If your key has run out or was revoked, the forward arrives plain with the reason in that header, and the doctor warns 30 days before the end date.

**To encrypt replies to customers who publish a key:** add `ALIASZERO_PGP=on` and `ALIASZERO_PGP_WKD=on`. Check a customer's address with `aliaszero wkd jane@example.org`.

What to know:

- **Only version 4 keys are used.** Every OpenPGP mail app reads them. A newer version 6 key is skipped, and that mail goes out plain.
- **Subject, From, To and the date stay readable.** That is how all PGP/MIME mail works (RFC 3156), so servers can deliver and thread it.
- **Your private address is still removed first.** AliasZero cleans a reply and then encrypts it.
- **Mail that is already encrypted to another key is never wrapped twice.** Mail encrypted to the relay key is opened first, as Level 4 explains.
- **The lookup is careful.** It follows the WKD draft (revision 22, July 2026): the `openpgpkey.` host first, the domain itself only when that host doesn't exist, https only, redirects only to https. It refuses any private or local address, reads at most 256 KB, gives up after 5 seconds and keeps each answer for an hour. Of a published key it keeps only the user ID for the customer's exact address, as the draft requires.
- **The lookup tells the customer's domain that someone looked up the address.** That domain already learns this when the reply arrives.
- **The library is gopenpgp v3.5.2 (MIT) on ProtonMail go-crypto v1.5.2 (BSD-3),** the code Proton uses.

Not built: AliasZero does not add or check ARC headers. For a key of its own, see Level 4.

## Level 4: the relay's own key

With `ALIASZERO_PGP=on` and `ALIASZERO_PGP_RELAY_KEY=on`, the relay makes its own OpenPGP key and publishes it in a Web Key Directory for each support address and each reply address. Mail apps that look keys up find it and encrypt to it. Proton Mail looks up keys for outside domains this way, per its 2019 security update, so with the relay key on it encrypts your replies to reply addresses with no setting on your side. Each forward to you and each reply to a customer also carries an Autocrypt header with the key, for apps that read Autocrypt. Gmail, Outlook and Apple Mail don't use OpenPGP keys, so for them nothing changes.

What the relay does with mail encrypted to its key:

- **Your reply** is opened, cleaned of your private address like any other reply, and sent to the customer. If the customer's key is known, the reply is encrypted to it and signed by the relay for the support address. If no key is known, it goes out plain, or is bounced back to you with `ALIASZERO_PGP_REPLY_FALLBACK=refuse`.
- **A customer's mail** to the support address is opened and forwarded to you, encrypted to your key when `ALIASZERO_PGP_OWNER_KEY` is set and plain otherwise. The `X-AliasZero-PGP` header on the forward says which.
- **A customer's key** comes from their Web Key Directory (with `ALIASZERO_PGP_WKD=on`) or from the Autocrypt header in their mail. An Autocrypt key is kept only when Cloudflare reports that the mail passed DMARC and the header names the customer's own From address. A reply is encrypted to a kept Autocrypt key when the customer's header asked for it (`prefer-encrypt=mutual`) or when your reply reached the relay encrypted.

**This is not end-to-end encryption.** The relay opens the mail, so whoever runs the server can read it while it passes, as with no encryption at all. What the relay key adds:

| Who | Can they read the mail? |
| --- | --- |
| Mail providers and networks between the customer and the relay | No, when the customer encrypted to the relay |
| Your mail provider, for forwards | No, when `ALIASZERO_PGP_OWNER_KEY` is set |
| The customer's mail provider, for replies | No, when the customer's key is known |
| The server running AliasZero, while the mail passes | Yes |
| Someone who copies the database later | Not mail encrypted to a subkey whose secret part was already deleted, unless an older backup still holds that part |
| Someone who controls the server while it runs | Yes, everything that passes in that time |

**Keys change on a timer.** Each encryption subkey is used for `ALIASZERO_PGP_ROTATE_DAYS` days, 10 by default. A new one is made when the newest has less than half its time left. After a subkey runs out, its secret part is kept for the same number of days, so mail sent just before the change still opens. Then it is deleted from the database and from the database's write-ahead log. This is limited forward secrecy: a copy of the database taken today can't open mail encrypted to subkeys that were already deleted. It is not the forward secrecy of a chat app such as Signal, where keys change with every message and only the two phones hold them. Backups of the database made before a deletion still hold the old secret part. If you keep backups, keep them for less time than this, or accept that older mail can be opened from them.

**To turn it on:**

1. Add `ALIASZERO_PGP=on` and `ALIASZERO_PGP_RELAY_KEY=on` to `/etc/aliaszero/env`. Set `ALIASZERO_PGP_OWNER_KEY` as well, so mail a customer encrypts to the relay reaches you encrypted. The installer's `--relay-key` flag adds the first two lines.
2. Send `/.well-known/openpgpkey/` on your mail domain to the server. `deploy/Caddyfile.snippet` has the block. Then run `sudo systemctl restart aliaszero`.
3. Run `sudo aliaszero doctor`. It shows the relay key's fingerprint and a GnuPG command that looks the support address up.
4. For an app that can't look keys up, `aliaszero relay-key` prints the public key for the support address, and `aliaszero relay-key reply+TOKEN@yourdomain` prints it for a reply address.

**Limits:**

- A reply address can only be looked up with the `l=` part of the lookup address, which carries the address itself, because its hash can't be turned back into it. The WKD draft puts `l=` in every lookup address, and AliasZero's own lookup sends it. Whether each mail app sends it, GnuPG and Proton included, was not checked. Support addresses work without it.
- The relay key is OpenPGP only. The relay can't open S/MIME mail. A reply you encrypt with S/MIME to the customer's own certificate is refused by default, as above.
- The key is a version 4 key (Ed25519 with Curve25519 subkeys), which every OpenPGP mail app reads.
- When the encrypted part carries its own Subject and the outside one is hidden (empty, `...` or `Encrypted Message`), the forward uses the inside one.

## Pages read

- Cloudflare MTA-STS: https://developers.cloudflare.com/email-service/configuration/mta-sts/
- RFC 8461 (MTA-STS) and RFC 8460 (TLS-RPT): https://www.rfc-editor.org/rfc/rfc8461.html , https://www.rfc-editor.org/rfc/rfc8460.html
- RFC 3156 (PGP/MIME): https://www.rfc-editor.org/rfc/rfc3156.html
- Gmail S/MIME: https://knowledge.workspace.google.com/admin/gmail/advanced/turn-on-hosted-s-mime-for-message-encryption , https://knowledge.workspace.google.com/admin/gmail/advanced/hosted-s-mime-faq , https://support.google.com/mail/answer/6330403
- Proton: https://proton.me/support/how-to-use-pgp , https://proton.me/support/pgp-mime-pgp-inline , https://proton.me/blog/security-updates-2019 , https://proton.me/support/what-is-encrypted-within-protonmail
- Apple: https://support.apple.com/en-us/102245 , https://support.apple.com/guide/mail/use-personal-certificates-mlhlp1179/mac , https://support.apple.com/guide/security/digital-signing-and-encryption-secd0da50a09/web
- Microsoft: https://support.microsoft.com/en-us/outlook/mail/set-up-outlook-to-use-s-mime-encryption , https://learn.microsoft.com/en-us/purview/ome
- Autocrypt: https://docs.autocrypt.org/level1.html
- WKD draft, revision 22: https://www.ietf.org/archive/id/draft-koch-openpgp-webkey-service-22.html

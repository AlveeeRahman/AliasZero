# Encryption

AliasZero works the same with or without encryption. Everything on this page is optional, and plain mail keeps working at every step.

The provider facts here were read on each provider's own help pages on 2026-11-30. The list of pages is at the end. Anything those pages didn't confirm is marked "not checked".

## What is on already

You don't set anything up for these.

- Every hop uses TLS. The Email Worker posts only to an `https://` address. The server hands mail to your SMTP relay over TLS, or delivers it to each recipient's mail servers with STARTTLS on port 25. It needs TLS 1.2 or later and checks the certificate, with MTA-STS and DANE where the domain publishes them. It never sends in clear.
- The database is sealed. Customer addresses, names and reply tokens are stored with AES-256-GCM. The key is kept away from the database, in an encrypted system credential, so a copy of the database folder can't be opened. Backups are sealed to an offline recovery key with ML-KEM-1024 + P-384 and signed with ML-DSA-87. Without the key nobody can read the stored conversations, and replies to old threads stop working.
- Internal encryption between AliasZero servers trusts the other server's keys through DNS, as [Version 2: A, B and Line](version-2.md) explains. Publish a DNSSEC-signed TLSA record (DANE) for your domain: it is what protects mail to you against someone who takes over your domain's DNS and gets a certificate for `aliaszero.<your domain>`. Without DANE, your policy is only as strong as the HTTPS certificate of that host, as with MTA-STS. When another domain's key changes without DANE, your server logs a warning and sends you a note.
- Mail bodies are stored only for mail that is held or waiting, and always sealed. A start mail held for your confirmation goes once it is sent, or at the next daily clean-up after its 24 hour hold ends. A customer's mail held for your decision and an original the [mail shield](mail-shield.md) kept go after 30 days. Mail in the queue, when AliasZero delivers it itself, goes once it is delivered or given up. The ids needed to thread replies are kept, and they expire after `ALIASZERO_KEEP_DAYS`.

## Level 1: make senders use TLS to reach you

This level uses MTA-STS and TLS-RPT. Without MTA-STS, a sending server may fall back to plain SMTP if someone in the middle strips the STARTTLS offer. MTA-STS tells senders to refuse that.

Start in testing mode, because a wrong policy in enforce mode makes other servers refuse to deliver to you:

1. Run `aliaszero mta-sts --mode testing`. It prints the TXT record for `_mta-sts.example.com` and the policy file.
2. Publish the record, and serve the file at `https://mta-sts.example.com/.well-known/mta-sts.txt`, for example with the repository's own Worker, `workers/mta-sts`.
3. Watch the TLS-RPT reports for a few weeks.
4. Run it again with `--mode enforce` and publish what it prints. The new `id` tells senders to read the policy again.

Cloudflare can also keep the policy for you. In place of the TXT record, add a CNAME from `_mta-sts.example.com` to `_mta-sts.mx.cloudflare.net` with the proxy off, and put Cloudflare's `mta-sts-proxy` Worker on `mta-sts.example.com`. That policy is always in enforce mode, so move to it after the testing weeks. [Cloudflare's page](https://developers.cloudflare.com/email-service/configuration/mta-sts/) has the Worker.

For the reports, add a TXT record at `_smtp._tls.example.com`:

```text
v=TLSRPTv1; rua=mailto:tls-reports@example.com
```

Cloudflare doesn't set up TLS-RPT for you, so the record and the mailbox that gets the reports are yours. The doctor checks both records and warns when one is missing.

## Level 2: end-to-end encryption with customers

Two things apply whichever provider you use.

1. AliasZero can't read inside an encrypted message, so it can't clean one. It normally removes your private address from quotes and signatures. Inside an encrypted part it can't. With `pass`, delete the quoted text and your signature before you encrypt a reply. An encrypted reply the relay can't open is refused by default, and the bounce says why. `ALIASZERO_ENCRYPTED_REPLIES=pass` sends it on unchanged, and the test `TestEncryptedRepliesPassThroughUnchanged` shows that an encrypted reply reaches the customer byte for byte.
2. A signature names the key or certificate that made it. If you sign with a key or certificate made for your personal address, the customer can see that address in the signature details. Use one made for the support address instead. Whether your mail app lets you sign mail from your personal address with a key for another address depends on the app. That was not checked.

What AliasZero does with encrypted and signed mail:

| What you or the customer send | What happens | Test |
| --- | --- | --- |
| You send a reply encrypted to the customer's own key, PGP/MIME or S/MIME | Refused by default, because the relay can't check it for your address. With `ALIASZERO_ENCRYPTED_REPLIES=pass`, passed through unchanged | `TestEncryptedReplyTheRelayCantOpenIsRefusedByDefault`, `TestEncryptedRepliesPassThroughUnchanged` |
| You send a reply encrypted to the relay key (Level 4, off by default) | Opened and cleaned, then encrypted and signed for the customer when their key is known, plain otherwise | `TestReplyEncryptedToTheRelayIsOpenedAndCleaned`, `TestReplyIsEncryptedAndSignedForAKnownCustomerKey` |
| A customer sends mail encrypted to a key AliasZero doesn't hold | Forwarded to you unchanged. Your mail app needs the private half of the support key to open it | `TestEncryptedCustomerMailIsForwardedUnchanged` |
| You send a Subject start or a start address mail encrypted to the relay key (Level 4, off by default) | Opened and cleaned like a reply, then encrypted and signed for the person when their key is known, plain otherwise | `TestProtonSubjectStartEncryptedToTheRelayKeyIsDelivered`, `TestAnEncryptedStartGoesOnEncryptedToAPersonWithAKey` |
| You send start mail the relay can't open (another key, S/MIME, or the relay key off) | Refused with the reason before anything is sent. With `ALIASZERO_ENCRYPTED_REPLIES=pass`, passed on unchanged | `TestEncryptedStartTheRelayCantOpenIsRefusedBeforeAnySend` |
| A customer sends mail encrypted to the relay key (Level 4, off by default) | Opened and forwarded to you, encrypted to your key when `ALIASZERO_PGP_OWNER_KEY` is set | `TestCustomerMailEncryptedToTheRelayReachesTheOwnerReadable` |
| Your mail app adds an Autocrypt header with your own address | Dropped, so it never reaches the customer | `TestAnAutocryptHeaderFromTheOwnerIsDropped` |
| You send a signed reply: PGP/MIME, inline PGP, or S/MIME with a separate signature | Sent on unsigned. The signature, its certificate and any attached public key are left out, because they name your key and with it your address. The text is rewritten like any other reply | `TestAPGPSignedReplyGoesOutUnsigned`, `TestASignedProtonReplyWithItsPublicKeyGoesOut`, `TestAnInlinePGPSignatureIsStripped` |
| You send an opaque S/MIME signed reply (`smime.p7m`) that names your address | Refused. The bounce tells you to send it again without signing, because it can't be taken apart | `TestASignedPartWithAHiddenLeakIsRewrittenOrRefused` |

The relay can also have a key of its own. See Level 4.

### Gmail

- S/MIME is available for work or school accounts on Google Workspace Frontline Plus, Enterprise Plus, Education Fundamentals, Education Standard and Education Plus.
- An admin turns it on in Apps > Google Workspace > Gmail > User settings, with "Enable S/MIME encryption for sending and receiving emails". Users can upload their own certificate (PKCS #12) only if the admin allows it.
- "Send mail as" addresses don't get the main account's certificate.
- A red open lock on a message means it was not encrypted.
- Google's pages describe no OpenPGP support for personal Gmail accounts. For PGP with a personal Gmail address, use a desktop mail app that supports it. Which apps do this well was not checked.

### Proton Mail

- Proton supports PGP/MIME and PGP/Inline. It advises PGP/MIME, because PGP/Inline can't send HTML.
- To encrypt to a customer, add their public key. Open the contact, click Show advanced PGP settings, then Upload under Public Keys.
- Proton's 2019 security update says it looks up keys for outside domains through WKD. A customer who publishes a key that way can be found without you uploading anything.
- Proton receives PGP mail from any other PGP user and decrypts it on its own.
- Plain mail from outside is stored with zero-access encryption once it arrives. So the copy AliasZero forwards to your Proton inbox is encrypted at rest, even when the customer sent plain mail.

### Apple Mail

- Apple Mail supports S/MIME on iPhone, iPad and Mac, for each message.
- On iPhone or iPad, go to Settings > Mail > Accounts > your account > Advanced > Encrypt by Default.
- On a Mac, the certificate goes in Keychain Access under My Certificates. In a new message, the checkmark icon signs and the lock icon encrypts.
- To encrypt to a customer, their certificate must be in your keychain.
- Whether Apple Mail has OpenPGP support of its own was not checked.

### Outlook

S/MIME works in new Outlook, classic Outlook and Outlook on the web for work or school accounts. Microsoft Purview Message Encryption sends Gmail and Yahoo recipients a wrapper mail that links to a portal. The message itself doesn't reach the customer's inbox encrypted.

## Level 3: AliasZero encrypts for you with PGP

PGP forwarding and the relay key are optional and off by default. For a new setup, look first at [Version 2: A, B and Line](version-2.md).

AliasZero can do the encryption itself, so you don't need a PGP mail app for the customer's side. It is off until you turn it on. When a key can't be used, the mail goes out plain, as it would with PGP off. The one exception is `ALIASZERO_PGP_REPLY_FALLBACK=refuse` in Level 4.

| Setting | What it does |
| --- | --- |
| `ALIASZERO_PGP=on` | The main switch. `off`, the default, turns everything below off. With `on`, you also need at least one of the settings below or `ALIASZERO_PGP_RELAY_KEY=on` (Level 4). |
| `ALIASZERO_PGP_OWNER_KEY=/etc/aliaszero/owner.asc` | Forwards to your main inbox (`ALIASZERO_FORWARD_TO`, the first owner by default) are encrypted to this public key, so your mail provider stores only the encrypted copy. It must be a full path. |
| `ALIASZERO_PGP_INBOX_KEYS=you@example.org=/etc/aliaszero/you.asc` | The same for each mailbox in `ALIASZERO_ALIAS_INBOXES`, entries separated by `;`. A forward is only ever encrypted to the key of the mailbox it goes to, never to another inbox's key. A mailbox with no key gets plain forwards, and `aliaszero doctor` warns about it. |
| `ALIASZERO_PGP_WKD=on` | Before a reply goes out, AliasZero looks for a key the customer publishes through WKD (Web Key Directory). If it finds one, the reply is encrypted to it. If not, the reply goes out plain. |

### Encrypt forwards to you

1. Export your public key, never the private one:

   ```bash
   gpg --export --armor you@example.net > owner.asc
   ```

   In Proton Mail, the public key is under Settings > Encryption and keys.
2. Copy it to the server:

   ```bash
   sudo install -m 0640 -o root -g aliaszero owner.asc /etc/aliaszero/owner.asc
   ```

   The installer does this for you with `--pgp-key owner.asc`.
3. Add `ALIASZERO_PGP=on` and `ALIASZERO_PGP_OWNER_KEY=/etc/aliaszero/owner.asc` to `/etc/aliaszero/env`, then restart:

   ```bash
   sudo systemctl restart aliaszero
   ```

4. Run the doctor:

   ```bash
   sudo aliaszero doctor
   ```

   It shows `ok owner PGP key <fingerprint> can encrypt`, or what is wrong.

Each forward then carries an `X-AliasZero-PGP` header that says whether it was encrypted and to which key. If your key has run out or was revoked, the forward arrives plain with the reason in that header. The doctor warns 30 days before the end date.

### Encrypt replies to customers who publish a key

Add `ALIASZERO_PGP=on` and `ALIASZERO_PGP_WKD=on`. To see what a customer's address publishes, run:

```bash
sudo aliaszero wkd jane@example.org
```

### What to know

- Only version 4 keys are used, because every OpenPGP mail app reads them. A newer version 6 key is skipped, and that mail goes out plain.
- Subject, From, To and the date stay readable. All PGP/MIME mail works this way (RFC 3156), so servers can deliver and thread it.
- Your private address is still removed first. AliasZero cleans a reply and then encrypts it.
- Mail that is already encrypted to another key is never wrapped twice. Mail encrypted to the relay key is opened first, as Level 4 explains.
- The lookup follows the WKD draft, revision 22. It tries the `openpgpkey.` host first, and the domain itself only when that host doesn't exist. It uses https only and follows redirects only to https. It refuses private, loopback and link-local addresses, reads at most 256 KB, gives up after 5 seconds and keeps each answer for an hour. Of a published key it keeps only the user ID for the customer's exact address, as the draft requires.
- The lookup tells the customer's domain that someone looked up the address. That domain learns this anyway when the reply arrives.
- The library is gopenpgp v3.5.2 (MIT) on ProtonMail go-crypto v1.5.2 (BSD-3), the code Proton uses.

With direct delivery and an RSA key, AliasZero adds an ARC set to each forward ([Make the DKIM key](sending.md#2-make-the-dkim-key)). An SMTP relay signs the mail itself, so there AliasZero adds none.

## Level 4: the relay's own key

PGP forwarding and the relay key are optional and off by default. For a new setup, look first at [Version 2: A, B and Line](version-2.md).

With `ALIASZERO_PGP=on` and `ALIASZERO_PGP_RELAY_KEY=on`, the relay makes its own OpenPGP key and publishes it in a Web Key Directory for each support address and each reply address. Mail apps that look keys up find it and encrypt to it. Proton Mail looks up keys for outside domains this way, per its 2019 security update. With the relay key on, it encrypts your replies to reply addresses and your Subject starts to support addresses, with no setting on your side. Each forward to you and each reply to a customer also carries an Autocrypt header with the key, for apps that read Autocrypt. Gmail, Outlook and Apple Mail don't use OpenPGP keys, so for them nothing changes.

What the relay does with mail encrypted to its key:

- Your reply is opened, cleaned of your private address like any other reply, and sent to the customer. If the customer's key is known, the reply is encrypted to it and signed by the relay for the support address. If no key is known, it goes out plain, or is bounced back to you with `ALIASZERO_PGP_REPLY_FALLBACK=refuse`.
- A customer's mail to the support address is opened and forwarded to you, encrypted to the key of the mailbox it goes to when one is set (`ALIASZERO_PGP_OWNER_KEY` or `ALIASZERO_PGP_INBOX_KEYS`) and plain otherwise. The `X-AliasZero-PGP` header on the forward says which.
- A customer's key comes from their Web Key Directory (with `ALIASZERO_PGP_WKD=on`) or from the Autocrypt header in their mail. An Autocrypt key is kept only when Cloudflare reports that the mail passed DMARC and the header names the customer's own From address. A reply is encrypted to a kept Autocrypt key when the customer's header asked for it (`prefer-encrypt=mutual`) or when your reply reached the relay encrypted.

This is not end-to-end encryption. The relay opens the mail, so whoever runs the server can read it while it passes, as with no encryption at all. What the relay key adds:

| Who | Can they read the mail? |
| --- | --- |
| Mail providers and networks between the customer and the relay | No, when the customer encrypted to the relay |
| Your mail provider, for forwards | No, when that inbox has a key in `ALIASZERO_PGP_OWNER_KEY` or `ALIASZERO_PGP_INBOX_KEYS` |
| The customer's mail provider, for replies | No, when the customer's key is known |
| The server running AliasZero, while the mail passes | Yes |
| Someone who copies the database later | Not mail encrypted to a subkey whose secret part was already deleted, unless an older backup still holds that part |
| Someone who controls the server while it runs | Yes, everything that passes in that time |

Keys change on a timer. Each encryption subkey is used for `ALIASZERO_PGP_ROTATE_DAYS` days, 10 by default. A new one is made when the newest has less than half its time left. After a subkey runs out, its secret part is kept for the same number of days, so mail sent just before the change still opens. Then it is deleted from the database and from the database's write-ahead log. This is limited forward secrecy: a copy of the database taken today can't open mail encrypted to subkeys that were already deleted. It is not the forward secrecy of a chat app such as Signal, where keys change with every message and only the two phones hold them. Backups of the database made before a deletion still hold the old secret part. If you keep backups, keep them for less time than this, or accept that older mail can be opened from them.

To turn it on:

1. Add `ALIASZERO_PGP=on` and `ALIASZERO_PGP_RELAY_KEY=on` to `/etc/aliaszero/env`. Set `ALIASZERO_PGP_OWNER_KEY` as well, and `ALIASZERO_PGP_INBOX_KEYS` for each separate inbox, so mail a customer encrypts to the relay reaches every inbox encrypted. The installer's `--relay-key` flag adds the first two lines.
2. Send `/.well-known/openpgpkey/` on your mail domain to the server. `deploy/Caddyfile.snippet` has the block. Then run `sudo systemctl restart aliaszero`.
3. Run `sudo aliaszero doctor`. It shows the relay key's fingerprint and a GnuPG command that looks the support address up.
4. For an app that can't look keys up, `aliaszero relay-key` prints the public key for the support address, and `aliaszero relay-key reply+TOKEN@yourdomain` prints it for a reply address.

Limits:

- A reply address can only be looked up with the `l=` part of the lookup address, which carries the address itself, because its hash can't be turned back into it. The WKD draft puts `l=` in every lookup address, and AliasZero's own lookup sends it. Whether each mail app sends it, GnuPG and Proton included, was not checked. Support addresses work without it.
- The relay key is OpenPGP only. The relay can't open S/MIME mail. A reply you encrypt with S/MIME to the customer's own certificate is refused by default, as above.
- The key is a version 4 key (Ed25519 with Curve25519 subkeys), which every OpenPGP mail app reads.
- When the encrypted part carries its own Subject and the outside one is hidden (empty, `...` or `Encrypted Message`), the forward uses the inside one.

## Pages read

- Cloudflare MTA-STS: <https://developers.cloudflare.com/email-service/configuration/mta-sts/>
- RFC 8461 (MTA-STS): <https://www.rfc-editor.org/rfc/rfc8461.html>
- RFC 8460 (TLS-RPT): <https://www.rfc-editor.org/rfc/rfc8460.html>
- RFC 3156 (PGP/MIME): <https://www.rfc-editor.org/rfc/rfc3156.html>
- Gmail S/MIME: <https://knowledge.workspace.google.com/admin/gmail/advanced/turn-on-hosted-s-mime-for-message-encryption>, <https://knowledge.workspace.google.com/admin/gmail/advanced/hosted-s-mime-faq>, <https://support.google.com/mail/answer/6330403>
- Proton: <https://proton.me/support/how-to-use-pgp>, <https://proton.me/support/pgp-mime-pgp-inline>, <https://proton.me/blog/security-updates-2019>, <https://proton.me/support/what-is-encrypted-within-protonmail>
- Apple: <https://support.apple.com/en-us/102245>, <https://support.apple.com/guide/mail/use-personal-certificates-mlhlp1179/mac>, <https://support.apple.com/guide/security/digital-signing-and-encryption-secd0da50a09/web>
- Microsoft: <https://support.microsoft.com/en-us/outlook/mail/set-up-outlook-to-use-s-mime-encryption>, <https://learn.microsoft.com/en-us/purview/ome>
- Autocrypt: <https://docs.autocrypt.org/level1.html>
- WKD draft, revision 22: <https://www.ietf.org/archive/id/draft-koch-openpgp-webkey-service-22.html>

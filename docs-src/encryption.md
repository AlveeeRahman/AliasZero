# Encryption

AliasZero works the same with or without encryption. Everything on this page is optional, and plain mail keeps working at every step.

The provider facts here were read on each provider's own help pages on 2026-11-30. The list of pages is at the end. Anything those pages didn't confirm is marked "not checked".

## What is on already

You don't set anything up for these.

- Every hop uses TLS. The Email Worker posts only to an `https://` address. The server sends through your SMTP provider with implicit TLS on port 465 or STARTTLS on port 587, needs TLS 1.2 or later and checks the certificate.
- The database is sealed. Customer addresses, names and reply tokens are stored with AES-256-GCM. The key comes from `ALIASZERO_DATA_KEY`, or from the key file next to the database, which is made on first start. Back that key up. Without it nobody can read the stored conversations, and replies to old threads stop working.
- Mail bodies are not stored. The one exception is an Outlook start mail held for your confirmation. It is sealed. It is deleted once it is sent, or at the next daily clean-up after its 24 hour hold ends. The ids needed to thread replies are kept, and they expire after `ALIASZERO_KEEP_DAYS`.

## Level 1: make senders use TLS to reach you

This level uses MTA-STS and TLS-RPT. Without MTA-STS, a sending server may fall back to plain SMTP if someone in the middle strips the STARTTLS offer. MTA-STS tells senders to refuse that.

Cloudflare's MTA-STS page gives these steps:

1. Add a CNAME `_mta-sts.example.com` pointing to `_mta-sts.mx.cloudflare.net`, with the proxy off.
2. Create a Worker on `mta-sts.example.com` that serves Cloudflare's policy file from `https://mta-sts.mx.cloudflare.net/.well-known/mta-sts.txt`. The page has the Worker code.
3. Start in `mode: testing`, as the page advises. Watch the TLS-RPT reports for a few weeks before you switch to `enforce`.

For the reports, add a TXT record at `_smtp._tls.example.com`:

```text
v=TLSRPTv1; rua=mailto:tls-reports@example.com
```

Cloudflare doesn't set up TLS-RPT for you, so the record and the mailbox that gets the reports are yours. The doctor checks both records and warns when one is missing.

## Level 2: end-to-end encryption with customers

Two things apply whichever provider you use.

1. AliasZero can't read inside an encrypted message, so it can't clean one. It normally removes your private address from quotes and signatures. Inside an encrypted part it can't. Delete the quoted text and your signature before you encrypt a reply. The test `TestEncryptedRepliesPassThroughUnchanged` shows that an encrypted reply reaches the customer byte for byte.
2. A signature names the key or certificate that made it. If you sign with a key or certificate made for your personal address, the customer can see that address in the signature details. Use one made for the support address instead. Whether your mail app lets you sign mail from your personal address with a key for another address depends on the app. That was not checked.

What AliasZero does with encrypted and signed mail today:

| What you or the customer send | What happens | Test |
| --- | --- | --- |
| You send an encrypted reply, PGP/MIME or S/MIME | Passed through unchanged | `TestEncryptedRepliesPassThroughUnchanged` |
| A customer sends mail encrypted to the support key | Forwarded to you unchanged. Your mail app needs the private half of the support key to open it | `TestEncryptedCustomerMailIsForwardedUnchanged` |
| Your mail app adds an Autocrypt header with your own address | Dropped, so it never reaches the customer | `TestAnAutocryptHeaderFromTheOwnerIsDropped` |
| You send a signed reply: PGP/MIME, inline PGP, or S/MIME with a separate signature | Sent on unsigned. The signature, its certificate and any attached public key are left out, because they name your key and with it your address. The text is rewritten like any other reply | `TestAPGPSignedReplyGoesOutUnsigned`, `TestASignedProtonReplyWithItsPublicKeyGoesOut`, `TestAnInlinePGPSignatureIsStripped` |
| You send an opaque S/MIME signed reply (`smime.p7m`) that names your address | Refused. The bounce tells you to send it again without signing, because it can't be taken apart | `TestASignedPartWithAHiddenLeakIsRewrittenOrRefused` |

Encrypted replies through the alias are planned for version 2. See the [release notes](release-notes.md).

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

AliasZero can do the encryption itself, so you don't need a PGP mail app for the customer's side. It is off until you turn it on. It only ever warns: if a key can't be used, the mail goes out plain, as it would with PGP off.

| Setting | What it does |
| --- | --- |
| `ALIASZERO_PGP=on` | The main switch. `off`, the default, turns everything below off. With `on`, you also need one or both of the two settings below. |
| `ALIASZERO_PGP_OWNER_KEY=/etc/aliaszero/owner.asc` | Forwards to you are encrypted to this public key, so your mail provider stores only the encrypted copy. It must be a full path. |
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
   sudo -u aliaszero aliaszero doctor
   ```

   It shows `ok owner PGP key <fingerprint> can encrypt`, or what is wrong.

Each forward then carries an `X-AliasZero-PGP` header that says whether it was encrypted and to which key. If your key has run out or was revoked, the forward arrives plain with the reason in that header. The doctor warns 30 days before the end date.

### Encrypt replies to customers who publish a key

Add `ALIASZERO_PGP=on` and `ALIASZERO_PGP_WKD=on`. To see what a customer's address publishes, run:

```bash
sudo -u aliaszero aliaszero wkd jane@example.org
```

### What to know

- Only version 4 keys are used, because every OpenPGP mail app reads them. A newer version 6 key is skipped, and that mail goes out plain.
- Subject, From, To and the date stay readable. All PGP/MIME mail works this way (RFC 3156), so servers can deliver and thread it.
- Your private address is still removed first. AliasZero cleans a reply and then encrypts it.
- Mail that is already encrypted is passed through and never wrapped twice.
- The lookup follows the WKD draft, revision 22. It tries the `openpgpkey.` host first, and the domain itself only when that host doesn't exist. It uses https only and follows redirects only to https. It refuses private, loopback and link-local addresses, reads at most 256 KB, gives up after 5 seconds and keeps each answer for an hour. Of a published key it keeps only the user ID for the customer's exact address, as the draft requires.
- The lookup tells the customer's domain that someone looked up the address. That domain learns this anyway when the reply arrives.
- The library is gopenpgp v3.5.2 (MIT) on ProtonMail go-crypto v1.5.2 (BSD-3), the code Proton uses.

AliasZero doesn't publish a key for the support address itself, and doesn't add or check ARC headers.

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

# Encryption with AliasZero

AliasZero works the same whether or not you use encryption. Everything on this page is optional, and plain mail keeps working at every step.

Provider facts on this page were read on the providers' own help pages on 2026-11-30. The list of pages is at the end. Anything not confirmed there is marked "not checked".

## What is already on, with nothing to set up

- **Every hop uses TLS.** The Email Worker only posts to an `https://` address. The server only sends through SMTP with STARTTLS and TLS 1.2 or later, and checks the certificate.
- **The database is sealed.** Customer addresses, names and reply tokens are stored with AES-256-GCM. The key comes from `ALIASZERO_DATA_KEY` or the key file next to the database, made on first start. Back that key up. Without it the stored conversations cannot be read, and replies to old threads stop working.
- **Mail bodies are not stored**, except an Outlook start mail held for the owner's confirmation, which is sealed and deleted once sent or after its 24 hour hold. Only the ids needed to thread replies are kept, and they expire after `ALIASZERO_KEEP_DAYS`.

## Level 1: make senders use TLS to reach you (MTA-STS and TLS-RPT)

Without MTA-STS, a sending server may fall back to plain SMTP if someone in the middle strips the STARTTLS offer. MTA-STS tells senders to refuse that.

Cloudflare's MTA-STS page gives these steps:

1. Add a CNAME `_mta-sts.yourdomain` pointing to `_mta-sts.mx.cloudflare.net`, with the proxy off.
2. Create a Worker on `mta-sts.yourdomain` that serves Cloudflare's policy file from `https://mta-sts.mx.cloudflare.net/.well-known/mta-sts.txt`. The page has the Worker code.
3. Start in `mode: testing`, as the page advises, and watch TLS-RPT reports for a few weeks before switching to `enforce`.

For the reports, add a TXT record at `_smtp._tls.yourdomain`:

```
v=TLSRPTv1; rua=mailto:tls-reports@yourdomain
```

Cloudflare does not set up TLS-RPT for you, so the record and the mailbox that receives the reports are yours.

## Level 2: end-to-end encryption with customers

Two things to know before you turn it on, whichever provider you use:

1. **AliasZero cannot read inside an encrypted message, so it cannot clean it.** Normally it removes your private address from quotes and signatures. Inside an encrypted part it can't. Delete the quoted text and your signature before you encrypt a reply. The test `TestEncryptedRepliesPassThroughUnchanged` shows an encrypted reply reaches the customer byte for byte.
2. **A signature names the key or certificate that made it.** If you sign with a key or certificate made for your personal address, the customer can see that address in the signature details. Use a key or certificate made for the support address instead. Whether your mail app lets you sign mail from your personal address with a key for another address depends on the app, and was not checked here.

What AliasZero does with encrypted mail today:

| Direction | What happens | Test |
|---|---|---|
| You send an encrypted reply (PGP/MIME or S/MIME) | Passed through unchanged | TestEncryptedRepliesPassThroughUnchanged |
| A customer sends mail encrypted to the support key | Forwarded to you unchanged. Your mail app needs the support key's private half to open it | TestEncryptedCustomerMailIsForwardedUnchanged |
| Your mail app adds an Autocrypt header with your own address | Dropped, so it never reaches the customer | TestAnAutocryptHeaderFromTheOwnerIsDropped |
| You send a signed reply (PGP/MIME, inline PGP, or S/MIME with a separate signature) | Sent on unsigned. The signature, its certificate and an attached public key are left out, because they name your key and with it your address, and the text is rewritten like any other reply | TestAPGPSignedReplyGoesOutUnsigned, TestASignedProtonReplyWithItsPublicKeyGoesOut, TestAnInlinePGPSignatureIsStripped |
| You send an opaque S/MIME signed reply (`smime.p7m`) that names your address | Refused with a message telling you to send it unsigned, because it can't be taken apart | TestASignedPartWithAHiddenLeakIsRewrittenOrRefused |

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

AliasZero can do the encryption itself, so you don't need a PGP mail app for the customer's side. It is off until you turn it on, and it only ever warns: if a key can't be used, the mail goes out plain, as it does today.

| Setting | What it does |
|---|---|
| `ALIASZERO_PGP=on` | The main switch. `off` (the default) turns everything below off. |
| `ALIASZERO_PGP_OWNER_KEY=/etc/aliaszero/owner.asc` | Forwards to you are encrypted to this public key, so your mail provider stores only the encrypted copy. |
| `ALIASZERO_PGP_WKD=on` | Before a reply goes out, AliasZero looks for a key the customer publishes through WKD (Web Key Directory). If it finds one, the reply is encrypted to it. If not, the reply goes out plain. |

**To encrypt forwards to you:**

1. Export your public key, never the private one: `gpg --export --armor you@proton.me > owner.asc`. In Proton Mail, the public key is under Settings > Encryption and keys.
2. Copy it to the server: `sudo install -m 0640 -o root -g aliaszero owner.asc /etc/aliaszero/owner.asc`.
3. Add `ALIASZERO_PGP=on` and `ALIASZERO_PGP_OWNER_KEY=/etc/aliaszero/owner.asc` to `/etc/aliaszero/env`, then `sudo systemctl restart aliaszero`.
4. Run `sudo -u aliaszero aliaszero doctor`. It shows `ok owner PGP key ... can encrypt`, or what is wrong.

Each forward then carries an `X-AliasZero-PGP` header that says whether it was encrypted and to which key. If your key has run out or was revoked, the forward arrives plain with the reason in that header, and the doctor warns 30 days before the end date.

**To encrypt replies to customers who publish a key:** add `ALIASZERO_PGP=on` and `ALIASZERO_PGP_WKD=on`. Check a customer's address with `aliaszero wkd jane@example.org`.

What to know:

- **Only version 4 keys are used.** Every OpenPGP mail app reads them. A newer version 6 key is skipped, and that mail goes out plain.
- **Subject, From, To and the date stay readable.** That is how all PGP/MIME mail works (RFC 3156), so servers can deliver and thread it.
- **Your private address is still removed first.** AliasZero cleans a reply and then encrypts it.
- **Mail that is already encrypted is passed through,** never wrapped twice.
- **The lookup is careful.** It follows the WKD draft (revision 22, July 2026): the `openpgpkey.` host first, the domain itself only when that host doesn't exist, https only, redirects only to https. It refuses any private or local address, reads at most 256 KB, gives up after 5 seconds and keeps each answer for an hour. Of a published key it keeps only the user ID for the customer's exact address, as the draft requires.
- **The lookup tells the customer's domain that someone looked up the address.** That domain already learns this when the reply arrives.
- **The library is gopenpgp v3.5.2 (MIT) on ProtonMail go-crypto v1.5.2 (BSD-3),** the code Proton uses.

Not built: AliasZero does not publish a key for the support address itself, and does not add or check ARC headers.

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

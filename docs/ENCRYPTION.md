# Encryption with AliasZero

AliasZero works the same whether or not you use encryption. Everything on this page is optional, and plain mail keeps working at every step.

Provider facts on this page were read on the providers' own help pages on 2026-11-30. The list of pages is at the end. Anything not confirmed there is marked "not checked".

## What is already on, with nothing to set up

- **Every hop uses TLS.** The Email Worker only posts to an `https://` address. The server only sends through SMTP with STARTTLS and TLS 1.2 or later, and checks the certificate.
- **The database is sealed.** Customer addresses, names and reply tokens are stored with AES-256-GCM. The key comes from `ALIASZERO_DATA_KEY` or the key file next to the database, made on first start. Back that key up. Without it the stored conversations cannot be read, and replies to old threads stop working.
- **Mail bodies are not stored.** Only the ids needed to thread replies are kept, and they expire after `ALIASZERO_KEEP_DAYS`.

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
| You send a signed reply that names your address in the text | Refused with a message telling you to remove it, because rewriting would break the signature | TestLeakPolicyBlockAndSignedParts |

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

## Planned, not built yet

These need claims that were not confirmed on 2026-11-30, or code that is not written, so none of it is in AliasZero yet:

- **A support key served by AliasZero.** Publishing the support address's public key through WKD and Autocrypt, so customers' apps can encrypt to it without asking. The libraries for this (ProtonMail go-crypto and gopenpgp, both permissive licences) fit the code, but WKD's current standing was not confirmed, so nothing was built on it.
- **ARC.** Whether the big providers still rely on ARC headers was not confirmed, so AliasZero neither adds nor checks them.

## Pages read

- Cloudflare MTA-STS: https://developers.cloudflare.com/email-service/configuration/mta-sts/
- RFC 8461 (MTA-STS) and RFC 8460 (TLS-RPT): https://www.rfc-editor.org/rfc/rfc8461.html , https://www.rfc-editor.org/rfc/rfc8460.html
- RFC 3156 (PGP/MIME): https://www.rfc-editor.org/rfc/rfc3156.html
- Gmail S/MIME: https://knowledge.workspace.google.com/admin/gmail/advanced/turn-on-hosted-s-mime-for-message-encryption , https://knowledge.workspace.google.com/admin/gmail/advanced/hosted-s-mime-faq , https://support.google.com/mail/answer/6330403
- Proton: https://proton.me/support/how-to-use-pgp , https://proton.me/support/pgp-mime-pgp-inline , https://proton.me/blog/security-updates-2019 , https://proton.me/support/what-is-encrypted-within-protonmail
- Apple: https://support.apple.com/en-us/102245 , https://support.apple.com/guide/mail/use-personal-certificates-mlhlp1179/mac , https://support.apple.com/guide/security/digital-signing-and-encryption-secd0da50a09/web
- Microsoft: https://support.microsoft.com/en-us/outlook/mail/set-up-outlook-to-use-s-mime-encryption , https://learn.microsoft.com/en-us/purview/ome
- Autocrypt: https://docs.autocrypt.org/level1.html

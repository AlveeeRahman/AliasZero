# Security

## What AliasZero does

- **Only your mailboxes can send as support.** A message to a reply address goes out only when its From address is in `ALIASZERO_OWNERS` and it carries a valid DKIM signature whose domain matches that From address. A forged From fails the DKIM check. A message edited after your provider signed it fails too.
- **Reply addresses cannot be guessed.** Each thread gets 20 random base32 characters (100 bits). A token only works for its own customer.
- **Your address does not leak through headers.** The message sent to the customer is rebuilt. It keeps only the MIME headers of your reply (Mime-Version, Content-Type, Content-Transfer-Encoding, Content-Language) and AliasZero writes everything else. Received, DKIM-Signature, Return-Path, X-Mailer, X-Gm-* and your provider's own Message-ID are all dropped. References are mapped to ids the customer has seen, and ids from your side are left out.
- **No header injection.** Every value AliasZero writes has CR and LF removed.
- **Only the Worker can post mail.** The endpoint checks an HMAC-SHA256 signature over the timestamp, both envelope addresses and the SHA-256 of the body, with a shared secret. Requests older than five minutes are refused. Caddy only accepts the request from Cloudflare's addresses, and only on `/aliaszero/inbound`.
- **Mail loops are dropped.** A message that claims to come from your own domain to the support address is not forwarded.
- **TLS only.** The SMTP sender refuses to send without TLS 1.2 or later.
- **Minimal storage.** No bodies or subjects are kept, and threads expire after `ALIASZERO_KEEP_DAYS`.

## What AliasZero does not do

- **It does not clean the body.** Your typed signature, "Sent from my iPhone", your provider's footer and any quoted text you leave in go to the customer as written. Set your mailbox signature to the one you want customers to see, or delete it when you reply.
- **It does not hide that the customer wrote to you.** Your provider and Cloudflare see every message, as they do today.
- **It does not encrypt mail at rest.** Proton stores the forwarded copy as any other incoming mail, encrypted with your key. The SMTP provider sees the outgoing mail in clear.
- **It does not filter spam.** Cloudflare Email Routing's own checks run first. Everything that passes them is forwarded.
- **It trusts your mailbox provider's DKIM.** If someone signs in to your Gmail, they can reply as support. Protect the owner mailboxes with two-step sign-in.
- **It does not send Cc or Bcc.** A reply goes only to the customer of that thread.

## Reporting a problem

Open a private security advisory on the repository, or write to the support address of the project. Please do not open a public issue for a security problem.

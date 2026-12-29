# How it works

AliasZero sits between Cloudflare and your mailbox. Customer mail goes in through Cloudflare, gets a private reply address, and reaches you. Your reply comes back the same way, is checked, cleaned of your address, and goes out from the support address.

The addresses on this page are placeholders. `support@example.com` is the support address, `you@example.net` is the mailbox you reply from, and `jane@customer.example` is a customer.

## The parts

- Cloudflare Email Routing receives mail for your domain and hands it to the Email Worker.
- The Email Worker posts the raw message to your server over HTTPS, signed with a shared secret.
- The AliasZero server checks the signature, decides what the mail is, and builds the message that goes out.
- Outgoing mail is signed for your domain, so it passes DMARC. It leaves through an SMTP relay, or AliasZero signs and delivers it itself on port 25 ([Sending mail](sending.md)).
- One SQLite file on your server holds the conversations, with customer details sealed.

## A customer writes in, and you reply

```{image} ../docs/images/workflow/reply-flow.png
:alt: How a reply moves through AliasZero, in eight steps with one optional step. 1, Jane writes to support@example.com from any mail app. 2, Cloudflare Email Routing receives it and the Email Worker posts it to your server, signed with your secret. 3, AliasZero checks the signature and its age, drops bounces, loops and repeats, and finds or opens Jane's conversation with its own reply address. Optional and off until you turn it on: the mail shield builds the mail and its files again from their harmless parts, and keeps the original when something was left out, which you get by answering the note. With the shield off, the mail goes straight on. 4, the mail reaches your mailbox from Jane via Support, at a reply+ address, sent over TLS 1.2 or later by your SMTP provider or by AliasZero itself. 5, you answer, your mail provider signs the reply with DKIM, and it comes back through Cloudflare. 6, AliasZero checks the reply: From is an owner, DKIM passes and signs Date and Message-ID, the reply address is in a signed To or Cc or Microsoft signed it, and the date is at most 7 days back and 1 day ahead. An auto-reply is dropped and anything else that fails bounces, and when your provider signed it the reason goes to your own mailbox in a note. 7, your address becomes support@ and your name the support name. 8, Jane gets the answer from support@example.com in the same thread.
:width: 100%
```

1. A customer writes to `support@example.com`. The Worker posts the raw message to AliasZero with an HMAC signature.
2. AliasZero opens a conversation with a random reply token. It forwards the mail to you From and Reply-To `reply+<token>@example.com`, with a display name such as `Jane (jane@customer.example) via Example Support`.
3. You press Reply. Your provider sends the answer to the reply address, so Cloudflare hands it back to the Worker.
4. AliasZero checks that the answer came from one of your owner mailboxes, with a valid DKIM signature from that mailbox's own domain.
5. It builds a new message from the support address to the customer, threaded onto the mails the customer already has. Your addresses are removed from the quoted text. The body and attachments otherwise go through as written.
6. The mail is signed for your domain and goes out over TLS. The customer's next mail joins the same conversation.

The forward's From and Reply-To are both the `reply+` address. Some mail apps answer to From and others to Reply-To, so plain Reply goes back through AliasZero either way.

## Reply addresses

Each conversation has its own reply address, `reply+<token>@example.com`. The token is 20 random characters, lower-case letters and the digits 2 to 7, which carry 100 bits. It is how a reply finds its customer.

A reply address only lets mail out when it comes from one of your owner mailboxes, signed by that mailbox's provider. Anyone else who writes to it gets a bounce: "this address only accepts replies from the mailbox owner". A stranger and a failed signature get the same bounce, so the bounce can't be used to test a guess of your address.

You can close a conversation with `aliaszero revoke`, and its reply address stops working. Conversations with no activity for 180 days are deleted.

## Subject start

The standard way to write first. Write a new mail to the support address itself and put the person's address and a colon at the front of the Subject:

```text
To:      founder@example.com
Subject: jane@customer.example: Your listing is live
```

AliasZero sends it to `jane@customer.example` from `founder@example.com` with the Subject `Your listing is live`. It goes out only when the mail comes from a mailbox that answers for that support address, with a valid DKIM signature from its provider that covers the Subject. Keep the support address alone in To: if the person is also in To or Cc, it is refused, because they already have a copy from your mailbox. Mail from anyone else, mail that fails the owner checks, or mail with an ordinary Subject is forwarded as normal support mail. The clients build the Subject with `SubjectStart` in Go, `subjectStart` in TypeScript and `subject_start` in Python.

A Subject start from a provider that does not sign To, such as Outlook, gets a confirmation note, because the signature can't show that you sent the mail to the support address. Answer the note within 24 hours to send it.

## Start addresses

A start address lets you write first, from the support address. It also moves someone who wrote to your own mailbox over to support.

The form is `reply+new.<part before @>=<domain>@<your domain>`, all lowercase. For `jane@customer.example` on `example.com` it is:

```text
reply+new.jane=customer.example@example.com
```

The last `=` stands for the `@`, because a domain never holds one. Write a new mail from your own mailbox, put the start address alone in To, and send it. AliasZero runs the same owner checks as a reply, joins or opens the customer's conversation, and sends your mail from `support@example.com`. Their answer comes back with a `reply+` address, so from then on you press Reply.

When your mailbox answers for more than one support address, the start goes out as the first one in `ALIASZERO_ALIASES`. To choose, add `=` and the local part of the address to use before the `@`: `reply+new.jane=customer.example=sales@example.com` writes as `sales@example.com`. It is refused if your mailbox does not answer for that address.

A start address is refused when it names no valid address, names the support domain or one of your owner mailboxes, or comes from anyone who is not an owner. The clients have a helper that builds one: `StartAddress` in Go, `startAddress` in TypeScript and `start_address` in Python. `StartAddressAs` in Go, the fourth argument of `startAddress` and `as_local` in `start_address` choose the support address.

| The mail you are answering | What you do | What the customer sees |
| --- | --- | --- |
| A customer wrote to `support@` | Press Reply. Change nothing. | Your answer from `support@` |
| A customer wrote to your own mailbox | Write to `support@` with `their@address: Subject` | Your answer from `support@` |
| You want to write first | Write to `support@` with `their@address: Subject`, or to their start address | A mail from `support@` |

```{note}
If someone wrote to your personal address before you set up AliasZero, that conversation lives in your personal mailbox. Pressing Reply there goes straight out from your own address. AliasZero never sees that mail, so it can't stop it. Write a Subject start instead.
```

## Outlook and start addresses

Outlook.com and Microsoft 365 sign From, Date, Subject and Message-ID, but never To. So their signature can't show that you sent a mail to a given start address. Someone holding a recent Outlook mail of yours could change its To to any start address. So AliasZero holds such a mail and asks you first.

```{image} ../docs/images/workflow/start-confirm.png
:alt: How an Outlook start mail is confirmed. You write from Outlook to a start address. AliasZero sees that Microsoft's signature does not cover To, so it holds the mail and sends you a note from the support name with confirmation after it. You reply to the note within 24 hours, and AliasZero sends your held mail to the customer from support@. If you did not write that mail, you ignore the note and nothing is sent.
:width: 100%
```

1. You write from Outlook to `reply+new.jane=customer.example@example.com`.
2. AliasZero holds the mail and sends you a note. It comes from the support name with "confirmation" after it, with the subject "Confirm: send your mail to jane@customer.example?". The note names the person and the subject. When the held mail has a plain text part in UTF-8 or ASCII, the note also shows its first lines.
3. Reply to the note within 24 hours. Your held mail goes out as it is. What you type in that reply is not sent.
4. If you didn't just write to that person, ignore the note. Nothing is sent.

The note comes from `reply+ok.<code>@example.com`. The code holds 128 random bits. It works once, for 24 hours, and only from the mailbox that wrote the held mail. An out-of-office reply to the note doesn't count.

A few limits keep this safe:

- One Outlook mail can be held for one start address only. Write a separate mail for each person.
- At most 20 notes go out in 24 hours. `ALIASZERO_CONFIRM_DAILY_LIMIT` changes that.
- `ALIASZERO_OUTLOOK_START=refuse` refuses such mail instead of holding it.
- Replies to `reply+` addresses are never held. Start mail from Proton, iCloud and other providers that sign To goes out at once.

## What the server keeps

One SQLite file, `/var/lib/aliaszero/aliaszero.db`. Its key is kept apart from it, in the encrypted credential `/etc/aliaszero/data-key.cred`. The file holds:

- Conversations: the reply token, the support address, the customer's name and address, and when the conversation started and last moved. The token, name and address are sealed.
- Message ids: the ids each side has seen, so replies thread correctly.
- Limits and replay checks: blind indexes only, never an address.
- Customer PGP keys, when WKD lookup is on.
- Held start mails: the sealed owner, customer and start address of each held mail, kept 30 days. The mail itself is removed sooner, as the next paragraph says.

Message bodies and subjects are stored only for mail that is held or waiting, and always sealed. A start mail held for your confirmation goes once it is sent, or at the next daily clean-up after its 24 hour hold ends. A customer's mail held for your decision and an original the [mail shield](mail-shield.md) kept go after 30 days. Mail in the queue, when AliasZero delivers it itself, goes once it is delivered or given up.

Quiet conversations are deleted once a day after `ALIASZERO_KEEP_DAYS`, 180 days by default. The record that a reply or start was sent is kept 30 days, even when the conversation goes sooner, so an old copy can't be sent twice.

Logs mask customer and owner addresses and tokens. The support address is shown as it is. `journalctl -u aliaszero` shows at least one line per message with its outcome, such as `forwarded`, `replied` or `started`.

## When the server is down

If the Worker can't reach the server, or gets no answer within 90 seconds, it tells the sender's server to try again later. The mail arrives late, but always through the relay with a `reply+` address. This is `ALIASZERO_FALLBACK=retry`, the default. The [Worker settings](configuration.md#worker-variables) list the other two modes.

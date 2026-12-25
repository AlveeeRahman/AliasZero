# Reply routing

How an answer leaves from `support@` and never from your own mailbox, how an answer can still leave from your own address, and how to check that routing works.

The addresses below are placeholders. `support@example.com` is the support address, `you@mail.example` is the mailbox you reply from, and `jane@customer.example` is a customer.

## The short version

| The mail you are answering | What you do | What the customer sees |
| --- | --- | --- |
| A customer wrote to `support@` | Press Reply. Change nothing. | Your answer from `support@` |
| A customer wrote to your own mailbox | Write to `support@` with `their@address: Subject` | Your answer from `support@` |
| You want to write first | Write to `support@` with `their@address: Subject`, or to their start address | A mail from `support@` |

A start address is `reply+new.<part before @>=<domain>@<your domain>`, all lowercase. For `jane@customer.example` on `example.com` it is `reply+new.jane=customer.example@example.com`.

## How an answer can still leave from your own address

If a person wrote to your personal address before you set up AliasZero, the whole conversation lives in your personal mailbox. Reply then goes straight out from your personal address. The mail never touches the support domain, so AliasZero never sees it, and no server can stop it. A mail provider can only send as `support@` itself on a plan that supports custom domains.

Answers to mail that came in through `support@` go through `reply+` addresses and reach people from `support@`, as designed.

A review found three places where the owner's address could still slip out, and 1.6 closes them:

1. **The forward's From.** A forward came From `support@` with `Reply-To: reply+<token>@`. A mail app that answers to From rather than Reply-To would have sent the answer to `support@` from the owner's address. The forward's From is now the same `reply+` address as its Reply-To, the way reverse-alias services work.
2. **No way to start from `support@`.** Someone who wrote to the owner's own address could only be answered from that address. The start address fixes this. After one mail from a start address, their answers come to `support@` and plain Reply works from then on.
3. **The Worker's raw fallback.** When the server was down or busy, the Email Worker forwarded customer mail raw to the owner's inbox. That copy had no `reply+` address, so Reply would answer from the owner's address. The Worker now tells the sender's server to retry later (`ALIASZERO_FALLBACK=retry`, the default), and the mail arrives through the relay once the server is back.

A contact form that hands its copies to AliasZero should follow the same rule. If the form sends a fallback copy by SMTP when AliasZero is unreachable, set that copy's Reply-To to the sender's start address, never to the sender. The Go, TypeScript and Python clients have a `StartAddress` helper for this.

## How a reply address works

1. A customer writes to `support@example.com`. Cloudflare Email Routing hands the mail to the Email Worker, which posts it to AliasZero, signed.
2. AliasZero opens a conversation with a random token and forwards the mail to you From and Reply-To `"Jane (jane@customer.example) via Example Support" <reply+<token>@example.com>`.
3. You press Reply. Your answer goes to `reply+<token>@example.com`, which Cloudflare hands back to the Worker.
4. AliasZero checks that the answer came from one of your mailboxes with a valid DKIM signature, removes your addresses from the body, and sends it to the customer from `support@example.com` in the same thread.

## Subject start: write first without a start address

Write a new mail to the support address itself, for example `founder@example.com`, and put the person's address and a colon at the front of the Subject:

```text
To:      founder@example.com
Subject: jane@customer.example: Your listing is live
```

AliasZero sends it to `jane@customer.example` from `founder@example.com`, with the Subject `Your listing is live`. Their answer comes back with a `reply+` address, as for any start.

It goes out only when all of these hold:

1. The mail comes from a mailbox that answers for that support address.
2. Its provider's DKIM signature is valid and covers Subject, Date and Message-ID, and it is recently dated. Gmail, Proton, iCloud and Outlook all sign Subject. The signed Subject is what ties the mail to the person, so a copy of it can't be sent to someone else.
3. The Subject starts with an address and a colon. `Jane Doe <jane@customer.example>: Hi` works too.

Put the support address alone in To. If the person is also in To or Cc, the mail is refused: they already got a copy straight from your mailbox. A copy that arrives again is sent once. Outlook.com and Microsoft 365 don't sign To, so their signature can't show that you sent the mail to the support address. Since 2.2.0 every Subject start whose To is not signed is held, as a start address mail is (below): you get a confirmation note, and your reply to it within 24 hours sends the mail as the address you wrote to. `ALIASZERO_OUTLOOK_START=refuse` refuses such mail instead of holding it.

Mail to the support address with any other Subject, or from anyone who is not an owner, is ordinary support mail and is forwarded as usual. A Subject start that fails a check is refused and bounced back to you with the reason. `reply+new.founder@example.com` (a start address with no `=`) works the same way.

## How a start address works

You write a new mail in your own mailbox, To `reply+new.jane=customer.example@example.com`, and send it.

1. Cloudflare hands it to the Worker like any `reply+` mail. The `reply@` rule with Subaddressing already matches it, so nothing changes in Cloudflare or DNS.
2. AliasZero reads the customer's address from the part after `new.`. The last `=` stands for the `@`, because a domain never contains one.
3. It runs the same owner checks as a reply: the mail must come from one of your mailboxes, carry a valid DKIM signature from that mailbox's domain that covers Date, Message-ID, To and every Cc, name the start address in To or Cc, and be recently dated. It counts toward the one daily total. Forwards stop before that total is reached, so part of it is always left for your replies and starts.
   Outlook.com and Microsoft 365 sign neither To nor Cc, so their signature can't show that you sent the mail to this start address. Since 1.7 such a mail is held, and you get a note from `reply+ok.<code>@example.com` naming the person and the subject, and the first lines when the mail has a plain text part in UTF-8 or ASCII. Reply to the note within 24 hours and your held mail goes out as it is. What you write in that reply is not sent. If you didn't just write to that person, ignore the note. One Outlook mail can start one conversation, so write a separate mail for each person. `ALIASZERO_OUTLOOK_START=refuse` refuses such mail instead of holding it.
4. It joins the customer's open conversation, or opens one, and sends your mail to the customer from `support@example.com`. Your addresses are removed from the body. The threading headers keep only ids this conversation already has, as the customer saw them, and ids made under the customer's own domain. Ids made by your mail provider are dropped.
5. The customer's answer comes back to `support@` and reaches you with a `reply+` address, so from then on you press Reply.

A start address is refused when it names no valid address, names the support domain or one of your own mailboxes, or comes from anyone who is not an owner.

Put the start address alone in To. If you are answering an old thread in your mailbox, you can keep the quoted text: your own addresses are removed from it.

## Set up or update

### The server

A second run of the installer keeps `/etc/aliaszero/env` and the database, and only rebuilds and restarts.

```
sudo cp /usr/local/bin/aliaszero /usr/local/bin/aliaszero.pre-update
cd /path/to/AliasZero && sudo git pull --ff-only origin main && sudo ./deploy/install.sh
/usr/local/bin/aliaszero version
systemctl is-active aliaszero
sudo journalctl -u aliaszero -n 20 --no-pager
```

The version line should name the commit you pulled. To roll back, copy the `.pre-update` binary back and run `sudo systemctl restart aliaszero`.

### The Email Worker

1. In the Cloudflare dashboard, open Workers & Pages, then `aliaszero-inbound`, then Edit code.
2. Replace the whole file with `workers/inbound/worker.js` from the same commit, then Deploy.
3. In Settings, then Variables and Secrets, set `ALIASZERO_FALLBACK` to `retry`. The old value `forward` now means `retry` too, but saying it plainly avoids surprises.

The Email Routing rules stay as they are: `support@` sends to the Worker, and `reply@` with Subaddressing catches every `reply+` address, start addresses included.

## Check that routing works

Use mailboxes you own for every test.

1. From a test mailbox, write to `support@`. It should reach your owner mailbox From `"<sender> via <support name>" <reply+<token>@...>`, and the server log should say `forwarded`.
2. Press plain Reply. The test mailbox should get your answer From `support@`, in the same thread. The log should say `replied`.
3. Open the received answer's headers. They should show `dkim=pass`, `spf=pass` and `dmarc=pass` for your domain, and none of your own addresses.
4. From your owner mailbox, write a new mail to the test mailbox's start address. It should arrive From `support@`, and the log should say `started`.
5. Answer it from the test mailbox. Your owner mailbox should get the answer with a `reply+` address.
6. From your owner mailbox, write to `support@` with the Subject `<test mailbox>: Subject test`. It should arrive From `support@` with the Subject `Subject test`, and the log should say `subject start`.
7. Write to a start address from a mailbox that is not an owner. It should bounce with a refusal.
8. Stop the server for a minute and write to `support@`. Nothing should reach your owner mailbox until the server is back, then the mail should arrive through the relay with a `reply+` address.

# Reply routing

How an answer leaves from `support@` and never from your own mailbox, what went wrong on a live install on 4 December 2026, and how to check that routing works.

The addresses below are placeholders. `support@example.com` is the support address, `you@mail.example` is the mailbox you reply from, and `jane@customer.example` is a customer.

## The short version

| The mail you are answering | What you do | What the customer sees |
| --- | --- | --- |
| A customer wrote to `support@` | Press Reply. Change nothing. | Your answer from `support@` |
| A customer wrote to your own mailbox | Write a new mail to their start address | Your answer from `support@` |
| You want to write first | Write a new mail to their start address | A mail from `support@` |

A start address is `reply+new.<part before @>=<domain>@<your domain>`, all lowercase. For `jane@customer.example` on `example.com` it is `reply+new.jane=customer.example@example.com`.

## What went wrong on 4 December 2026

AliasZero went live for one site on 2 December. Two days later the owner answered several people from the mailbox app, and one answer reached the person from the owner's own address.

The cause was the thread, not the relay. That person had written to the owner's personal address before AliasZero went live. The whole conversation lived in the personal mailbox, so Reply went straight out from the personal address. The mail never touched the support domain, so AliasZero never saw it, and no server could have stopped it. A mail provider can only send as `support@` itself on a plan that supports custom domains, and the owner's plan did not.

Answers to mail that had come in through `support@` that day went through `reply+` addresses and reached people from `support@`, as designed.

The review also found three places where the owner's address could still slip out, and 1.6.0 closes them:

1. **The forward's From.** A forward came From `support@` with `Reply-To: reply+<token>@`. A mail app that answers to From rather than Reply-To would have sent the answer to `support@` from the owner's address. The forward's From is now the same `reply+` address as its Reply-To, the way reverse-alias services work.
2. **No way to start from `support@`.** Someone who wrote to the owner's own address could only be answered from that address. The start address fixes this. After one mail from a start address, their answers come to `support@` and plain Reply works from then on.
3. **The Worker's raw fallback.** When the server was down or busy, the Email Worker forwarded customer mail raw to the owner's inbox. That copy had no `reply+` address, so Reply would answer from the owner's address. The Worker now tells the sender's server to retry later (`ALIASZERO_FALLBACK=retry`, the default), and the mail arrives through the relay once the server is back.

A contact form that hands its copies to AliasZero should follow the same rule. If the form sends a fallback copy by SMTP when AliasZero is unreachable, set that copy's Reply-To to the sender's start address, never to the sender. The Go, TypeScript and Python clients have a `StartAddress` helper for this.

## How a reply address works

1. A customer writes to `support@example.com`. Cloudflare Email Routing hands the mail to the Email Worker, which posts it to AliasZero, signed.
2. AliasZero opens a conversation with a random token and forwards the mail to you From and Reply-To `"Jane (jane@customer.example) via Example Support" <reply+<token>@example.com>`.
3. You press Reply. Your answer goes to `reply+<token>@example.com`, which Cloudflare hands back to the Worker.
4. AliasZero checks that the answer came from one of your mailboxes with a valid DKIM signature, removes your addresses from the body, and sends it to the customer from `support@example.com` in the same thread.

## How a start address works

You write a new mail in your own mailbox, To `reply+new.jane=customer.example@example.com`, and send it.

1. Cloudflare hands it to the Worker like any `reply+` mail. The `reply@` rule with Subaddressing already matches it, so nothing changes in Cloudflare or DNS.
2. AliasZero reads the customer's address from the part after `new.`. The last `=` stands for the `@`, because a domain never contains one.
3. It runs the same owner checks as a reply: the mail must come from one of your mailboxes, carry a valid DKIM signature from that mailbox's domain that covers Date, Message-ID, To and every Cc, name the start address in To or Cc, and be recently dated. It counts toward the daily limit for your replies and starts, which is kept apart from the count of forwards.
   Outlook.com and Microsoft 365 sign neither To nor Cc, so their signature can't show that you sent the mail to this start address. Since 1.7.0 such a mail is held, and you get a note from `reply+ok.<code>@example.com` naming the person and the subject, and the first lines when the mail has a plain text part in UTF-8 or ASCII. Reply to the note within 24 hours and your held mail goes out as it is. What you write in that reply is not sent. If you didn't just write to that person, ignore the note. One Outlook mail can start one conversation, so write a separate mail for each person. `ALIASZERO_OUTLOOK_START=refuse` refuses such mail instead of holding it.
4. It joins the customer's open conversation, or opens one, and sends your mail to the customer from `support@example.com`. Your addresses are removed from the body. The threading headers keep only ids this conversation already has, as the customer saw them, and ids made under the customer's own domain. Ids made by your mail provider are dropped.
5. The customer's answer comes back to `support@` and reaches you with a `reply+` address, so from then on you press Reply.

A start address is refused when it names no valid address, names the support domain or one of your own mailboxes, or comes from anyone who is not an owner.

Put the start address alone in To. If you are answering an old thread in your mailbox, you can keep the quoted text: your own addresses are removed from it.

## The live test

On 4 December 2026, on the install that carries buildforpeople.dev's `support@`, the owner pressed plain Reply in Proton Mail on a forward that came through `support@`. The answer arrived in a Gmail inbox From `BuildForPeople Support <support@buildforpeople.dev>`. That test ran on the 1.5.0 server, so it shows the `reply+` path works. The start address and the new forward From ship in 1.6.0 and need the same test after the update.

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
6. Write to a start address from a mailbox that is not an owner. It should bounce with a refusal.
7. Stop the server for a minute and write to `support@`. Nothing should reach your owner mailbox until the server is back, then the mail should arrive through the relay with a `reply+` address.

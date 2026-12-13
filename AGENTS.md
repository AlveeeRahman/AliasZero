# Notes for AI agents

These rules are for an agent that drafts or sends mail for someone who runs AliasZero, and for an agent that changes this repository. The addresses are placeholders: `support@example.com` is the support address and `you@mail.example` is the owner's own mailbox.

## Sending mail for the owner

The owner's own address must never reach a customer. Every answer leaves from the support address, through AliasZero.

1. **Never send from the owner's address to a customer.** That includes a reply in a thread the customer started at the owner's address. AliasZero can't see that mail, so it can't hide the address.
2. **Mail that came through `support@`:** reply to it as it is. Its To is a `reply+<token>@example.com` address. Don't change To, don't add Cc, and don't copy the customer's own address in.
3. **Mail that came to the owner's address directly, or a first mail:** send it from the owner's mailbox To the support address with the customer's address and a colon at the front of the Subject (`jane@customer.example: Your subject`), or To the customer's start address. Nothing else goes in To, and the customer never goes in To or Cc. The clients build the Subject with `SubjectStart` in Go, `subjectStart` in TypeScript and `subject_start` in Python.
4. **Build a start address** from the customer's address: lowercase it, keep the part before `@`, add `=`, add the domain, put `reply+new.` in front and `@` plus the support domain after. `Jane.Doe@Customer.example` on `example.com` gives `reply+new.jane.doe=customer.example@example.com`. The clients have a helper: `StartAddress` in Go, `startAddress` in TypeScript and `start_address` in Python.
5. **Check every draft before it goes.** To must be a `reply+` address or a support address on the support domain, and Cc and Bcc must be empty. If To is the customer's own address, stop and fix it.
6. **Check after sending.** The server log should say `replied` for a reply, `started` for a start address or `subject start` for a Subject start. If the owner can read the customer's copy, its From must be the support address. A bounce with "this address only accepts replies from the mailbox owner" means the mail did not come from an owner mailbox.
7. **Don't use these routes for mass mail.** A start address counts toward the daily send limit and is for answering people one by one.

## Changing this repository

- Read [docs/REPLY-ROUTING.md](docs/REPLY-ROUTING.md) before touching the relay, the Worker or a client. It says which paths could leak the owner's address and how each one is closed.
- A change must keep these true: a forward's From and Reply-To are both the `reply+` address, a start address goes through the same owner checks as a reply, and the Worker never forwards raw mail unless `ALIASZERO_FALLBACK=forward-unsafe` is set.
- A change to the start address format or the Subject start format goes into the relay and all three clients, with the shared test vectors.
- Run `scripts/ci.sh` before you push. Use placeholder addresses in code, tests and docs, never real ones.

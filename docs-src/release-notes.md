# Release notes

The tagged releases are on the [releases page](https://github.com/AlveeeRahman/AliasZero/releases).

## 2.2.4

2.2.4 is the stable release. It fixes one fault in the mail shield. If you use the mail shield, update. You change no settings.

- The [mail shield](mail-shield.md) no longer leaves out words whose colour is too close to the background. Someone who writes in a dark mail app sends light text without knowing it, and that reply could arrive empty. The words now arrive in a readable colour. Orders to an AI in such text are still left out, with a note.
- When all the words of a mail were hidden, the mail now says so and the original is kept for 30 days. Before, it arrived empty without a note.

## 2.2.3

The stable release before 2.2.3 is 2.1.1, and this list compares the two. Every new feature is off until you turn it on.

New features:

- The [mail shield](mail-shield.md) forwards a new copy of each customer mail, made from its harmless parts only. An optional scan room on a second machine handles documents that can't be made safe on the AliasZero server.
- You get a kept original back by answering the note about it.
- [Safe copy](safe-copy.md) keeps mail that could not be delivered, sealed to your offline recovery key. `aliaszero safe` opens it and sends it again.
- [Mail hosting](mail-hosting.md) runs mailboxes for customers on a Stalwart server you own.
- AliasZero knows the SMTP settings and DNS records of more [sending services](sending.md). Resend, Postmark, Mailgun and SendGrid can report bounces and complaints to it.
- `aliaszero dmarc FOLDER` reads your DMARC reports in plain words, and `aliaszero doctor --json` prints its checks for a script.
- With direct delivery, you can rotate the DKIM key with two selectors and send TLS reports to other domains.

What works differently from 2.1.1:

- Calendar invitations and mail links answer through the relay, so Accept and Decline come from the support address. This is the same with the shield on or off.
- `ALIASZERO_DAILY_SEND_LIMIT` is one total for forwards, replies and first mails together. Check that your number fits both.
- A Subject start you send from Outlook.com or Microsoft 365 waits until you answer a confirmation note.
- A reply that bounces later reaches you, with the report attached.
- When your sending service refuses the relay itself, mail waits and is tried again.
- `ALIASZERO_PIPE_RESOLVER` and `ALIASZERO_DANE_RESOLVER` take a list of resolvers, asked in order.

To update from 2.1.1:

1. Make a backup. With a recovery key set, run `sudo aliaszero backup`. Without one, copy `/etc/aliaszero` and `/var/lib/aliaszero` with the service stopped.
2. Follow [Update](setup.md#update). The installer keeps your settings and installs the new service file. AliasZero adds its new database tables at the first start.
3. Deploy the Email Worker again, so its log shows the relay's own reason when a mail has to wait.
4. Run `sudo aliaszero doctor` and send one test mail each way.

## 2.1

- Line and internal encryption are on by default between AliasZero servers. Mail to everyone else goes out the normal way.
- Internal encryption and the Line handshake use ML-DSA-65 signatures beside Ed25519.
- With rspamd, the Spamhaus lists are on by default. Their free use is for non-commercial, low-volume mail, so set `ALIASZERO_SPAM_SPAMHAUS=off` if that doesn't fit you.
- `ALIASZERO_TRUSTED_PROXIES` names the proxy in front of AliasZero, so its limits see each client's own address.
- The JavaScript client is on npm as `@aliaszero/client`.

## 2.0

- As many support addresses as you need, each with its own mailbox if you like, and more than one domain on one install.
- Subject start: write first from a support address by putting the person's address at the front of the Subject.
- A choice of an SMTP relay or direct delivery with your own DKIM key.
- Mail a customer encrypts passes through untouched.
- Post-quantum key exchange for TLS, a database key kept apart from the data, and backups sealed to an offline key.
- Line and internal encryption between AliasZero servers.
- Spam scoring with your own rspamd.

[CHANGELOG.md](https://github.com/AlveeeRahman/AliasZero/blob/main/CHANGELOG.md) is the full record of every release.

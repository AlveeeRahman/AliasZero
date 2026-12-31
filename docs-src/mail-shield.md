# Mail shield

The mail shield protects you from harmful mail, including attacks nobody has seen yet. It is off by default.

A virus scanner looks for known attacks, so it misses new ones. The shield works the other way round. It takes every mail apart and writes a new one from the harmless parts only. Whatever is not on its list of harmless parts stays behind, known or not.

You get the clean mail right away. When something was left out, AliasZero keeps the original for 30 days and the mail says how to get it. Scripts, forms, trackers and invisible characters in the text of a mail are left out without a note, because mail apps do not run or show them anyway. When all the words of a mail were hidden, the mail says so and the original is kept.

Invitations and mail links always answer through AliasZero, whether the shield is on or off, so your answer leaves from the support address.

## What it does with each part

| Part of the mail | What you get |
| --- | --- |
| The text and the Subject | The same text without scripts, forms, hidden words and invisible characters. Words too small or too see-through to read, or drawn as symbols by a symbol font, count as hidden. Orders to an AI in comments, titles and other places nobody sees are found too. A link whose text names another site shows where it goes, also when the text uses look-alike letters. A mail link writes to the sender's start address, so your answer leaves from the support address. Text in a colour too close to its background, in whatever way the colour is written, is shown in a readable colour, because people who write in a dark mail app send light text without knowing it. When such text gives orders to an AI, it is left out and you get a note. |
| Pictures from the internet | Left out, because they tell the sender that you opened the mail. `ALIASZERO_SHIELD_IMAGES=keep` keeps all but the tiny ones. |
| PNG, JPEG and GIF files | The same picture, drawn again from its pixels. |
| WEBP, BMP and TIFF files | The same picture, drawn again from its pixels as a PNG. A TIFF with several pages is treated like a document. |
| Word, Excel, PowerPoint and LibreOffice files | The same document without macros, built-in files and links that load something. Web pages and other content the program imports into the document are cleaned too. A mail link writes to the sender's start address, as in the text. |
| PDF files | The same pages with scripts, automatic actions, links to files elsewhere and mail links switched off, also when the file is encrypted with an empty password. A mail link in a PDF can't be turned into a start address, so it stops working. A file that opens both as a PDF and as another kind of file is taken out, and data after the end of a PDF is left out. A PDF with a password comes as it came, with a note that nobody could look inside it. |
| SVG, HTML, calendar and contact files | The same content without code. Invitations can still be answered, and the answer goes through AliasZero, so it leaves from the support address. A reminder that only shows its text stays. Contact cards lose pictures and sounds they would load from the internet. A file whose name opens it as a web page is always rebuilt as one, or comes as a plain text file. |
| Programs, scripts, shortcuts and disk images | Taken out. So are text files that make Office, Windows or macOS fetch, build or set something when they are opened, such as web queries, project files and configuration profiles. |
| Table files (CSV) | The same table. A cell that a table program would run as a formula starts with `'`, so it shows as text. |
| Old Office files and documents that can't be made safe | Documents with macros, old Excel 4 macro sheets or built-in files are taken out, and with a scan room a picture copy of their pages follows in a few minutes. Workbooks with a password and Outlook items that hold files are taken out. Old Office files without any of these arrive with a note, and with a scan room a picture copy follows too. |
| Zip, tar, gzip and bzip2 archives | Rebuilt file by file with the same rules as attachments. A file with a password is taken out, because nobody can look inside. Links in a tar archive are left out. An archive that different programs would read differently, or that can't be read to its end, is taken out. |
| RAR, 7z and other archives | Passed on with a note, because they can't be opened here. |
| A file whose name or type says it is another kind of file | It gets the ending of what it is. |
| Encrypted mail | Passed on as it came. Only you can read it. An S/MIME part passes only when all of it is a real encrypted message, and then under the standard name `smime.p7m`. A part that only says it is encrypted is cleaned like any other, and never keeps the `.p7m` name. S/MIME with more data after its end, or signed content that can't be read, is taken out. |
| Signed mail | Passed on as it came only when the clean copy would be the same in every part. When anything in it changed, down to a comment, a title or a style, you get the clean copy without the signature. The signature can't fit a changed mail, and anyone can label a mail as signed. |
| A part that can't be read | Taken out with a note. The rest of the mail arrives as usual. |

## Turn it on

1. Set `ALIASZERO_SHIELD=watch` and restart AliasZero. The shield changes nothing in your mail yet. The `X-AliasZero-Shield` header of each mail says what the shield would have done.
2. After a week, look at a few headers. Then set `ALIASZERO_SHIELD=on`.

To get an original, answer the note about it from the mailbox that got it. When the note came as its own mail, reply to it. When it sits at the top of a customer's mail, write to the address in the note, because Reply there goes to the customer. An empty mail is enough. It works once, while the original is kept, and the original arrives within a minute. On the server, `aliaszero held` lists the kept originals, and `aliaszero release ID` sends you one. If your sending service refuses that file type, as Amazon SES does with programs, the original stays kept and you get a short note.

The kept originals have a space of their own, shared fairly between the domains of the senders. No domain gets more than a part of it, and part of it is kept for senders who have nothing kept yet, so domains that take turns can't fill it for everyone. Another part is kept for senders whose domain vouched for the mail with a signature (DMARC with DKIM): anyone can write any domain on a mail, so senders without that can't use it. Free names under one dynamic DNS service count as one domain. When it is full, or a domain has used up its share, a mail that lost a file waits at the sender's server, which tries again later. You get a note about it at most once a day, and the log says so at most once an hour. A mail that only lost parts of its text arrives clean, with "over the keep limit, original not kept" in the `X-AliasZero-Shield` header. Nothing harmful passes and nothing is lost.

`sudo aliaszero check` cleans a small test mail and says whether the shield works on your server.

## A mail that attacks the shield itself

Reading a hostile mail is the riskiest job on the server, so AliasZero does it in a process of its own. That process gets one mail, no settings and no keys. On Linux 5.13 and newer it can't open files, and from Linux 6.7 it can't open network connections either. It has a time limit and a fixed amount of memory. The log says at each start whether files and network are shut (`files_and_network_shut=true`). The service needs the `aliaszero.service` file of this version for that.

A mail that makes it crash or hang ends that process and nothing else. AliasZero goes on with the next mail. You get a note in place of the mail that says the sender is probably hostile, and the original is kept for 30 days.

If the shield can't run on your server at all, mail still arrives as it came, with "not checked" in the `X-AliasZero-Shield` header and an error in the log.

## Mail that looks suspicious

The shield also counts a few signs that harmful mail has more often than ordinary mail. It looks for links that name one site and open another, hidden text and invisible characters. It looks at the sender too: a domain that did not vouch for the mail or looks made up, answers that go to another domain, or a company name on an address that is not the company's. Words about money and passwords count as well. When a mail has at least two of them and scores among the rarest of ordinary mail, it gets a note at the top that names them. This check never holds or removes a mail.

It works from the first mail on, because AliasZero brings counts from a set of public ordinary mails. Each mail you get takes the place of one of them, so it learns what is ordinary for you. It remembers counts, never words or addresses. It learns only from mail whose sender's domain vouched for it, that needed no cleaning and got no label, and only a few mails a day. All mail of one sender together counts as one mail. That makes it hard to teach it that attacks are normal, though not impossible, and the label is only a hint: the cleaning does not depend on it.

## The scan room

Some documents can't be rebuilt by AliasZero itself. The scan room opens them on another machine and sends back pictures of the pages. AliasZero builds a new PDF from the pictures and mails it to you beside the original mail.

The room is locked:

- Every document gets a container of its own, inside [gVisor](https://gvisor.dev/), that is thrown away afterwards.
- The container has no network, no password or key, and no file it can write to outside its own memory.
- Only pixels come back. AliasZero checks every number it reads and never opens a file the room made.
- Every answer carries the number of the document it was asked for. An answer out of turn counts as a room that was taken over: you get a warning, and no picture copy of that mail is sent.
- The key of the AliasZero server opens three commands on that machine and no shell, and only from the AliasZero server's address.
- A document that crashes or jams its reader rings an alarm: you get a warning that names the file, because ordinary documents do not do that.
- Every document has a time limit, and so has the whole batch of documents that wait together. When the time for the batch runs out, the room removes its container, the mail stays kept, and you get a note that names the document. It is never sent as it came.
- When the room can't be reached or stops, AliasZero tries again later and waits longer each time. After a few tries you get a note that names the document, so nothing waits for good. A document that needed the room is never sent as it came: it stays kept, and you get it by answering the note. So does a document whose picture copy is too large to mail.

You need a second machine with 4 GB of memory or more. On that machine, run `sudo bash scanroom/setup.sh 'PUBLIC-SSH-KEY' ADDRESS` with the public SSH key and the address of the AliasZero server. The script stops with an error if the room can reach the network. It builds the room again every week, so the document reader stays up to date. After you update AliasZero, run the script again, so both machines speak the same way. If another job shares that machine, set `SCANROOM_BUSY_CHECK` to a command that succeeds while that job runs, and AliasZero leaves the machine on for it.

On the AliasZero server, set `ALIASZERO_SCANROOM_CMD` to the full path of a program that leads to `serve.py` on that machine, for example a script with one `ssh` line. `scanroom/on-demand-azure.sh` is such a program for an Azure machine that is off until a document needs it.

## What it can't do

- It can't judge what a mail asks you to do. A polite mail with a false invoice is still a polite mail.
- PDF files keep their fonts and pictures, so an attack on a PDF reader's font code could pass.
- It can't look inside encrypted mail or files with a password. Anyone who has your public S/MIME certificate, which every signed mail of yours carries, can send you encrypted mail that the shield passes unchecked.

# Mail shield

The mail shield protects you from harmful mail, including attacks nobody has seen yet. It is off by default.

A virus scanner looks for known attacks, so it misses new ones. The shield works the other way round. It takes every mail apart and writes a new one from the harmless parts only. Whatever is not on its list of harmless parts stays behind, known or not.

You get the clean mail right away. When something was left out, AliasZero keeps the original for 30 days and the mail says how to get it.

## What it does with each part

| Part of the mail | What you get |
| --- | --- |
| The text | The same text without scripts, forms, hidden words and invisible characters. A link whose text names another site shows where it goes. |
| Pictures from the internet | Left out, because they tell the sender that you opened the mail. `ALIASZERO_SHIELD_IMAGES=keep` keeps all but the tiny ones. |
| PNG, JPEG and GIF files | The same picture, drawn again from its pixels. |
| Word, Excel, PowerPoint and LibreOffice files | The same document without macros, built-in files and links that load something. |
| PDF files | The same pages with scripts and automatic actions switched off. |
| SVG, HTML and calendar files | The same content without code. Invitations can still be answered. |
| Programs, scripts, shortcuts and disk images | Taken out. |
| Old Office files and documents that can't be made safe | With a scan room, a picture copy of the pages follows in a few minutes. Without one, documents with macros are taken out and the others arrive with a note. |
| Archives with a password, RAR and 7z | Passed on with a note, because nobody can look inside. |
| Encrypted mail | Passed on as it came. Only you can read it. |
| Signed mail | Passed on as it came when there is nothing to clean. Otherwise you get the clean copy without the signature. |

## Turn it on

1. Set `ALIASZERO_SHIELD=watch` and restart AliasZero. Nothing changes in your mail. The `X-AliasZero-Shield` header of each mail says what the shield would have done.
2. After a week, look at a few headers. Then set `ALIASZERO_SHIELD=on`.

`aliaszero held` lists the kept originals, and `aliaszero release ID` sends you one as it came. If your sending service refuses that file type, as Amazon SES does with programs, the original stays kept.

## Mail that looks unusual

The shield also learns what your mail normally looks like: its size, how many links and files it has, and whether the sender's domain wrote before. It remembers counts, never words or addresses. A mail unlike the last 500 gets a note at the top.

It says nothing before it has seen 200 mails. After that it aims to be wrong about one ordinary mail in 100, and it adjusts itself to keep to that when your mail changes. One sender's domain can fill at most 25 of the 500 places, so nobody can teach it that attacks are normal by sending many. This check never holds or removes a mail.

## The scan room

Some documents can't be rebuilt by AliasZero itself. The scan room opens them on another machine and sends back pictures of the pages. AliasZero builds a new PDF from the pictures and mails it to you beside the original mail.

The room is locked:

- Every document gets a container of its own, inside [gVisor](https://gvisor.dev/), that is thrown away afterwards.
- The container has no network, no password or key, and no file it can write to outside its own memory.
- Only pixels come back. AliasZero checks every number it reads and never opens a file the room made.

You need a second machine with 4 GB of memory or more. On that machine, run `sudo bash scanroom/setup.sh`. The script stops with an error if the room can reach the network. It builds the room again every week, so the document reader stays up to date.

On the AliasZero server, set `ALIASZERO_SCANROOM_CMD` to the full path of a program that leads to `serve.py` on that machine, for example a script with one `ssh` line. `scanroom/on-demand-azure.sh` is such a program for an Azure machine that is off until a document needs it.

## What it can't do

- It can't judge what a mail asks you to do. A polite mail with a false invoice is still a polite mail.
- PDF files keep their fonts and pictures, so an attack on a PDF reader's font code could pass.
- It can't look inside encrypted mail or files with a password.
- Removing built-in files from Word and Excel documents was tested with LibreOffice, not with Microsoft Office.

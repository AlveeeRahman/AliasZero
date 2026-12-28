# everyday.csv

200 rows of counts from ordinary mail, one mail per row. They stand in for an address's own mail until it has some. No text, address or name from any mail is in the file.

Columns: links that name one site and open another, pieces of hidden text, invisible characters, sender's domain did not vouch for the mail (0 or 1), answers go to another domain (0 or 1), words about money or passwords, signs of a made-up sender domain, links to bare numbers or very long names, borrowed company name (0 or 1).

| Rows | Source |
| --- | --- |
| 110 | Mail between people, SpamAssassin public corpus, easy ham 1 |
| 50 | Newsletters and shop mail, SpamAssassin public corpus, hard ham 1 |
| 40 | Open source templates for order, invoice and account mail |

That corpus is from 2002 and 2003, before DMARC, so its mails can't say whether a domain vouched for them. One row in five is set to "did not vouch". That share is an assumption, not a measurement. It fades as an address gets mail of its own.

# Upgrade and rollback test

`run.py OLD NEW` starts the old program, then the new one, then the old one again, all on one database, and sends real mail through each. It checks that a new version with old settings forwards the same bytes, that the mail shield's watch mode changes nothing, that a burst of large mails arrives whole, and that you can go back to the old version.

It needs Python 3 and `openssl`. Everything stays on the machine it runs on, with new keys and a temporary database, so it is safe next to a running AliasZero.

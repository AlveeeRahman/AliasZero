# Keys, backups and recovery

AliasZero 2 keeps the database key away from the database, makes backups that only your own recovery key can open, and signs them so a restore can tell they came from your server and were not changed. This page covers every step: a new install, the upgrade from 1.x, backups, a restore, a lost key, key rotation and going back to 1.x.

Run the commands on the server with `sudo`, except the ones marked for your own computer. Each command takes `--env FILE`, which defaults to `/etc/aliaszero/env`.

## Where the database key lives

The database key is a small text file called a key ring. It holds the AES-256-GCM keys that seal customer addresses, names and reply tokens, and the server's backup signing key. The service looks for it in this order and uses the first one it finds:

1. `$CREDENTIALS_DIRECTORY/aliaszero-data-key`, which systemd fills from `/etc/aliaszero/data-key.cred`. This is the normal place.
2. `ALIASZERO_DATA_KEY` in the settings file.
3. `ALIASZERO_DATA_KEY_FILE`, when it is set.
4. `/etc/aliaszero/data-key.cred`, read by root only, for the command line.
5. `/etc/aliaszero/data.key`, a file only the service user can read, for machines without `systemd-creds`.
6. `aliaszero.key` next to the database, where 1.x kept it.

Every key file must be closed to other users (mode 0600 or 0400), or it is refused.

`/etc/aliaszero/data-key.cred` is an encrypted systemd credential. `sudo aliaszero key init` and `key migrate` make it with `systemd-creds encrypt --with-key=auto`. On a machine with a TPM2 chip the credential is tied to that chip and to the machine's own credential secret. Without a TPM2 chip, or inside a container, it is tied to the credential secret only, `/var/lib/systemd/credential.secret`, which only root can read. In both cases a copy of `/etc/aliaszero` alone can't be opened. With a TPM2 chip, a copy of the whole disk can't be opened on another machine either. Without one, a copy of the whole disk can, because it holds the credential secret too. They also write a small drop-in, `/etc/systemd/system/aliaszero.service.d/10-aliaszero-data-key.conf`, with one `LoadCredentialEncrypted=` line. systemd then decrypts the key when the service starts and hands it over in `$CREDENTIALS_DIRECTORY`, which it keeps in memory that is not swapped out, where the system allows it, and which only the service user can read. This needs systemd 250 or newer.

Because the service user can't open the credential file itself, run `aliaszero doctor`, `threads` and the other database commands with `sudo`. They read the key as root, then switch to the owner of the database before they open it, so no file there ends up owned by root.

`sudo aliaszero doctor` says which place the key came from, its key ids, and how backups stand.

## Make a recovery key, on your own computer

The recovery key opens every backup and the recovery copy of the database key. Keep its private half off the server.

On your own computer, with a copy of `aliaszero` you built or checked:

```sh
aliaszero key recovery-new --out recovery.key
```

This writes `recovery.key` (private, mode 0600) and `recovery.key.pub` (public). The key is a hybrid of ML-KEM-1024 and P-384 (HPKE KEM 0x0051, MLKEM1024-P384), so an attacker has to break both to open a backup. IANA lists that number, but its specification is still an Internet-Draft. Backups record the number they were made with, so a later AliasZero that adds a changed KEM can still open them. Keep `recovery.key` somewhere safe and offline, and keep a second copy. Without it the backups can't be opened.

Copy only `recovery.key.pub` to the server, then either run the installer again with `--recovery-key recovery.key.pub`, or put it in place yourself:

```sh
sudo install -m 0644 recovery.key.pub /etc/aliaszero/recovery.pub
echo ALIASZERO_RECOVERY_PUBLIC_KEY=/etc/aliaszero/recovery.pub | sudo tee -a /etc/aliaszero/env
sudo systemctl restart aliaszero
```

Then save the public half of the server's backup signing key next to your recovery key. A restore checks backups against it:

```sh
sudo aliaszero key show-signer --out signer.pub
```

## Backups

With a recovery key set, the service makes a backup when it starts and then on a timer:

| Setting | Default | What it does |
| --- | --- | --- |
| `ALIASZERO_RECOVERY_PUBLIC_KEY` | not set | The recovery public key. Without it there are no backups and no recovery copy. |
| `ALIASZERO_BACKUP_DIR` | `backups` next to the database | Where backups go. |
| `ALIASZERO_BACKUP_EVERY` | `24h` | How often. `0` turns timed backups off. At least `1m`. |
| `ALIASZERO_BACKUP_KEEP` | `7` | How many backups to keep. Older ones are deleted. |

`sudo aliaszero backup` makes one now.

The same recovery key also opens safe copies, the sealed copies of mail that could not be delivered, when `ALIASZERO_SAFE_COPY` is on. See [Safe copy](../docs-src/safe-copy.md).

Each backup is two files, `aliaszero-<time>.azbackup` and `aliaszero-<time>.azbackup.sig`. The first holds a consistent copy of the database and the key ring, sealed to your recovery public key. The second is an ML-DSA-87 signature over it, made with the server's backup signing key.

What this gives you, and what it doesn't:

- Only the holder of `recovery.key` can open a backup. A stolen backup, or a copy of the backup folder, shows nothing.
- The signature shows a backup was made by your server and not changed since. The signing key lives in the key ring on the server, so someone who controls the server can also sign. It does not protect you from a server that was already taken over when the backup was made.
- Copy the backup folder off the server yourself, for example with `rsync`. A backup that lives only on the server is lost with the server.

## The recovery copy of the key

Each time the service starts, it writes `data-key.recovery` and `data-key.recovery.sig` next to the database. They hold the key ring, sealed to your recovery key and signed like a backup. If the server loses its credential, for example after a TPM2 reset or a move to new hardware, you can get the key ring back from this copy and a copy of the database.

On your own computer:

```sh
aliaszero key recover --recovery-key recovery.key --signer signer.pub --out ring.txt data-key.recovery
```

Copy `ring.txt` to the server over a secure channel, then:

```sh
chmod 600 ring.txt
sudo systemctl stop aliaszero
sudo aliaszero key migrate --from ring.txt --replace
sudo systemctl start aliaszero
shred -u ring.txt
```

`--replace` is needed only when a different key is already in place. Without it, `migrate` never replaces a key.

## Restore a backup

On your own computer, or on the new server:

```sh
aliaszero restore --recovery-key recovery.key --signer signer.pub aliaszero-<time>.azbackup restored
```

The signature is checked before anything is written. A backup with a wrong or missing signature is refused. If you lost `signer.pub`, `--skip-signature` restores without the check and says so. The command writes `restored/aliaszero.db` and `restored/data.key` and refuses to overwrite a folder that has them.

Then, on the server, with the service stopped:

```sh
sudo rm -f /var/lib/aliaszero/aliaszero.db-wal /var/lib/aliaszero/aliaszero.db-shm
sudo install -o aliaszero -g aliaszero -m 0600 restored/aliaszero.db /var/lib/aliaszero/aliaszero.db
sudo aliaszero key migrate --from restored/data.key --replace
sudo systemctl start aliaszero
sudo aliaszero doctor
```

Remove the restored files from your computer when you are done.

## Upgrade from 1.x

AliasZero 1.x kept the key in `aliaszero.key` next to the database, so a copy of that folder held both. The 2.x installer moves it:

```sh
sudo ./deploy/install.sh --recovery-key recovery.key.pub
```

or by hand:

```sh
sudo aliaszero key migrate
sudo systemctl restart aliaszero
```

`migrate` copies the key into the encrypted credential (or `/etc/aliaszero/data.key` without `systemd-creds`), adds a backup signing key, reads the key back to check it, and writes the drop-in. Nothing in the database changes, and the old `aliaszero.key` stays where it is, so the 1.x binary can still start if you go back. If the service does not start with the credential, the installer removes the drop-in, sets the credential file aside as `data-key.cred.unused`, and starts the service on the old file again, so mail keeps flowing.

Once the service runs well from the new place:

```sh
sudo aliaszero key migrate --remove-old
```

This deletes the old file only after checking that the new place holds the same key.

## Rotate the key

```sh
sudo systemctl stop aliaszero
sudo aliaszero key rotate
sudo systemctl start aliaszero
```

`rotate` adds a new data key, seals every stored value again with it in one database transaction, then drops the older keys from the key ring. It refuses to run while the service holds the database lock. Backups made before a rotation hold the key they were made with, so they still open with your recovery key.

`sudo aliaszero key rotate-signing` makes a new backup signing key. Save the new `signer.pub` afterwards. Backups signed with the old key need the old `signer.pub`.

The index key, used to look up a conversation by its token without storing the token, is not rotated. Changing it would change every lookup key.

## Going back to 1.x

Before `key rotate`, the 1.x binary can still read the database, as long as the old `aliaszero.key` is in place. Remove the drop-in, reload systemd and put the old binary back.

After `key rotate`, the database is sealed with a version 2 key that 1.x can't read. A 1.x binary would start, but no existing conversation would open, and replies to them would fail. Don't go back to 1.x after a rotation. Restore a backup made before the rotation instead, and accept that conversations since then are lost.

## Check a download

A release can carry `SHA256SUMS.sig`, an ML-DSA-87 signature over `SHA256SUMS`, made with an offline release key. To check it, with a copy of `aliaszero` you built yourself or already trust, and the publisher's release public key:

```sh
aliaszero verify-release --pub release.pub SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
```

A copy of `aliaszero` you just downloaded can't vouch for itself, so use another one for the first check. `deploy/install.sh` builds from source and does not need this.

Publishers make the release key once, on an offline computer, and sign each release there:

```sh
aliaszero release-key-new --out release.key
aliaszero release-sign --key release.key SHA256SUMS
```

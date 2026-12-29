# Safe copy

Safe copy keeps a sealed copy of mail that AliasZero had in hand and could not deliver, so you can open it and send it again later. It is off by default.

Most mail that can't be delivered right away is not lost anyway. When your mail provider or a customer's server is down for a while, the server that sent the mail keeps it and tries again for days. Safe copy is for the rest: mail that was refused for good, mail whose sender gave up, and mail AliasZero's own delivery queue gave up on. With it on, you can open that mail and send it again later.

## What it keeps

| Mail | When a copy is kept | How it is sent again |
| --- | --- | --- |
| A customer's mail to you | Your mail provider refused it, or it failed for a while. The sender got a bounce or still tries again. | Through the relay, with every check again. |
| Your reply to a customer | The customer's server, or your sending service, refused it or it failed for a while. You got a bounce or your mail app tries again. | Through the relay, with every check again. |
| Your first mail to a customer (Subject start) | The same. | Through the relay, with every check again. |
| A mail in the delivery queue (own server or exit server) | The queue gave up on it, or the customer's server refused it for good. | Back into the delivery queue. |

A copy is kept once per mail and is never written again. When the sending server tries the same mail again, the try is counted, and when a later try gets through, the copy is removed by itself. A mail that only shares its Message-ID with another one, from another sender, removes nothing.

Safe copy never keeps mail that AliasZero refused on purpose: spam, a blocked sender, mail that failed DMARC, an unknown address or a mail loop. Mail held for your review is already kept, see `aliaszero held`.

When your mail provider refuses a customer's mail for good, the sender gets a bounce and you get a note with the sender and the Subject. These notes have a daily limit, so a flood of refused mail can't fill your inbox. The copy is kept too, also when your provider refused the mail as spam or by policy, with a code that starts with 5.7. AliasZero is the sender of every mail it forwards to you, so such a code can also mean that a check of AliasZero's own sending failed, such as a DKIM signature that did not pass.

When you confirm a held start (an Outlook mail to a start address) and it can't be sent, the copy holds your held mail, so you can send it again even after the hold ends.

Some mail never reaches AliasZero, so there is nothing to keep. When your server is down, or when the daily send limit is reached, the mail waits at the sending server, which tries again.

## How a copy is protected

Each copy is sealed to your offline recovery key, the same key that opens your backups (see [Keys, backups and recovery](https://github.com/AlveeeRahman/AliasZero/blob/main/docs/RECOVERY.md)). The seal is the same ML-KEM-1024 and P-384 envelope that backups use. The server signs each copy with its ML-DSA-87 key, so you can tell a copy came from your server and was not changed.

The server can't open its own copies. Only `recovery.key`, which you keep off the server, opens them. So a stolen server, or your own website that holds posted copies, shows nothing of the mail.

The database lists each copy with its kind, reason, size and times. It holds no address and no subject. Those are only inside the sealed copy.

Copies are written so that a crash or a power cut never leaves half a copy: each one is written to `tmp/`, flushed to disk and then moved to `new/`, the way a maildir does it.

## Turn it on

1. Make a recovery key and set `ALIASZERO_RECOVERY_PUBLIC_KEY`, as [Keys, backups and recovery](https://github.com/AlveeeRahman/AliasZero/blob/main/docs/RECOVERY.md) says. Safe copy can't be turned on without it.
2. Set `ALIASZERO_SAFE_COPY=dir` in `/etc/aliaszero/env` and restart AliasZero.
3. Run `sudo aliaszero doctor`. It says where copies go and how many there are.

To also send each copy to your own website or server, see [Send copies to your own endpoint](#send-copies-to-your-own-endpoint).

## Settings

| Setting | Default | What it does |
| --- | --- | --- |
| `ALIASZERO_SAFE_COPY` | `off` | `dir` keeps copies in a folder on this server. `both` also posts each one to your own HTTPS endpoint. `post` posts each one and removes it here once the endpoint took it. Needs `ALIASZERO_RECOVERY_PUBLIC_KEY`. |
| `ALIASZERO_SAFE_DIR` | `safe` next to the database | The folder for copies. A full path. With `post`, copies wait here until the endpoint takes them. |
| `ALIASZERO_SAFE_DAYS` | `30` | How many days a copy is kept. From `1` to `365`. |
| `ALIASZERO_SAFE_MAX_MB` | `1024` | How much the copies may take on this server, in megabytes. At least `16`. |
| `ALIASZERO_SAFE_URL` | empty | Your endpoint, an `https://` URL, for `post` and `both`. |
| `ALIASZERO_SAFE_SECRET` | empty | The secret that signs each post, `whsec_` and base64. `aliaszero safe secret` makes one. |
| `ALIASZERO_SAFE_URL_PRIVATE` | `off` | `on` lets the URL lead to a private or local address, for a server you reach over a private network. |

When the folder is full, or the disk is nearly full, a new copy is not kept, the log says so and you get a note. Nothing is deleted to make room, and the mail itself is handled as without safe copy. A flood of mail that keeps being refused can fill the folder, but never the disk or the database. One sender address can use only a part of the space, and one sender's domain at most the space that is still free, so one sender can't take it all. A sender's domain counts only when the mail proved it, with DMARC, a DKIM signature of that domain or SPF. Mail that proved no domain shares one part of the space, at most half, so mail that only claims a domain can't use up what that domain's own mail keeps. A sender's first copy may be larger than that part, up to half of the space still free, so one large mail is still kept. A copy that your endpoint took and this server no longer holds still counts a little, for its line in the database.

You get a note at most once a day when copies were kept, when a copy could not be kept, and when your endpoint stopped taking copies. The notes hold counts only. `/metrics` shows the number of copies and the space they take.

## Commands

| Command | What it does |
| --- | --- |
| `sudo aliaszero safe list` | Lists the copies: id, kind, reason, tries, size, when it was kept and whether your endpoint took it. |
| `sudo aliaszero safe open --recovery-key recovery.key ID` | Checks the copy's signature, opens it and writes the mail as `ID.eml`, which any mail app opens. `--out FILE` picks the file name. |
| `aliaszero safe open --recovery-key recovery.key --signer signer.pub FILE` | The same on your own computer, for a copy file you copied there or took from your endpoint. It also writes `ID.resend`. `signer.pub` comes from `sudo aliaszero key show-signer`. |
| `sudo aliaszero safe resend ID.resend` | Sends the copy again, with the file that `safe open` wrote on your own computer, so your recovery key never comes to the server. The server checks that the file holds the copy it kept, unchanged. |
| `sudo aliaszero safe resend --recovery-key recovery.key ID` | The same with the recovery key on the server. A copy file in place of the id works too. |
| `sudo aliaszero safe repost` | Posts to your endpoint again, after it answered `410 Gone` or did not take copies after every retry. |
| `sudo aliaszero safe drop ID` | Deletes a copy. |
| `aliaszero safe secret` | Prints a new secret for `ALIASZERO_SAFE_SECRET`. |

The recovery key opens every backup too, so keep it on your own computer and use `ID.resend` to send a copy again. `ID.eml` and `ID.resend` hold the mail in the clear, so delete both once you are done, on your computer and on the server. `resend` reminds you. If you do bring it to the server for `open` or `resend`, keep it where only root can read it and remove it after. A copy made before you changed the signing key needs the old public key: add `--signer old-signer.pub`.

A mail as received is sent again through the relay's checks once more. When a later try of the same mail was already delivered, the relay does not send it twice, and the copy stays for you to check and drop. Your own reply or start mail goes through only within 7 days of the date it carries, as any mail from your mailbox, so after that `resend` asks you to open it and send it again from your mail app. A mail from the delivery queue goes back into the queue as it was built, with its authentication result, and its copy is removed once the queue has it. When its address is in `aliaszero suppressed`, it needs `--force`. A mail whose last send may have arrived, because the answer to it was lost, needs `--force`. Check with the person first.

## Send copies to your own endpoint

With `ALIASZERO_SAFE_COPY=both` or `post`, AliasZero posts each copy to `ALIASZERO_SAFE_URL`, for example a route on your WordPress site or a small script on your own server. The endpoint only stores files: it gets the sealed copy and can't read it.

Each post is signed the way [Standard Webhooks](https://www.standardwebhooks.com/) describes:

| Part of the post | What it holds |
| --- | --- |
| `webhook-id` | The copy's id, 16 hex characters. The same on every try of the same copy. |
| `webhook-timestamp` | When this try was made, in Unix seconds. |
| `webhook-signature` | `v1,` and the base64 HMAC-SHA256 of `id.timestamp.body`, made with the bytes after `whsec_` in your secret, decoded from base64. |
| `Content-Type` | `application/octet-stream` |
| The body | The sealed copy file, as it is kept on the server. |

Your endpoint should:

1. Check the signature with a constant time compare. The header can hold more than one signature, separated by spaces, and one match is enough.
2. Refuse a timestamp more than 5 minutes from now.
3. Save the body as `ID.azcopy`, where the id is the `webhook-id`. A copy is never written again, so every post with the same id carries the same body, and a repeat does no harm.
4. Answer with a 2xx code quickly. Keep the files out of the web root.

Any other answer, or no answer within 30 seconds, is tried again on the Standard Webhooks schedule: after 5 seconds, 5 minutes, 30 minutes, 2 hours, 5 hours, 10 hours, 14 hours, 20 hours and 24 hours. The server looks for posts that are due from time to time, so a retry can come a little later than that. After the last try the copy stays on the server and `aliaszero doctor` warns. A `410 Gone` answer stops every post to that URL, as Standard Webhooks asks: the copies stay on the server, you get a note, and `aliaszero safe repost` or a new URL turns posts on again. With `post`, a copy leaves this server only after the endpoint took it.

The URL must lead to a public address unless `ALIASZERO_SAFE_URL_PRIVATE=on`, and redirects are not followed.

### A WordPress route

Put the secret in `wp-config.php`, with a folder outside the web root:

```php
define('ALIASZERO_SAFE_SECRET', 'whsec_...');
define('ALIASZERO_SAFE_FOLDER', '/home/you/aliaszero-safe');
```

Then this, in a small plugin of your own, takes the copies at `https://your-site.example/wp-json/aliaszero/v1/safe`:

```php
add_action('rest_api_init', function () {
    register_rest_route('aliaszero/v1', '/safe', [
        'methods' => 'POST',
        'permission_callback' => '__return_true',
        'callback' => function (WP_REST_Request $req) {
            $id = (string) $req->get_header('webhook-id');
            $ts = (string) $req->get_header('webhook-timestamp');
            $body = $req->get_body();
            if (!preg_match('/^[0-9a-f]{16}$/', $id) || !ctype_digit($ts) || abs(time() - (int) $ts) > 300) {
                return new WP_REST_Response(null, 400);
            }
            $key = base64_decode(substr(ALIASZERO_SAFE_SECRET, 6), true);
            $want = 'v1,' . base64_encode(hash_hmac('sha256', "$id.$ts.$body", $key, true));
            $ok = false;
            foreach (explode(' ', (string) $req->get_header('webhook-signature')) as $sig) {
                $ok = $ok || hash_equals($want, $sig);
            }
            if (!$ok) {
                return new WP_REST_Response(null, 401);
            }
            if (!is_dir(ALIASZERO_SAFE_FOLDER)) {
                mkdir(ALIASZERO_SAFE_FOLDER, 0700, true);
            }
            if (file_put_contents(ALIASZERO_SAFE_FOLDER . "/$id.azcopy", $body, LOCK_EX) === false) {
                return new WP_REST_Response(null, 500);
            }
            return new WP_REST_Response(null, 204);
        },
    ]);
});
```

Set `ALIASZERO_SAFE_URL` to that address and `ALIASZERO_SAFE_SECRET` to the same secret. To read a copy, take its file to your own computer and run `aliaszero safe open --recovery-key recovery.key --signer signer.pub ID.azcopy`. To send it again, copy the `ID.resend` file that writes to the server and run `sudo aliaszero safe resend ID.resend`.

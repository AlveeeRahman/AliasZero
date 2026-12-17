# Live stack test

`scripts/platform_replay.py` and `scripts/ci.sh` test against the dev server, which has a fake mail sender. `scripts/live_stack.py` goes one step further: a real site, the real `aliaszero serve` with its own database and key, and real SMTP. Every mail goes to Mailpit, a local mail catcher, so nothing leaves the machine.

Everything below uses made-up addresses on `example.com` and `.example` domains. Make a fresh random secret for each run. Don't commit it.

## What runs

- **AliasZero:** `aliaszero serve` built from this repo, listening on `127.0.0.1:8090`.
- **Mail:** [Mailpit](https://mailpit.axllent.org) with SMTP on `127.0.0.1:1025` and its API on `127.0.0.1:8025`. AliasZero only sends over STARTTLS with a trusted certificate, so give Mailpit a certificate for `localhost` from a local test CA, and point AliasZero's `SSL_CERT_FILE` at a bundle that holds the system CAs plus that test CA.
- **Sites:** each one posts to `http://127.0.0.1:8090/inbound`. WordPress needs PHP, a MySQL or MariaDB database and wp-cli. Its `sendmail_path` should point at Mailpit's `sendmail` so WordPress's own mail lands there too.

## AliasZero settings

```sh
ALIASZERO_DOMAIN=example.com
ALIASZERO_ALIASES="Support <support@example.com>"
ALIASZERO_OWNERS=owner@gmail.example
ALIASZERO_FORWARD_TO=owner@gmail.example
ALIASZERO_SECRET=<fresh random value, 32 characters or more>
ALIASZERO_SMTP_HOST=localhost
ALIASZERO_SMTP_PORT=1025
ALIASZERO_SMTP_USERNAME=relay
ALIASZERO_SMTP_PASSWORD=<any value, Mailpit accepts it>
ALIASZERO_DB_PATH=<scratch folder>/aliaszero.db
ALIASZERO_DATA_KEY_FILE=<scratch folder>/data.key
ALIASZERO_LISTEN=127.0.0.1:8090
ALIASZERO_REQUIRE_DKIM=false
SSL_CERT_FILE=<bundle with the test CA>
```

`ALIASZERO_REQUIRE_DKIM=false` is for this test only. The owner's mailbox here has no DKIM key in DNS, and the script posts the owner's answer to `/inbound` signed with the secret, the way the Cloudflare Worker does.

Keep the database and its key in the same scratch folder. The server won't start on a database whose key is missing.

## Running it

WordPress, with the plugin from `scripts/build-wp-plugin.sh`, a page holding `[aliaszero_contact]` and a Contact Form 7 form. Set the plugin's `cf7` option to `replace`.

```sh
ALIASZERO_SECRET=... python3 -I scripts/live_stack.py \
    --mailpit http://127.0.0.1:8025 --inbound http://127.0.0.1:8090/inbound \
    wordpress --wp http://127.0.0.1:8280 --page <page id> --cf7 <form id> --wp-cli "<command that runs wp-cli>"
```

WPForms Lite, with a page holding its form. The form's fields 1 to 5 are Name, Email, Subject, Paragraph Text and one more text field, with one notification to `{admin_email}` and one to the Email field's smart tag. WPForms can queue its mail in Action Scheduler instead of sending it during the submission. Define `DISABLE_WP_CRON` in the site's `wp-config.php` and the script runs the queue itself through wp-cli, so the check works either way. WPForms Lite 1.9.8.4 sent its mail during the submission in our run.

```sh
ALIASZERO_SECRET=... python3 -I scripts/live_stack.py ... \
    wpforms --wp http://127.0.0.1:8280 --page <page id> --form <form id> --wp-cli "<command that runs wp-cli>"
```

Any ready contact handler (the Node, Express, Next.js, Netlify function, Go, plain PHP, Laravel, Django, FastAPI, Flask and Ruby Rack examples):

```sh
ALIASZERO_SECRET=... python3 -I scripts/live_stack.py ... \
    endpoint --name Express --url http://127.0.0.1:<port>/api/contact
```

Django keeps CSRF on, so give it the page that sets the `csrftoken` cookie:

```sh
... endpoint --name Django --url http://127.0.0.1:<port>/api/contact --csrf-page http://127.0.0.1:<port>/
```

FastAPI and Flask run the handlers from `clients/python` (see its README) under `uvicorn` and `flask run`, with `ALIASZERO_ENDPOINT`, `ALIASZERO_SECRET` and `ALIASZERO_SUPPORT_ADDRESS` set:

```sh
... endpoint --name FastAPI --url http://127.0.0.1:<port>/api/contact
... endpoint --name Flask --url http://127.0.0.1:<port>/api/contact
```

### Laravel, a full app

Make a new app outside the repo with `composer create-project laravel/laravel`. Add `clients/php` as a Composer path repository and run `composer require aliaszero/client:@dev`. Package discovery registers the service provider. Put the three `ALIASZERO_` settings in `.env` and add the route from `clients/php/README.md` to `routes/web.php`:

```php
Route::post('/contact', ContactController::class)->middleware('throttle:5,10');
```

Keep CSRF on. Run it with `php artisan serve --port <port>`, then:

```sh
... endpoint --name Laravel --url http://127.0.0.1:<port>/contact --xsrf-page http://127.0.0.1:<port>/ --throttle 5
```

`--xsrf-page` works the way Axios does with Laravel. It gets the page, which sets the encrypted `XSRF-TOKEN` cookie and the session cookie, sends both cookies back and puts the URL-decoded `XSRF-TOKEN` value in the `X-XSRF-TOKEN` header ([Laravel CSRF docs](https://laravel.com/docs/csrf)). The cookie value is URL-encoded, and the header must hold the decoded value: the encoded one gets 419.

`--throttle N` keeps posting bad input until the route answers 429 and checks that this happens after N posts. Laravel refuses a post without a valid CSRF token before its rate limit counts it, so those posts are left out of the count. The limit lives in Laravel's cache for ten minutes, so run `php artisan cache:clear` before the next run.

### Rails, a full app

Make a new app outside the repo with `rails new <dir> --minimal`, add `gem "aliaszero", path: "<repo>/clients/ruby"` and `gem "rack-attack"` to its `Gemfile`, mount `AliasZero::ContactApp` in `config/routes.rb` and add the rack-attack throttle, both as `clients/ruby/README.md` shows. Run it with `bin/rails server -p <port>` (Puma), then:

```sh
... endpoint --name Rails --url http://127.0.0.1:<port>/contact --throttle 5
```

Rack::Attack counts every post to `/contact`. Its counts live in `Rails.cache`, which is a memory store in development, so restart the server before the next run.

## What it checks

For every site: the form forwards to the owner only, the forward names the visitor and carries a reply address, the owner's answer is accepted, and it reaches only the visitor, from the support address, with the owner's mailbox nowhere in it. Bad input gets field errors and sends nothing.

For WordPress it also checks the nonce, the honeypot, Contact Form 7 through AliasZero, Contact Form 7 falling back to its own mail when AliasZero is down, and that WordPress's own unsigned mail sent From its own domain is dropped.

For WPForms it checks the switch on, off, and with AliasZero down. On, the owner gets only the AliasZero forward and the visitor still gets WPForms' confirmation. Off, or with AliasZero down, WPForms sends both of its own notifications and AliasZero gets nothing.

For Django it also checks that a post without the CSRF token is refused. For Laravel it checks that a post without the token and a post with a wrong token both get 419. With `--throttle` it checks that the post after the limit gets 429, that a good post is refused too while the limit holds, and that nothing is sent meanwhile.

When several people or agents run the stack on one machine, give each run its own ports for AliasZero, Mailpit's SMTP and API, and the apps, and its own scratch folder.

# AliasZero client for PHP

`clients/php` is the Composer package `aliaszero/client`, for PHP 8.1 or newer with the `json` and `mbstring` extensions. It has no other dependencies. It signs and sends mail to AliasZero's `POST /inbound`, and it has a ready contact form endpoint for plain PHP and for Laravel. The WordPress plugin in [../../integrations/wordpress](../../integrations/wordpress) is built on it.

It is not on Packagist. Install it by path:

```json
{
  "repositories": [{ "type": "path", "url": "../AliasZero/clients/php" }],
  "require": { "aliaszero/client": "@dev" }
}
```

The path package has no release tag, so Composer sees it as a dev version. `"*"` fails under the default `"minimum-stability": "stable"`, and `"@dev"` allows it. `composer require aliaszero/client:@dev` writes the same line.

Without Composer, `require 'AliasZero/clients/php/src/autoload.php';`.

## Plain PHP

`contact.php`:

```php
<?php
require __DIR__ . '/vendor/autoload.php';

use AliasZero\Client;
use AliasZero\ContactEndpoint;

$client = new Client(
    endpoint: 'http://127.0.0.1:8090/inbound', // AliasZero on the same host
    secret: getenv('ALIASZERO_SECRET'),
    supportAddress: 'support@example.com',
);
(new ContactEndpoint($client))->serve();
```

The page's form posts JSON or a normal URL-encoded form to `/contact.php` with `name`, `email`, `subject`, `message` and the empty honeypot field `website`. It gets the same answers as the other clients (see [../README.md](../README.md#responses)). Pass `allowedOrigins: ['https://www.example.com']` when another site posts to it from a browser.

To send from your own code:

```php
use AliasZero\Contact;

$result = $client->submitContact(Contact::fromArray($_POST));
// ['status' => 'forwarded', 'message_id' => '<...>']
```

It throws `AliasZero\ValidationException` (with `->errors`, one message per field) when the input is wrong and nothing was sent, and `AliasZero\AliasZeroException` when the call failed. Its `kind` is `rejected` (413 or 422, don't retry), `auth` (401, wrong secret or clocks more than five minutes apart), `bad_request` (400) or `temporary` (network error, timeout or 5xx, safe to retry).

`Contact::startAddress()` and `Contact::subjectStart()` build start addresses and Subject starts the same way as the Go, JavaScript and Python clients.

## Laravel

The package registers `AliasZero\Laravel\AliasZeroServiceProvider` by itself. Put the settings in `.env`:

```
ALIASZERO_ENDPOINT=http://127.0.0.1:8090/inbound
ALIASZERO_SECRET=...
ALIASZERO_SUPPORT_ADDRESS=support@example.com
```

and add the route, with a rate limit, in `routes/web.php`:

```php
use AliasZero\Laravel\ContactController;

Route::post('/contact', ContactController::class)->middleware('throttle:5,10');
```

Laravel's CSRF check stays on for this route. A script that posts JSON sends the `XSRF-TOKEN` cookie value in the `X-XSRF-TOKEN` header, which Axios does by itself. `php artisan vendor:publish --tag=aliaszero-config` copies `config/aliaszero.php` if you want to change the default subject or allowed origins.

## Tests

```
ALIASZERO_DEV_URL=http://127.0.0.1:8099 php clients/php/tests/run.php
```

Without `ALIASZERO_DEV_URL` it runs the unit checks only, including the shared signature and start address vectors. With it, it also sends through `cmd/aliaszero-devserver`. `tests/laravel` installs real Laravel packages from its lock file and checks the controller (needs PHP 8.2 and Composer). `scripts/ci.sh` runs both.

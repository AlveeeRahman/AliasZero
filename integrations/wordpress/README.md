# AliasZero Contact for WordPress

A WordPress plugin that sends contact forms through AliasZero. The owner gets each message with a reply address, and the answer goes out from the support address, like any other support mail. It works two ways:

- **Its own form.** Put `[aliaszero_contact]` on any page. `[aliaszero_contact subject="no" button="Send message"]` hides the subject line and changes the button.
- **Contact Form 7.** With the Contact Form 7 box ticked in Settings > AliasZero, every Contact Form 7 form goes through AliasZero instead of WordPress mail. If AliasZero can't be reached, Contact Form 7 sends its own mail as before, so no message is lost.

Needs WordPress 6.2 or newer and PHP 8.1 or newer. The PHP client from [../../clients/php](../../clients/php) is bundled inside the plugin zip.

## Install

1. Build the zip: `scripts/build-wp-plugin.sh` writes `dist/aliaszero-contact.zip`. The plugin is not on wordpress.org.
2. In WordPress, Plugins > Add New > Upload Plugin, pick the zip and activate it.
3. Add the secret to `wp-config.php`, above the "stop editing" line:

   ```php
   define( 'ALIASZERO_SECRET', '...' );
   ```

   The settings page can store it too, but `wp-config.php` keeps it out of the database and out of backups of it. The settings page never shows it.
4. Settings > AliasZero: set the AliasZero address (`http://127.0.0.1:8090/inbound` when AliasZero runs on the same server) and the support address, for example `support@example.com`. The page says whether AliasZero answers.

## Contact Form 7 fields

The plugin reads `your-name`, `your-email`, `your-subject` and `your-message`, the names in Contact Form 7's default form. Other fields come along under the message. A form with other names can map them in a small plugin or the theme's `functions.php`:

```php
add_filter( 'aliaszero_cf7_fields', function ( $map, $form ) {
    return [ 'name' => 'full-name', 'email' => 'email', 'subject' => 'topic', 'message' => 'details' ];
}, 10, 2 );
```

## Spam

The built-in form has a hidden honeypot field and a WordPress nonce, and takes at most five messages per visitor in ten minutes (`aliaszero_rate_limit` changes the number). Keep a captcha on public forms. Contact Form 7's own Turnstile or reCAPTCHA integration works as usual, because the plugin runs only after Contact Form 7 has checked the form.

## Without the plugin

A site that already sends its contact form to an address, through Contact Form 7, WPForms or anything else, can point that address at the support address and set Reply-To to the visitor. AliasZero forwards it like mail from a person. When WordPress sends it From an address on the site's own domain, such as `wordpress@example.com`, the mail must pass DMARC or carry a DKIM signature for that domain, so set up DKIM for whatever sends the site's mail. Unsigned mail From the site's domain is dropped, because anyone could forge it. The plugin is better because it checks the visitor's input before anything is sent and tells the visitor whether the message went.

## Testing

`tests/e2e.py` checks the plugin on a real WordPress site with Contact Form 7, pointed at `cmd/aliaszero-devserver`:

```
python3 tests/e2e.py --wp http://127.0.0.1:8280 --dev http://127.0.0.1:8199 --page 5 --cf7 7
```

`--page` is the id of a page with `[aliaszero_contact]` and `--cf7` the id of a Contact Form 7 form made from its default template. It checks the form and its nonce, a message forwarded to the owner with a reply address, field errors, a wrong nonce, the honeypot, and a Contact Form 7 message that reaches the owner through AliasZero. `scripts/ci.sh` checks that every plugin file parses and that the zip loads its bundled client.

<?php

// Publish with: php artisan vendor:publish --tag=aliaszero-config
// Keep the secret in .env, never in this file or in a page.
return [
    // http://127.0.0.1:8090/inbound when AliasZero runs on the same host.
    'endpoint' => env('ALIASZERO_ENDPOINT', 'http://127.0.0.1:8090/inbound'),
    'secret' => env('ALIASZERO_SECRET'),
    // The support address the form writes to, e.g. support@example.com.
    'support_address' => env('ALIASZERO_SUPPORT_ADDRESS'),
    // Other sites that may post to the form from a browser, comma separated.
    'allowed_origins' => array_filter(array_map('trim', explode(',', (string) env('ALIASZERO_ALLOWED_ORIGINS', '')))),
    'default_subject' => env('ALIASZERO_DEFAULT_SUBJECT', 'Contact form'),
];

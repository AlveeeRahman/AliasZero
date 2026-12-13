<?php

namespace AliasZero\Laravel;

use AliasZero\Client;
use AliasZero\ContactEndpoint;
use Illuminate\Support\ServiceProvider;

/**
 * Registers the AliasZero client for Laravel. Composer's package discovery
 * loads it. Add the route yourself, with a rate limit:
 *
 *   Route::post('/contact', \AliasZero\Laravel\ContactController::class)
 *       ->middleware('throttle:5,1');
 *
 * The route sits in routes/web.php (CSRF token in the form) or routes/api.php.
 */
final class AliasZeroServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/../../config/aliaszero.php', 'aliaszero');

        $this->app->singleton(Client::class, function ($app): Client {
            $c = $app['config']->get('aliaszero', []);
            return new Client(
                (string) ($c['endpoint'] ?? ''),
                (string) ($c['secret'] ?? ''),
                (string) ($c['support_address'] ?? ''),
            );
        });

        $this->app->singleton(ContactEndpoint::class, function ($app): ContactEndpoint {
            $c = $app['config']->get('aliaszero', []);
            return new ContactEndpoint(
                $app->make(Client::class),
                array_values((array) ($c['allowed_origins'] ?? [])),
                65536,
                (string) ($c['default_subject'] ?? ''),
            );
        });
    }

    public function boot(): void
    {
        $this->publishes([
            __DIR__ . '/../../config/aliaszero.php' => $this->app->configPath('aliaszero.php'),
        ], 'aliaszero-config');
    }
}

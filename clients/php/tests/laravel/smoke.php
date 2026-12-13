<?php

// Runs the Laravel service provider and controller with real Illuminate
// packages. scripts/ci.sh runs: composer install, then php smoke.php.

declare(strict_types=1);

require __DIR__ . '/vendor/autoload.php';

use AliasZero\Laravel\AliasZeroServiceProvider;
use AliasZero\Laravel\ContactController;
use Illuminate\Config\Repository;
use Illuminate\Container\Container;
use Illuminate\Http\Request;

$dev = getenv('ALIASZERO_DEV_URL') ?: '';
if ($dev === '') {
    fwrite(STDERR, "set ALIASZERO_DEV_URL to a running cmd/aliaszero-devserver\n");
    exit(1);
}
putenv('ALIASZERO_ENDPOINT=' . $dev . '/inbound');
putenv('ALIASZERO_SECRET=aliaszero-dev-secret-do-not-use-in-production');
putenv('ALIASZERO_SUPPORT_ADDRESS=support@example.com');
putenv('ALIASZERO_ALLOWED_ORIGINS=https://www.example.com');

$app = new Container();
Container::setInstance($app);
$app->instance('config', new Repository([]));
(new AliasZeroServiceProvider($app))->register();
$controller = $app->make(ContactController::class);

$fail = 0;
$pass = 0;
$check = function (string $name, bool $ok) use (&$fail, &$pass): void {
    $pass += $ok ? 1 : 0;
    echo ($ok ? 'ok   ' : 'FAIL ') . $name . "\n";
    $fail += $ok ? 0 : 1;
};

file_get_contents($dev . '/_dev/reset', false, stream_context_create(['http' => ['method' => 'POST']]));
$post = fn (array $body, array $server = []) => $controller(Request::create('/contact', 'POST', [], [], [], $server + [
    'CONTENT_TYPE' => 'application/json', 'HTTP_HOST' => 'example.com',
], json_encode($body)));

$r = $post(['name' => 'Laravel Visitor', 'email' => 'lv@customer.example', 'message' => 'Hello from Laravel']);
$check('valid form is forwarded', $r->getStatusCode() === 200 && $r->getData(true) === ['ok' => true, 'status' => 'forwarded']);
$out = json_decode((string) file_get_contents($dev . '/_dev/outbox'), true);
$check('owner got one mail with a reply address', count($out) === 1 && str_contains($out[0]['raw'], 'reply+'));

$r = $post(['name' => '', 'email' => 'x', 'message' => 'hi']);
$check('bad input is a 400 with field errors', $r->getStatusCode() === 400 && isset($r->getData(true)['errors']['email']));

$r = $post(['name' => 'a', 'email' => 'a@customer.example', 'message' => 'hi'], ['HTTP_ORIGIN' => 'https://evil.example']);
$check('other site is refused', $r->getStatusCode() === 403);

$r = $controller(Request::create('/contact', 'OPTIONS', [], [], [], ['HTTP_ORIGIN' => 'https://www.example.com', 'HTTP_HOST' => 'example.com']));
$check('allowed origin gets CORS', $r->getStatusCode() === 204 && $r->headers->get('Access-Control-Allow-Origin') === 'https://www.example.com');

echo "\n$pass passed, $fail failed\n";
exit($fail === 0 ? 0 : 1);

<?php

// Plain PHP tests, no PHPUnit needed: php tests/run.php
// Set ALIASZERO_DEV_URL to also run the end to end tests against
// cmd/aliaszero-devserver, as scripts/ci.sh does.

declare(strict_types=1);

require __DIR__ . '/../src/autoload.php';

use AliasZero\AliasZeroException;
use AliasZero\Client;
use AliasZero\Contact;
use AliasZero\ContactEndpoint;
use AliasZero\Message;
use AliasZero\Signature;
use AliasZero\ValidationException;

const DEV_SECRET = 'aliaszero-dev-secret-do-not-use-in-production';
// A fresh random secret for each run, so no fixed value sits in the repo.
define('SECRET', bin2hex(random_bytes(16)));

$tests = [];
$skipped = 0;
function test(string $name, callable $fn): void
{
    $GLOBALS['tests'][$name] = $fn;
}
function eq(mixed $want, mixed $got, string $what = ''): void
{
    if ($want !== $got) {
        throw new RuntimeException(($what ? $what . ': ' : '') . 'want ' . var_export($want, true) . ', got ' . var_export($got, true));
    }
}
function ok(bool $cond, string $what): void
{
    if (!$cond) {
        throw new RuntimeException($what);
    }
}
function throws(string $class, callable $fn): Throwable
{
    try {
        $fn();
    } catch (Throwable $e) {
        ok($e instanceof $class, 'want ' . $class . ', got ' . get_class($e) . ': ' . $e->getMessage());
        return $e;
    }
    throw new RuntimeException('want ' . $class . ', nothing was thrown');
}
/** A client whose transport answers with $status and $body and records the request. */
function fakeClient(int $status, string $body, array &$seen = null, ?callable $clock = null): Client
{
    $seen = [];
    return new Client('http://127.0.0.1:8090/inbound', SECRET, 'support@example.com',
        function (string $m, string $u, array $h, string $b) use ($status, $body, &$seen): array {
            $seen = ['method' => $m, 'url' => $u, 'headers' => $h, 'body' => $b];
            return [$status, $body];
        }, $clock ?? fn () => 1800000000);
}
/** Decodes RFC 2047 words the way the RFC says: space between two words is dropped. */
function decodeWords(string $s): string
{
    $s = preg_replace('/\?=\s+=\?/', '?==?', $s);
    return preg_replace_callback('/=\?UTF-8\?b\?([^?]*)\?=/i', fn ($m) => base64_decode($m[1]), $s);
}
/** Splits a raw message into headers (unfolded) and decoded body. */
function parse(string $raw): array
{
    [$head, $body] = explode("\r\n\r\n", $raw, 2);
    $h = [];
    foreach (explode("\r\n", preg_replace("/\r\n[ \t]+/", ' ', $head)) as $line) {
        [$k, $v] = explode(':', $line, 2);
        $h[strtolower($k)] = ltrim($v);
    }
    return [$h, base64_decode(str_replace("\r\n", '', $body), true)];
}

// ---- signature ----------------------------------------------------------

test('signature matches the shared vector', function (): void {
    $v = json_decode((string) file_get_contents(__DIR__ . '/../../../internal/server/testdata/signature.json'), true);
    eq($v['signature'], Signature::sign($v['secret'], $v['ts'], $v['from'], $v['to'], $v['body']));
    ok(Signature::verify($v['secret'], $v['ts'], $v['from'], $v['to'], $v['body'], $v['signature'], (int) $v['ts'] + 60), 'verify in window');
    ok(!Signature::verify($v['secret'], $v['ts'], $v['from'], $v['to'], $v['body'], $v['signature'], (int) $v['ts'] + 301), 'stale is refused');
    ok(!Signature::verify($v['secret'], $v['ts'], $v['from'], $v['to'], $v['body'] . 'x', $v['signature'], (int) $v['ts']), 'changed body is refused');
    ok(!Signature::verify($v['secret'], 'abc', $v['from'], $v['to'], $v['body'], $v['signature']), 'bad timestamp is refused');
});

// ---- contact rules ------------------------------------------------------

test('cleanLine removes breaks and control characters', function (): void {
    eq('a b c', Contact::cleanLine(" a\r\nb\0\u{2028}c \n"));
    eq('Bcc: x', Contact::cleanLine("Bcc:\x07 x"));
    eq('jane', Contact::cleanLine("\u{a0}jane\u{3000}"));
    eq('ok', Contact::cleanLine("o\xffk"), 'invalid UTF-8 is dropped');
    eq("one\ntwo", Contact::cleanText("one\r\ntwo\r"));
});

test('errors match the other clients', function (): void {
    eq([
        'name' => 'Please enter your name.',
        'email' => 'Please enter your email address.',
        'message' => 'Please write a message.',
    ], (new Contact())->clean()->errors());
    $e = (new Contact(str_repeat('é', 101), 'not-an-address', str_repeat('s', 201), str_repeat('m', 20001)))->clean()->errors();
    eq('Keep your name under 100 characters.', $e['name']);
    eq('Please enter a valid email address.', $e['email']);
    eq('Keep the subject under 200 characters.', $e['subject']);
    eq('Keep the message under 20000 characters.', $e['message']);
    eq([], (new Contact(str_repeat('é', 100), 'jane@customer.example', '', 'hi'))->clean()->errors(), '100 characters is fine');
    $many = array_fill_keys(array_map(fn ($i) => "k$i", range(1, 21)), 'v');
    eq('Too many or too long extra fields.', (new Contact('a', 'a@b.example', '', 'm', $many))->errors()['fields']);
    eq('Too many or too long extra fields.', (new Contact('a', 'a@b.example', '', 'm', ['k' => str_repeat('v', 501)]))->errors()['fields']);
    eq('Please enter a valid email address.', (new Contact('a', 'a@b@c.example', '', 'm'))->errors()['email']);
});

test('start address matches the Go client', function (): void {
    eq('reply+new.jane.doe=example.org@example.com', Contact::startAddress('reply+', 'example.com', 'Jane <Jane.Doe@Example.org>'));
    eq('reply+new.d.sample=acme-nord.de.example@example.com', Contact::startAddress('reply+', 'example.com', 'd.sample@acme-nord.de.example'));
    eq('', Contact::startAddress('reply+', 'example.com', 'not an address'));
    eq('', Contact::startAddress('reply+', 'example.com', ''));
    eq('reply+new.jane.doe=example.org=founder@example.com', Contact::startAddress('reply+', 'example.com', 'Jane <Jane.Doe@Example.org>', 'Founder'));
    eq('reply+new.jane=example.org@example.com', Contact::startAddress('reply+', 'example.com', 'jane@example.org', ''));
    eq('', Contact::startAddress('reply+', 'example.com', 'jane@example.org', 'a@b'));
    eq('', Contact::startAddress('reply+', 'example.com', 'jane@example.org', 'x=y'));
});

test('subject start matches the Go client', function (): void {
    eq('jane.doe@example.org: Your listing is live', Contact::subjectStart('Jane <Jane.Doe@Example.org>', 'Your listing is live'));
    eq('d.sample@acme-nord.de.example: Hi', Contact::subjectStart('d.sample@acme-nord.de.example', " Hi\r\n"));
    eq('', Contact::subjectStart('not an address', 'x'));
    eq('', Contact::subjectStart('j@' . str_repeat('a.', 150) . 'example', 'x'));
});

// ---- message ------------------------------------------------------------

test('message has the Go client shape', function (): void {
    $c = (new Contact('Jane "J" Doe', 'jane@customer.example', '', "line one\r\nline two", ['plan' => 'pro', 'company' => 'Acme']))->clean();
    $m = Message::fromContact($c, 'support@example.com', '', 1800000000);
    [$h, $body] = parse($m->raw);
    eq('"Jane \"J\" Doe" <jane@customer.example>', $h['from']);
    eq('<support@example.com>', $h['to']);
    eq('Contact form', $h['subject']);
    eq('Fri, 15 Jan 2027 08:00:00 +0000', $h['date']);
    ok((bool) preg_match('/^<[0-9a-f]{32}@example\.com>$/', $h['message-id']), 'message id');
    eq($m->messageId, $h['message-id']);
    eq('text/plain; charset=utf-8', $h['content-type']);
    eq("line one\r\nline two\r\n\r\n--\r\ncompany: Acme\r\nplan: pro\r\n", $body, 'fields sorted under the message');
    eq('jane@customer.example', $m->envelopeFrom);
    eq('support@example.com', $m->envelopeTo);
    foreach (explode("\r\n", $m->raw) as $line) {
        ok(strlen($line) <= 998, 'line under 998');
    }
});

test('non-ASCII headers are RFC 2047 words that decode back', function (): void {
    $name = 'Jané ' . str_repeat('Ünïcødé ', 10);
    $c = (new Contact($name, 'jane@customer.example', 'Résumé ✓', 'hi'))->clean();
    [$h] = parse(Message::fromContact($c, 'support@example.com')->raw);
    eq('Résumé ✓', decodeWords($h['subject']));
    ok(str_contains($h['from'], ' <jane@customer.example>'), 'address kept');
    foreach (explode(' ', explode(' <', $h['from'])[0]) as $w) {
        ok(strlen($w) <= 75, 'encoded word under 75');
    }
    eq(Contact::cleanLine($name), decodeWords(explode(' <', $h['from'])[0]));
});

test('a header line break in the subject cannot add a header', function (): void {
    $c = (new Contact('a', 'a@b.example', "hi\r\nBcc: x@evil.example", 'm'))->clean();
    [$h] = parse(Message::fromContact($c, 'support@example.com')->raw);
    ok(!isset($h['bcc']), 'no Bcc header');
    eq('hi Bcc: x@evil.example', $h['subject']);
});

// ---- client -------------------------------------------------------------

test('client refuses a short secret and a bad endpoint', function (): void {
    throws(InvalidArgumentException::class, fn () => new Client('http://127.0.0.1/inbound', 'short'));
    throws(InvalidArgumentException::class, fn () => new Client('ftp://x/inbound', SECRET));
    eq('', Client::plainHttpWarning('http://127.0.0.1:8090/inbound'));
    eq('', Client::plainHttpWarning('https://relay.example.com/inbound'));
    ok(str_contains(Client::plainHttpWarning('http://relay.example.com:8090/inbound'), 'relay.example.com:8090'), 'warns for plain http');
    ok(!str_contains(print_r(fakeClient(200, ''), true), SECRET), 'secret not printed');
});

test('client signs the post', function (): void {
    $c = fakeClient(200, '{"status":"forwarded"}', $seen);
    eq('forwarded', $c->send("From: a@b.example\r\n\r\nhi\r\n", 'support@example.com', 'a@b.example'));
    eq('POST', $seen['method']);
    eq('message/rfc822', $seen['headers']['Content-Type']);
    eq('1800000000', $seen['headers']['X-AliasZero-Timestamp']);
    eq(Signature::sign(SECRET, '1800000000', 'a@b.example', 'support@example.com', $seen['body']), $seen['headers']['X-AliasZero-Signature']);
});

test('client maps answers to the four kinds', function (): void {
    foreach ([
        [422, '{"reject":"unknown recipient"}', AliasZeroException::KIND_REJECTED, 'unknown recipient'],
        [413, '', AliasZeroException::KIND_REJECTED, 'HTTP 413'],
        [401, '{"error":"bad signature"}', AliasZeroException::KIND_AUTH, 'bad signature'],
        [400, '{}', AliasZeroException::KIND_BAD_REQUEST, 'HTTP 400'],
        [503, 'down', AliasZeroException::KIND_TEMPORARY, 'HTTP 503'],
        [200, '{"status":"weird"}', AliasZeroException::KIND_TEMPORARY, 'HTTP 200'],
    ] as [$status, $body, $kind, $reason]) {
        $e = throws(AliasZeroException::class, fn () => fakeClient($status, $body)->send('x', 'support@example.com', 'a@b.example'));
        eq($kind, $e->kind, "HTTP $status");
        eq($reason, $e->reason, "HTTP $status reason");
    }
    $down = new Client('http://127.0.0.1:8090/inbound', SECRET, 'support@example.com', fn () => throw new RuntimeException('refused'));
    eq(AliasZeroException::KIND_TEMPORARY, throws(AliasZeroException::class, fn () => $down->send('x', 'support@example.com', 'a@b.example'))->kind);
    ok(!$down->health(), 'health false when down');
});

test('submitContact checks input and honours the honeypot', function (): void {
    $c = fakeClient(200, '{"status":"forwarded"}', $seen);
    eq(['status' => 'ignored', 'message_id' => ''], $c->submitContact(new Contact('a', 'a@b.example', '', 'm', [], 'http://spam.example')));
    eq([], $seen, 'nothing sent for a bot');
    $e = throws(ValidationException::class, fn () => $c->submitContact(new Contact('', 'x', '', '')));
    eq('Please enter your name.', $e->errors['name']);
    $r = $c->submitContact(new Contact(' Jane ', 'jane@customer.example', '', 'hello'));
    eq('forwarded', $r['status']);
    eq('support@example.com', $seen['headers']['X-AliasZero-To']);
    eq('jane@customer.example', $seen['headers']['X-AliasZero-From']);
});

// Shared with the Go, TypeScript and Python tests: RFC 5321 section 4.5.3.1
// limits a local part to 64 octets and an address to 254, in octets.
test('start address and subject start keep RFC 5321 octet limits', function (): void {
    $x = fn (int $n): string => str_repeat('x', $n);
    eq('reply+new.jane=' . $x(41) . '.example@example.com', Contact::startAddress('reply+', 'example.com', 'jane@' . $x(41) . '.example'));
    eq('', Contact::startAddress('reply+', 'example.com', 'jane@' . $x(42) . '.example'));
    eq('', Contact::startAddress('reply+', 'example.com', str_repeat('ö', 20) . '@' . $x(15) . '.example'));
    eq('reply+new.jane=' . $x(36) . '.example@example.com', Contact::startAddress('reply+', 'example.com', 'jane@' . $x(36) . '.example'));
    eq('', Contact::startAddress('reply+', 'example.com', 'jane@' . $x(36) . '.example', 'founder'));
    eq('', Contact::startAddress('reply+', 'example.com', str_repeat('a', 60) . '@' . str_repeat('b', 61) . '.example'));
    eq(str_repeat('e', 64) . '@x.example: Hi', Contact::subjectStart(str_repeat('e', 64) . '@x.example', 'Hi'));
    eq('', Contact::subjectStart(str_repeat('e', 65) . '@x.example', 'Hi'));
    eq('', Contact::subjectStart(str_repeat('ö', 130) . '@x.example', 'Hi'));
    eq('', Contact::subjectStart('jane@' . str_repeat('ö', 130) . '.example', 'Hi'));
});

test('verify returns false on odd input', function (): void {
    foreach (['²', "1800000000\n", '+1800000000', '１８００'] as $ts) {
        ok(!Signature::verify(str_repeat('k', 32), $ts, 'a@x.test', 's@x.test', 'x', str_repeat('0', 64), 1800000000), "timestamp $ts refused");
    }
    ok(!Signature::verify(str_repeat('k', 32), '1800000000', 'a@x.test', 's@x.test', 'x', str_repeat('é', 64), 1800000000), 'non-ASCII signature refused');
});

test('submitContact refuses a sender on the support domain', function (): void {
    $c = fakeClient(200, '{"status":"forwarded"}', $seen);
    foreach (['support@example.com', 'anyone@EXAMPLE.COM', 'x@example.com.'] as $email) {
        $e = throws(ValidationException::class, fn () => $c->submitContact(new Contact('Eve', $email, '', 'm')));
        eq('Please enter your own email address.', $e->errors['email'], $email);
    }
    eq([], $seen ?? [], 'nothing sent');
});

test('shared client vectors', function (): void {
    $v = json_decode((string) file_get_contents(__DIR__ . '/../../../internal/server/testdata/client-vectors.json'), true);
    $sig = json_decode((string) file_get_contents(__DIR__ . '/../../../internal/server/testdata/signature.json'), true);
    foreach ($v['start'] as $c) {
        eq($c['want'], Contact::startAddress($v['prefix'], $v['support_domain'], $c['customer'], $c['as']), 'start ' . json_encode([$c['customer'], $c['as']]));
    }
    foreach ($v['case'] as $c) {
        eq($c['want'], Contact::startAddress($c['prefix'], $c['support_domain'], $c['customer']), 'start ' . $c['prefix']);
    }
    foreach ($v['email'] as $c) {
        $e = (new Contact('n', $c['email'], '', 'm'))->clean()->errors();
        eq($c['valid'], !isset($e['email']), 'email ' . json_encode($c['email']));
    }
    $client = fakeClient(200, '{"status":"forwarded"}', $seen);
    foreach ($v['own'] as $c) {
        $own = false;
        try {
            $client->submitContact(new Contact('n', $c['email'], '', 'm'));
        } catch (ValidationException $e) {
            $own = ($e->errors['email'] ?? '') === Client::OWN_ADDRESS_ERROR;
        }
        eq($c['own'], $own, 'own ' . $c['email']);
    }
    foreach ($v['verify'] as $c) {
        eq($c['want'], Signature::verify($sig['secret'], $c['ts'], $sig['from'], $sig['to'], $sig['body'], $c['signature'], $v['now']), 'verify ' . $c['name']);
    }
});

// ---- endpoint -----------------------------------------------------------

test('endpoint answers like the other handlers', function (): void {
    $ep = new ContactEndpoint(fakeClient(200, '{"status":"forwarded"}'), ['https://www.example.com']);
    $json = ['Content-Type' => 'application/json', 'Host' => 'example.com'];
    $good = json_encode(['name' => 'Jane', 'email' => 'jane@customer.example', 'message' => 'hi', 'fields' => ['plan' => 'pro']]);

    $r = $ep->handle('POST', $json, $good);
    eq(200, $r['status']);
    eq(['ok' => true, 'status' => 'forwarded'], $r['body']);

    $r = $ep->handle('POST', ['content-type' => 'application/x-www-form-urlencoded; charset=UTF-8', 'host' => 'example.com'], 'name=Jane&email=jane%40customer.example&message=hi');
    eq(200, $r['status'], 'form post');

    $r = $ep->handle('POST', $json, '{"name":""}');
    eq(400, $r['status']);
    eq('Please enter your email address.', $r['body']['errors']['email']);

    eq(400, $ep->handle('POST', $json, 'not json')['status']);
    eq(415, $ep->handle('POST', ['Content-Type' => 'text/plain'], $good)['status']);
    eq(405, $ep->handle('GET', $json, '')['status']);
    eq(413, $ep->handle('POST', $json, str_repeat('x', 65537))['status']);

    eq(403, $ep->handle('POST', $json + ['Origin' => 'https://evil.example'], $good)['status']);
    $r = $ep->handle('OPTIONS', $json + ['Origin' => 'https://www.example.com'], '');
    eq(204, $r['status']);
    eq('https://www.example.com', $r['headers']['Access-Control-Allow-Origin']);
    eq(200, $ep->handle('POST', $json + ['Origin' => 'https://example.com'], $good)['status'], 'same site');
});

test('endpoint hides server problems from the visitor', function (): void {
    $logged = [];
    $ep = new ContactEndpoint(fakeClient(401, '{"error":"bad signature"}'), [], 65536, '', function ($body, $err) use (&$logged): void {
        $logged[] = $err;
    });
    $good = json_encode(['name' => 'Jane', 'email' => 'jane@customer.example', 'message' => 'hi']);
    $r = $ep->handle('POST', ['Content-Type' => 'application/json'], $good);
    eq(502, $r['status']);
    eq(ContactEndpoint::UNAVAILABLE, $r['body']['error']);
    ok($logged[0] instanceof AliasZeroException, 'error reaches the log hook');

    $logged = [];
    $ep = new ContactEndpoint(fakeClient(422, '{"reject":"private.example refused the message over Line: 550 5.1.1 owner@private.example unknown"}'), onResult: function ($b, $e) use (&$logged): void { $logged[] = $e; });
    $r = $ep->handle('POST', ['Content-Type' => 'application/json'], $good);
    eq([422, ContactEndpoint::REFUSED], [$r['status'], $r['body']['error']]);
    ok(!str_contains(json_encode($r['body']), 'private.example'), 'refusal reason stays out of the answer');
    ok($logged[0] instanceof AliasZeroException && str_contains($logged[0]->reason, 'private.example'), 'refusal reason reaches the log hook');
});

// ---- end to end ---------------------------------------------------------

$dev = getenv('ALIASZERO_DEV_URL') ?: '';
function devOutbox(string $dev): array
{
    return json_decode((string) file_get_contents($dev . '/_dev/outbox'), true) ?: [];
}
function devReset(string $dev): void
{
    file_get_contents($dev . '/_dev/reset', false, stream_context_create(['http' => ['method' => 'POST']]));
}
function devClient(string $dev, string $secret = DEV_SECRET, ?callable $clock = null): Client
{
    return new Client($dev . '/inbound', $secret, 'support@example.com', null, $clock);
}

if ($dev !== '') {
    test('e2e: contact form is forwarded with a reply address', function () use ($dev): void {
        devReset($dev);
        $c = devClient($dev);
        ok($c->health(), 'health');
        $r = $c->submitContact(new Contact('Jané Doe', 'jane@customer.example', 'Résumé ✓ from PHP', 'Hello from PHP', ['plan' => 'pro']));
        eq('forwarded', $r['status']);
        $out = devOutbox($dev);
        eq(1, count($out));
        eq('owner@gmail.example', $out[0]['rcpt']);
        [$h] = parse(str_replace("\n", "\r\n", str_replace("\r\n", "\n", $out[0]['raw'])));
        ok((bool) preg_match('/<reply\+[^@>]+@example\.com>/', $h['reply-to']), 'Reply-To is a reply+ address: ' . $h['reply-to']);
        eq('Résumé ✓ from PHP', decodeWords($h['subject']));
        // The forward has its own Message-ID, with the returned id last in References.
        $refs = preg_split('/\s+/', trim($h['references']));
        eq($r['message_id'], end($refs));
        ok($r['message_id'] !== $h['message-id'], 'the forward has its own Message-ID');
        ok(!str_contains($out[0]['raw'], 'jane@customer.example>') || str_contains($h['from'], 'via'), 'From is the relay, not the visitor');
    });

    test('e2e: endpoint posts through to the relay', function () use ($dev): void {
        devReset($dev);
        $ep = new ContactEndpoint(devClient($dev));
        $r = $ep->handle('POST', ['Content-Type' => 'application/json'], json_encode(['name' => 'PHP endpoint', 'email' => 'p@customer.example', 'message' => 'via the endpoint']));
        eq([200, 'forwarded'], [$r['status'], $r['body']['status'] ?? null]);
        eq(1, count(devOutbox($dev)));
    });

    test('e2e: wrong secret, stale clock and unknown recipient are refused', function () use ($dev): void {
        $in = new Contact('a', 'a@customer.example', '', 'm');
        eq(AliasZeroException::KIND_AUTH, throws(AliasZeroException::class, fn () => devClient($dev, str_repeat('z', 40))->submitContact($in))->kind);
        eq(AliasZeroException::KIND_AUTH, throws(AliasZeroException::class, fn () => devClient($dev, DEV_SECRET, fn () => time() - 600)->submitContact($in))->kind);
        eq(AliasZeroException::KIND_REJECTED, throws(AliasZeroException::class, fn () => devClient($dev)->submitContact($in, 'nobody@example.com'))->kind);
    });

    test('e2e: site form mail from our own domain reaches the owner', function () use ($dev): void {
        devReset($dev);
        // Cloudflare puts its own result on top. DMARC pass shows the mail was sent for our domain.
        $raw = "Authentication-Results: mx.cloudflare.net; dmarc=pass header.from=example.com\r\nFrom: WordPress <wordpress@example.com>\r\nReply-To: Jane <jane@customer.example>\r\nTo: support@example.com\r\nSubject: New form entry from PHP\r\nMessage-ID: <" . bin2hex(random_bytes(8)) . "@example.com>\r\n\r\nhello\r\n";
        eq('forwarded', devClient($dev)->send($raw, 'support@example.com', 'wordpress@example.com'));
        $out = devOutbox($dev);
        eq(1, count($out));
        ok(str_contains($out[0]['raw'], 'reply+'), 'has a reply address');
    });
    test('e2e: unauthenticated mail from our own domain is dropped', function () use ($dev): void {
        devReset($dev);
        $raw = "Authentication-Results: mx.cloudflare.net; dmarc=fail header.from=example.com\r\nFrom: WordPress <wordpress@example.com>\r\nReply-To: Jane <jane@customer.example>\r\nTo: support@example.com\r\nSubject: Forged\r\nMessage-ID: <" . bin2hex(random_bytes(8)) . "@example.com>\r\n\r\nhello\r\n";
        eq('dropped', devClient($dev)->send($raw, 'support@example.com', 'wordpress@example.com'));
        eq(0, count(devOutbox($dev)));
    });
} else {
    $skipped = 5;
}

$fail = 0;
foreach ($tests as $name => $fn) {
    try {
        $fn();
        echo "ok   $name\n";
    } catch (Throwable $e) {
        $fail++;
        echo "FAIL $name\n     " . $e->getMessage() . ' (' . basename($e->getFile()) . ':' . $e->getLine() . ")\n";
    }
}
printf("\n%d passed, %d failed%s\n", count($tests) - $fail, $fail, $skipped ? ", $skipped end to end skipped (set ALIASZERO_DEV_URL)" : '');
exit($fail === 0 ? 0 : 1);

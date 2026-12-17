<?php

// Tests for the plugin's Contact Form 7, WPForms and Gravity Forms hooks,
// with WordPress and the form plugins faked. No WordPress install needed:
//
//   php integrations/wordpress/tests/hooks.php
//
// The fakes call the plugin through the same hook names WPForms and Gravity
// Forms use, with arguments shaped the way their docs and source give them.
// The PHP client's transport is replaced, so nothing leaves the machine.

declare(strict_types=1);

define('ABSPATH', __DIR__ . '/');
ini_set('error_log', '/dev/null');

// ---- WordPress fakes ------------------------------------------------------

$GLOBALS['hooks'] = [];
$GLOBALS['options'] = [];
$GLOBALS['gf_meta'] = [];

function add_action(string $name, $cb, int $prio = 10, int $args = 1): void
{
    $GLOBALS['hooks'][$name][] = [$cb, $args];
}
function add_filter(string $name, $cb, int $prio = 10, int $args = 1): void
{
    $GLOBALS['hooks'][$name][] = [$cb, $args];
}
function apply_filters(string $name, $value, ...$rest)
{
    foreach ($GLOBALS['hooks'][$name] ?? [] as [$cb, $n]) {
        $value = $cb(...array_slice([$value, ...$rest], 0, $n));
    }
    return $value;
}
function do_action(string $name, ...$args): void
{
    foreach ($GLOBALS['hooks'][$name] ?? [] as [$cb, $n]) {
        $cb(...array_slice($args, 0, $n));
    }
}
function get_option(string $name, $default = false)
{
    return $GLOBALS['options'][$name] ?? $default;
}
function gform_update_meta(int $id, string $key, $value): void
{
    $GLOBALS['gf_meta'][$id][$key] = $value;
}
function gform_get_meta(int $id, string $key)
{
    return $GLOBALS['gf_meta'][$id][$key] ?? false;
}

/** A Gravity Forms field object with the properties the plugin reads. */
final class Fake_GF_Field
{
    public function __construct(public $id, public string $type, public string $label, public $inputs = null)
    {
    }

    /** Like GF_Field::get_value_export for a checkbox: selected choices joined by ", ". */
    public function get_value_export($entry, $input_id = '', $use_text = false, $is_csv = false)
    {
        if (is_array($this->inputs)) {
            $v = [];
            foreach ($this->inputs as $in) {
                if (($entry[$in['id']] ?? '') !== '') {
                    $v[] = $entry[$in['id']];
                }
            }
            return implode(', ', $v);
        }
        return $entry[(string) $this->id] ?? '';
    }
}

require __DIR__ . '/../aliaszero-contact/aliaszero-contact.php';

use AliasZero\Contact;

// ---- test runner ----------------------------------------------------------

$tests = [];
function test(string $name, callable $fn): void
{
    $GLOBALS['tests'][$name] = $fn;
}
function eq($want, $got, string $what = ''): void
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

/**
 * Sets the plugin up with the given switches and a transport that answers
 * $status. Returns the list the transport records each post in.
 */
function setup(array $switches, int $status = 200): ArrayObject
{
    $GLOBALS['options'] = ['aliaszero_contact' => array_merge([
        'endpoint' => 'http://127.0.0.1:8090/inbound',
        'support_address' => 'support@example.com',
        'secret' => bin2hex(random_bytes(20)),
        'default_subject' => 'Contact form',
    ], $switches)];
    $GLOBALS['gf_meta'] = [];
    foreach (['wpforms_taken', 'gf_taken'] as $p) {
        $r = new ReflectionProperty(AliasZero_Contact::class, $p);
        $r->setValue(null, []);
    }
    $posts = new ArrayObject();
    AliasZero_Contact::$transport = function (string $m, string $u, array $h, string $b, int $t = 0) use ($status, $posts): array {
        if ($status === 0) {
            throw new RuntimeException('connection refused');
        }
        $posts[] = $b;
        return [$status, $status === 200 ? '{"status":"forwarded"}' : '{"error":"down"}'];
    };
    return $posts;
}

/** Splits a raw message into lower-case headers and the decoded body. */
function parse(string $raw): array
{
    [$head, $body] = explode("\r\n\r\n", $raw, 2);
    $h = [];
    foreach (explode("\r\n", preg_replace("/\r\n[ \t]+/", ' ', $head)) as $line) {
        [$k, $v] = explode(':', $line, 2);
        $h[strtolower($k)] = ltrim($v);
    }
    $h['subject'] = preg_replace_callback('/=\?UTF-8\?b\?([^?]*)\?=/i', fn ($m) => base64_decode($m[1]), preg_replace('/\?=\s+=\?/', '?==?', $h['subject']));
    return [$h, base64_decode(str_replace("\r\n", '', $body), true)];
}

// ---- WPForms --------------------------------------------------------------

/** Fields the way WPForms passes them: keyed by field id, name is the label. */
function wpforms_fields(): array
{
    return [
        1 => ['name' => 'Name', 'value' => 'Jane Doe', 'id' => 1, 'type' => 'name', 'first' => 'Jane', 'middle' => '', 'last' => 'Doe'],
        2 => ['name' => 'Email', 'value' => 'jane@customer.example', 'id' => 2, 'type' => 'email'],
        4 => ['name' => 'Subject', 'value' => 'Order question', 'id' => 4, 'type' => 'text'],
        3 => ['name' => 'Comment or Message', 'value' => "Hello,\nwhere is my order?", 'id' => 3, 'type' => 'textarea'],
        5 => ['name' => 'Order number', 'value' => 'A-1001', 'id' => 5, 'type' => 'text'],
        6 => ['name' => 'Left empty', 'value' => '', 'id' => 6, 'type' => 'text'],
    ];
}
function wpforms_form_data(): array
{
    return ['id' => 42, 'settings' => [
        'form_title' => 'Simple Contact Form',
        'notification_enable' => '1',
        'notifications' => [
            1 => ['email' => '{admin_email}'],
            2 => ['email' => '{field_id="2"}'],
            3 => ['email' => 'owner@mail.example'],
        ],
    ]];
}
/** What WPForms_Process does: save the entry, then decide each notification. */
function wpforms_submit(): array
{
    $fields = wpforms_fields();
    $form = wpforms_form_data();
    do_action('wpforms_process_entry_save', $fields, ['wpforms' => []], $form['id'], $form);
    $sent = [];
    foreach ($form['settings']['notifications'] as $id => $n) {
        if (apply_filters('wpforms_entry_email_process', true, $fields, $form, $id, 'entry')) {
            $sent[] = $id;
        }
    }
    return $sent;
}

test('WPForms fields map to the AliasZero contact', function (): void {
    $c = AliasZero_Contact::wpforms_contact(wpforms_fields(), wpforms_form_data());
    eq('Jane Doe', $c->name);
    eq('jane@customer.example', $c->email);
    eq('Order question', $c->subject);
    eq("Hello,\nwhere is my order?", $c->message);
    eq(['Order number' => 'A-1001'], $c->fields, 'extra fields, empty ones left out');
});

test('WPForms without a Subject field uses the form title', function (): void {
    $f = wpforms_fields();
    unset($f[4]);
    eq('Simple Contact Form', AliasZero_Contact::wpforms_contact($f, wpforms_form_data())->subject);
});

test('WPForms labels can be mapped with aliaszero_wpforms_fields', function (): void {
    $f = wpforms_fields();
    $f[4]['name'] = 'Topic';
    $f[3]['name'] = 'Details';
    $f[3]['type'] = 'text';
    add_filter('aliaszero_wpforms_fields', fn () => ['subject' => 'topic', 'message' => 'Details']);
    try {
        $c = AliasZero_Contact::wpforms_contact($f, wpforms_form_data());
    } finally {
        unset($GLOBALS['hooks']['aliaszero_wpforms_fields']);
    }
    eq('Order question', $c->subject);
    eq("Hello,\nwhere is my order?", $c->message);
});

test('WPForms replace mode: one post to AliasZero, owner mail skipped, visitor mail kept', function (): void {
    $posts = setup(['wpforms' => 'replace']);
    eq([2], wpforms_submit(), 'notifications WPForms still sends');
    eq(1, count($posts), 'posts to AliasZero');
    [$h, $body] = parse($posts[0]);
    eq('"Jane Doe" <jane@customer.example>', $h['from']);
    eq('<support@example.com>', $h['to']);
    eq('Order question', $h['subject']);
    ok(str_contains($body, "where is my order?") && str_contains($body, 'Order number: A-1001'), 'body has the message and extra field: ' . $body);
});

test('WPForms off: nothing posted, every notification sent', function (): void {
    $posts = setup(['wpforms' => 'off']);
    eq([1, 2, 3], wpforms_submit());
    eq(0, count($posts));
});

test('WPForms replace mode with AliasZero down: own mail goes out', function (): void {
    foreach ([0, 503] as $status) {
        setup(['wpforms' => 'replace'], $status);
        eq([1, 2, 3], wpforms_submit(), "AliasZero answers $status");
    }
});

test('WPForms replace mode with input AliasZero refuses: own mail goes out', function (): void {
    $posts = setup(['wpforms' => 'replace']);
    $fields = wpforms_fields();
    $fields[2]['value'] = 'not an address';
    $form = wpforms_form_data();
    do_action('wpforms_process_entry_save', $fields, [], 42, $form);
    eq(true, apply_filters('wpforms_entry_email_process', true, $fields, $form, 1, 'entry'));
    eq(0, count($posts));
});

test('WPForms replace mode only skips mail for the form AliasZero took', function (): void {
    setup(['wpforms' => 'replace']);
    wpforms_submit();
    $other = wpforms_form_data();
    $other['id'] = 43;
    eq(true, apply_filters('wpforms_entry_email_process', true, wpforms_fields(), $other, 1, 'entry'));
});

// ---- Gravity Forms --------------------------------------------------------

function gf_form(): array
{
    return ['id' => 7, 'title' => 'Contact Us', 'fields' => [
        new Fake_GF_Field(1, 'name', 'Name', [['id' => '1.2'], ['id' => '1.3'], ['id' => '1.4'], ['id' => '1.6'], ['id' => '1.8']]),
        new Fake_GF_Field(2, 'email', 'Email'),
        new Fake_GF_Field(3, 'text', 'Subject'),
        new Fake_GF_Field(4, 'textarea', 'Message'),
        new Fake_GF_Field(5, 'checkbox', 'Topics', [['id' => '5.1'], ['id' => '5.2'], ['id' => '5.3']]),
        new Fake_GF_Field(6, 'html', 'Note'),
    ]];
}
/** An entry the way Gravity Forms stores it: values keyed by field or input id. */
function gf_entry(): array
{
    return [
        'id' => '91', 'form_id' => '7', 'status' => 'active',
        '1.3' => 'Jane', '1.6' => 'Doe',
        '2' => 'jane@customer.example',
        '3' => 'Order question',
        '4' => "Hello,\nwhere is my order?",
        '5.1' => 'Billing', '5.3' => 'Shipping',
    ];
}
function gf_notifications(): array
{
    return [
        'admin' => ['id' => 'admin', 'name' => 'Admin Notification', 'event' => 'form_submission', 'toType' => 'email', 'to' => '{admin_email}'],
        'user' => ['id' => 'user', 'name' => 'User Notification', 'event' => 'form_submission', 'toType' => 'field', 'to' => '2'],
        'routing' => ['id' => 'routing', 'name' => 'Sales', 'event' => 'form_submission', 'toType' => 'routing'],
        'paid' => ['id' => 'paid', 'name' => 'Payment', 'event' => 'complete_payment', 'toType' => 'email', 'to' => 'owner@mail.example'],
    ];
}
/** What GFFormDisplay::handle_submission does: create the entry, then send notifications. */
function gf_submit(?array $entry = null): array
{
    $entry ??= gf_entry();
    $form = gf_form();
    do_action('gform_entry_created', $entry, $form);
    $sent = [];
    foreach (gf_notifications() as $id => $n) {
        if (!apply_filters('gform_disable_notification', false, $n, $form, $entry, [])) {
            $sent[] = $id;
        }
    }
    return $sent;
}

test('Gravity Forms entry maps to the AliasZero contact', function (): void {
    $c = AliasZero_Contact::gf_contact(gf_entry(), gf_form());
    eq('Jane Doe', $c->name);
    eq('jane@customer.example', $c->email);
    eq('Order question', $c->subject);
    eq("Hello,\nwhere is my order?", $c->message);
    eq(['Topics' => 'Billing, Shipping'], $c->fields, 'extra fields, the HTML field left out');
});

test('Gravity Forms fields as arrays, as older forms keep them', function (): void {
    $form = ['title' => 'Contact Us', 'fields' => [
        ['id' => 1, 'type' => 'name', 'label' => 'Name', 'inputs' => [['id' => '1.3'], ['id' => '1.6']]],
        ['id' => 2, 'type' => 'email', 'label' => 'Email', 'inputs' => null],
        ['id' => 4, 'type' => 'textarea', 'label' => 'Message', 'inputs' => null],
    ]];
    $c = AliasZero_Contact::gf_contact(gf_entry(), $form);
    eq(['Jane Doe', 'jane@customer.example', 'Contact Us'], [$c->name, $c->email, $c->subject]);
});

test('Gravity Forms replace mode: one post, owner mail skipped, visitor and payment mail kept', function (): void {
    $posts = setup(['gravityforms' => 'replace']);
    eq(['user', 'paid'], gf_submit());
    eq(1, count($posts));
    [$h, $body] = parse($posts[0]);
    eq('"Jane Doe" <jane@customer.example>', $h['from']);
    eq('Order question', $h['subject']);
    ok(str_contains($body, 'Topics: Billing, Shipping'), 'body has the checkbox field: ' . $body);
    eq('sent', $GLOBALS['gf_meta'][91]['aliaszero'] ?? null, 'entry meta');
});

test('Gravity Forms replace mode: a later notification for the entry is skipped from entry meta', function (): void {
    setup(['gravityforms' => 'replace']);
    gf_submit();
    $r = new ReflectionProperty(AliasZero_Contact::class, 'gf_taken');
    $r->setValue(null, []);
    eq(true, apply_filters('gform_disable_notification', false, gf_notifications()['admin'], gf_form(), gf_entry(), []));
});

test('Gravity Forms off: nothing posted, every notification sent', function (): void {
    $posts = setup(['gravityforms' => 'off']);
    eq(['admin', 'user', 'routing', 'paid'], gf_submit());
    eq(0, count($posts));
});

test('Gravity Forms replace mode with AliasZero down: own mail goes out', function (): void {
    foreach ([0, 503] as $status) {
        $posts = setup(['gravityforms' => 'replace'], $status);
        eq(['admin', 'user', 'routing', 'paid'], gf_submit(), "AliasZero answers $status");
        eq([], $GLOBALS['gf_meta']);
    }
});

test('Gravity Forms spam entries are not sent to AliasZero', function (): void {
    $posts = setup(['gravityforms' => 'replace']);
    $e = gf_entry();
    $e['status'] = 'spam';
    gf_submit($e);
    eq(0, count($posts));
});

test('Gravity Forms switch does not touch WPForms or Contact Form 7, and back', function (): void {
    setup(['gravityforms' => 'replace']);
    eq([1, 2, 3], wpforms_submit());
    eq(false, AliasZero_Contact::cf7_skip_mail(false));
    $posts = setup(['wpforms' => 'replace']);
    eq(['admin', 'user', 'routing', 'paid'], gf_submit());
    eq(0, count($posts), 'nothing posted for Gravity Forms');
});

// ---- settings -------------------------------------------------------------

test('both switches are off by default', function (): void {
    $GLOBALS['options'] = [];
    $s = AliasZero_Contact::settings();
    eq(['off', 'off', 'off'], [$s['cf7'], $s['wpforms'], $s['gravityforms']]);
});

test('the hooks are registered under the form plugins\' names', function (): void {
    foreach (['wpforms_process_entry_save', 'wpforms_entry_email_process', 'gform_entry_created', 'gform_disable_notification', 'wpcf7_skip_mail'] as $h) {
        ok(isset($GLOBALS['hooks'][$h]), "$h registered");
    }
});

// ---- run ------------------------------------------------------------------

$pass = 0;
$fail = 0;
foreach ($tests as $name => $fn) {
    try {
        $fn();
        $pass++;
        echo "ok   $name\n";
    } catch (Throwable $e) {
        $fail++;
        echo "FAIL $name\n     " . $e->getMessage() . "\n";
    }
}
echo "$pass passed, $fail failed\n";
exit($fail > 0 ? 1 : 0);

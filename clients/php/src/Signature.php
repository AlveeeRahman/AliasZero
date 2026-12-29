<?php

namespace AliasZero;

/**
 * The HMAC the relay checks on POST /inbound: lower-hex HMAC-SHA256, keyed
 * with ALIASZERO_SECRET, over "<ts>\n<envelope from>\n<envelope to>\n<sha256
 * hex of the body>". It matches the Go server and the other clients.
 */
final class Signature
{
    public const MAX_SKEW_SECONDS = 300;

    public static function sign(string $secret, string $ts, string $from, string $to, string $body): string
    {
        $base = $ts . "\n" . $from . "\n" . $to . "\n" . hash('sha256', $body);
        return hash_hmac('sha256', $base, $secret);
    }

    /** Checks a signature and the 5 minute time window. */
    public static function verify(string $secret, string $ts, string $from, string $to, string $body, string $signature, ?int $now = null): bool
    {
        // 1 to 20 ASCII digits and lower-case hex of the right length, as
        // every client and the server check them.
        if (!preg_match('/^[0-9]{1,20}\z/', $ts) || !preg_match('/^[0-9a-f]{64}\z/', $signature) || $to === '') {
            return false;
        }
        $now ??= time();
        if (abs($now - (int) $ts) > self::MAX_SKEW_SECONDS) {
            return false;
        }
        return hash_equals(self::sign($secret, $ts, $from, $to, $body), $signature);
    }
}

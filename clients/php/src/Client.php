<?php

namespace AliasZero;

/**
 * Sends signed mail to an AliasZero relay's POST /inbound.
 *
 * Keep ALIASZERO_SECRET on the server, in an environment variable or a
 * config file outside the web root. Never put it in a page or in a form.
 */
final class Client
{
    /** @var callable(string,string,array<string,string>,string,int):array{0:int,1:string} */
    private $transport;
    /** @var callable():int */
    private $clock;
    private string $health;

    /**
     * @param string $endpoint e.g. http://127.0.0.1:8090/inbound on the same host
     * @param string $secret ALIASZERO_SECRET, 32 characters or more
     * @param string $supportAddress e.g. support@example.com
     * @param ?callable $transport fn(string $method, string $url, array $headers, string $body, int $timeout): array{int $status, string $body}
     * @param ?callable $clock fn(): int, the Unix time
     */
    public function __construct(
        private readonly string $endpoint,
        #[\SensitiveParameter] private readonly string $secret,
        private readonly string $supportAddress = '',
        ?callable $transport = null,
        ?callable $clock = null,
        string $healthUrl = '',
        private readonly int $timeout = 30,
    ) {
        $parts = parse_url($endpoint);
        if ($parts === false || !in_array($parts['scheme'] ?? '', ['http', 'https'], true) || ($parts['host'] ?? '') === '') {
            throw new \InvalidArgumentException('aliaszero: endpoint must be an http or https URL');
        }
        if (strlen($secret) < 32) {
            throw new \InvalidArgumentException('aliaszero: secret must be at least 32 characters, the same rule the server uses');
        }
        $this->transport = $transport ?? [self::class, 'defaultTransport'];
        $this->clock = $clock ?? 'time';
        $trimmed = rtrim($endpoint, '/');
        if ($healthUrl === '' && str_ends_with($trimmed, '/inbound')) {
            $healthUrl = substr($trimmed, 0, -strlen('/inbound')) . '/healthz';
        }
        $this->health = $healthUrl;
        $warn = self::plainHttpWarning($endpoint);
        if ($warn !== '') {
            error_log($warn);
        }
    }

    /** Never shows the secret in var_dump or print_r. */
    public function __debugInfo(): array
    {
        return ['endpoint' => $this->endpoint, 'supportAddress' => $this->supportAddress];
    }

    /** Explains the risk of http:// to a host other than this machine, or returns "". */
    public static function plainHttpWarning(string $endpoint): string
    {
        $p = parse_url($endpoint);
        if ($p === false || ($p['scheme'] ?? '') !== 'http') {
            return '';
        }
        $host = trim($p['host'] ?? '', '[]');
        if ($host === 'localhost' || $host === '::1' || str_starts_with($host, '127.')) {
            return '';
        }
        $hostPort = $host . (isset($p['port']) ? ':' . $p['port'] : '');
        return sprintf('AliasZero: %s is reached over plain http, so the message travels unencrypted. Use https:// unless this is a private network you control.', $hostPort);
    }

    /**
     * Posts one raw RFC 5322 message, signed, for delivery to the support
     * address $to. Returns the relay's status: "forwarded", "replied",
     * "dropped", or "duplicate" when the same signed post was already handled.
     *
     * @throws AliasZeroException
     */
    public function send(string $raw, string $to, string $envelopeFrom): string
    {
        $ts = (string) ($this->clock)();
        $headers = [
            'Content-Type' => 'message/rfc822',
            'User-Agent' => 'aliaszero-php/' . Version::VERSION,
            'X-AliasZero-Timestamp' => $ts,
            'X-AliasZero-From' => $envelopeFrom,
            'X-AliasZero-To' => $to,
            'X-AliasZero-Signature' => Signature::sign($this->secret, $ts, $envelopeFrom, $to, $raw),
        ];
        try {
            [$status, $text] = ($this->transport)('POST', $this->endpoint, $headers, $raw, $this->timeout);
        } catch (\Throwable $e) {
            throw new AliasZeroException(AliasZeroException::KIND_TEMPORARY, 'AliasZero unreachable: ' . $e->getMessage());
        }
        $data = json_decode(substr($text, 0, 65536), true);
        $data = is_array($data) ? $data : [];
        $got = is_string($data['status'] ?? null) ? $data['status'] : '';
        if ($status >= 200 && $status < 300 && in_array($got, ['forwarded', 'replied', 'dropped', 'duplicate'], true)) {
            return $got;
        }
        $why = '';
        foreach (['reject', 'error'] as $k) {
            if ($why === '' && is_string($data[$k] ?? null)) {
                $why = $data[$k];
            }
        }
        if ($why === '') {
            $why = 'HTTP ' . $status;
        }
        $kind = match (true) {
            $status === 413, $status === 422 => AliasZeroException::KIND_REJECTED,
            $status === 401 => AliasZeroException::KIND_AUTH,
            $status === 400 => AliasZeroException::KIND_BAD_REQUEST,
            default => AliasZeroException::KIND_TEMPORARY,
        };
        throw new AliasZeroException($kind, $why, $status);
    }

    /**
     * Cleans and checks contact form input, builds the message and sends it.
     * A filled honeypot ("website") returns status "ignored" and sends nothing.
     *
     * @return array{status:string,message_id:string}
     * @throws ValidationException|AliasZeroException
     */
    public function submitContact(Contact $in, string $to = '', string $defaultSubject = ''): array
    {
        $c = $in->clean();
        if ($c->website !== '') {
            return ['status' => 'ignored', 'message_id' => ''];
        }
        $errors = $c->errors();
        $to = $to !== '' ? $to : $this->supportAddress;
        // The relay takes mail from its own domain for its own, so a visitor
        // who types an address there would never be heard. This message wins
        // over the others for the email field, also for "x@support.domain."
        $d = self::domainOf($c->email);
        if ($to !== '' && $d !== '' && $d === self::domainOf($to)) {
            $errors['email'] = self::OWN_ADDRESS_ERROR;
        }
        if ($errors !== []) {
            throw new ValidationException($errors);
        }
        if ($to === '') {
            throw new \LogicException('aliaszero: no support address: pass one to the constructor or to submitContact');
        }
        $m = Message::fromContact($c, $to, $defaultSubject, ($this->clock)());
        $status = $this->send($m->raw, $m->envelopeTo, $m->envelopeFrom);
        return ['status' => $status, 'message_id' => $m->messageId];
    }

    /** The message for a contact form sender on the support address's own domain. It matches the other clients. */
    public const OWN_ADDRESS_ERROR = 'Please enter your own email address.';

    /** The domain of an address ("Name <a@b>" too), A to Z in lower case, without one final dot. */
    private static function domainOf(string $addr): string
    {
        $a = trim($addr);
        $i = strrpos($a, '<');
        if ($i !== false && str_ends_with($a, '>')) {
            $a = substr($a, $i + 1, -1);
        }
        $at = strrpos($a, '@');
        if ($at === false) {
            return '';
        }
        $d = strtr(substr($a, $at + 1), 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz');
        return str_ends_with($d, '.') ? substr($d, 0, -1) : $d;
    }

    /** Reports whether GET /healthz answers "ok". The relay answers it only on its own host. */
    public function health(): bool
    {
        if ($this->health === '') {
            return false;
        }
        try {
            [$status, $text] = ($this->transport)('GET', $this->health, [], '', $this->timeout);
        } catch (\Throwable) {
            return false;
        }
        return $status === 200 && trim(substr($text, 0, 64)) === 'ok';
    }

    /**
     * @param array<string,string> $headers
     * @return array{0:int,1:string}
     */
    public static function defaultTransport(string $method, string $url, array $headers, string $body, int $timeout): array
    {
        $lines = [];
        foreach ($headers as $k => $v) {
            $lines[] = $k . ': ' . $v;
        }
        if (function_exists('curl_init')) {
            $ch = curl_init($url);
            curl_setopt_array($ch, [
                CURLOPT_CUSTOMREQUEST => $method,
                CURLOPT_HTTPHEADER => $lines,
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_TIMEOUT => $timeout,
                CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            ]);
            if ($method === 'POST') {
                curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
            }
            $text = curl_exec($ch);
            if ($text === false) {
                $err = curl_error($ch);
                throw new \RuntimeException($err);
            }
            return [(int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE), (string) $text];
        }
        $ctx = stream_context_create(['http' => [
            'method' => $method,
            'header' => implode("\r\n", $lines),
            'content' => $body,
            'timeout' => $timeout,
            'ignore_errors' => true,
            'follow_location' => 0,
        ]]);
        $text = @file_get_contents($url, false, $ctx);
        if ($text === false) {
            throw new \RuntimeException(error_get_last()['message'] ?? 'request failed');
        }
        $status = 0;
        $got = function_exists('http_get_last_response_headers') ? (http_get_last_response_headers() ?? []) : ($http_response_header ?? []);
        foreach ($got as $h) {
            if (preg_match('#^HTTP/\S+\s+(\d{3})#', $h, $m)) {
                $status = (int) $m[1];
            }
        }
        return [$status, $text];
    }
}

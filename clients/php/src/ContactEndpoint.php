<?php

namespace AliasZero;

/**
 * A contact form endpoint that works in any PHP framework. It takes JSON or a
 * URL-encoded form with name, email, subject, message, website (the honeypot)
 * and, in JSON, a fields object, and answers with the same JSON as the Go
 * handler, the JavaScript handler and the Django view:
 *
 *   200 {"ok":true,"status":"forwarded"}   sent, or "ignored" for a filled honeypot
 *   400 {"ok":false,"errors":{...}}        a field is wrong, nothing was sent
 *   422 {"ok":false,"error":"..."}         AliasZero refused it for good
 *   502 {"ok":false,"error":"..."}         a server-side problem, details stay out of the answer
 *
 * Put a captcha and a rate limit in front of it: anyone can type any address
 * into a contact form.
 */
final class ContactEndpoint
{
    public const UNAVAILABLE = 'Your message could not be sent right now. Please try again later.';
    // The relay's reason can name a mail server or say why an address was
    // stopped. It stays on the exception that onResult gets.
    public const REFUSED = 'Your message was refused and was not sent. Please contact us another way.';

    /** @var ?callable(array<string,mixed>,?\Throwable):void */
    private $onResult;

    /**
     * @param string[] $allowedOrigins may post from a browser on another site, e.g. https://www.example.com
     * @param ?callable $onResult called after each attempt with the answer and the error, for your own logging
     */
    public function __construct(
        private readonly Client $client,
        private readonly array $allowedOrigins = [],
        private readonly int $maxBodyBytes = 65536,
        private readonly string $defaultSubject = '',
        ?callable $onResult = null,
    ) {
        $this->onResult = $onResult;
    }

    /**
     * Handles one request and returns the answer to send.
     *
     * @param array<string,string> $headers request headers, any case: Origin, Host, Content-Type
     * @return array{status:int,headers:array<string,string>,body:array<string,mixed>}
     */
    public function handle(string $method, array $headers, string $body): array
    {
        $h = array_change_key_case($headers, CASE_LOWER);
        $out = [];
        $origin = $h['origin'] ?? '';
        if ($origin !== '') {
            $oh = parse_url($origin, PHP_URL_HOST);
            $op = parse_url($origin, PHP_URL_PORT);
            $sameSite = is_string($oh) && ($oh . ($op ? ':' . $op : '')) === ($h['host'] ?? '');
            if (!$sameSite) {
                if (!in_array($origin, $this->allowedOrigins, true)) {
                    return $this->answer(403, $out, ['ok' => false, 'error' => 'origin not allowed']);
                }
                $out['Access-Control-Allow-Origin'] = $origin;
                $out['Vary'] = 'Origin';
            }
        }
        $method = strtoupper($method);
        if ($method === 'OPTIONS') {
            $out['Access-Control-Allow-Methods'] = 'POST';
            $out['Access-Control-Allow-Headers'] = 'Content-Type';
            return ['status' => 204, 'headers' => $out, 'body' => []];
        }
        if ($method !== 'POST') {
            $out['Allow'] = 'POST, OPTIONS';
            return $this->answer(405, $out, ['ok' => false, 'error' => 'method not allowed']);
        }
        if (strlen($body) > $this->maxBodyBytes) {
            return $this->answer(413, $out, ['ok' => false, 'error' => 'request too large']);
        }
        $type = strtolower(trim(explode(';', $h['content-type'] ?? '', 2)[0]));
        if ($type === 'application/json') {
            $in = json_decode($body, true);
            if (!is_array($in)) {
                return $this->answer(400, $out, ['ok' => false, 'error' => 'could not read the form']);
            }
            $contact = Contact::fromArray($in);
        } elseif ($type === 'application/x-www-form-urlencoded') {
            parse_str($body, $in);
            unset($in['fields']); // only JSON carries extra fields, as in the other handlers
            $contact = Contact::fromArray($in);
        } else {
            return $this->answer(415, $out, ['ok' => false, 'error' => 'send JSON or a URL-encoded form']);
        }
        return $this->submit($contact, $out);
    }

    /**
     * Sends an already parsed contact, for frameworks that parse the body
     * themselves, such as Laravel or WordPress.
     *
     * @param array<string,string> $headers extra response headers
     * @return array{status:int,headers:array<string,string>,body:array<string,mixed>}
     */
    public function submit(Contact $contact, array $headers = []): array
    {
        $err = null;
        try {
            $res = $this->client->submitContact($contact, '', $this->defaultSubject);
            [$code, $body] = [200, ['ok' => true, 'status' => $res['status']]];
        } catch (ValidationException $e) {
            [$code, $body, $err] = [400, ['ok' => false, 'errors' => $e->errors], $e];
        } catch (AliasZeroException $e) {
            $err = $e;
            [$code, $body] = $e->isRejected()
                ? [422, ['ok' => false, 'error' => self::REFUSED]]
                // Auth and network problems are ours, not the visitor's.
                : [502, ['ok' => false, 'error' => self::UNAVAILABLE]];
        } catch (\Throwable $e) {
            [$code, $body, $err] = [502, ['ok' => false, 'error' => self::UNAVAILABLE], $e];
        }
        if ($this->onResult !== null) {
            ($this->onResult)($body, $err);
        }
        return $this->answer($code, $headers, $body);
    }

    /** Runs the endpoint in plain PHP: reads the request and writes the answer. */
    public function serve(): void
    {
        $headers = [
            'Origin' => $_SERVER['HTTP_ORIGIN'] ?? '',
            'Host' => $_SERVER['HTTP_HOST'] ?? '',
            'Content-Type' => $_SERVER['CONTENT_TYPE'] ?? '',
        ];
        $len = (int) ($_SERVER['CONTENT_LENGTH'] ?? 0);
        $body = $len > $this->maxBodyBytes ? str_repeat(' ', $this->maxBodyBytes + 1)
            : (string) file_get_contents('php://input', false, null, 0, $this->maxBodyBytes + 1);
        $r = $this->handle($_SERVER['REQUEST_METHOD'] ?? 'GET', $headers, $body);
        http_response_code($r['status']);
        foreach ($r['headers'] as $k => $v) {
            header($k . ': ' . $v);
        }
        if ($r['status'] !== 204) {
            echo json_encode($r['body'], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        }
    }

    /**
     * @param array<string,string> $headers
     * @param array<string,mixed> $body
     * @return array{status:int,headers:array<string,string>,body:array<string,mixed>}
     */
    private function answer(int $status, array $headers, array $body): array
    {
        $headers['Content-Type'] = 'application/json';
        return ['status' => $status, 'headers' => $headers, 'body' => $body];
    }
}

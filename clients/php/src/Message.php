<?php

namespace AliasZero;

/** A raw RFC 5322 message ready for Client::send. */
final class Message
{
    public function __construct(
        public readonly string $raw,
        public readonly string $messageId,
        public readonly string $envelopeFrom,
        public readonly string $envelopeTo,
    ) {
    }

    private static function isAscii(string $s): bool
    {
        return !preg_match('/[^\x20-\x7e]/', $s);
    }

    /**
     * RFC 2047 B-encoding, split on whole characters so no encoded word is
     * longer than 75 characters. Words are joined with a space, as Go does.
     */
    public static function encodeWord(string $s): string
    {
        if (self::isAscii($s)) {
            return $s;
        }
        $words = [];
        $chunk = '';
        // "=?UTF-8?b?" + "?=" is 12 characters, which leaves 63 for base64,
        // so 45 bytes of text at most per word.
        foreach (mb_str_split($s, 1, 'UTF-8') as $ch) {
            if (strlen($chunk) + strlen($ch) > 45) {
                $words[] = '=?UTF-8?b?' . base64_encode($chunk) . '?=';
                $chunk = '';
            }
            $chunk .= $ch;
        }
        if ($chunk !== '') {
            $words[] = '=?UTF-8?b?' . base64_encode($chunk) . '?=';
        }
        return implode(' ', $words);
    }

    public static function formatAddress(string $name, string $addr): string
    {
        $n = Contact::cleanLine($name);
        if ($n === '') {
            return '<' . $addr . '>';
        }
        if (!self::isAscii($n)) {
            return self::encodeWord($n) . ' <' . $addr . '>';
        }
        return '"' . str_replace(['\\', '"'], ['\\\\', '\\"'], $n) . '" <' . $addr . '>';
    }

    /**
     * Turns a checked, cleaned Contact into a plain-text message in the shape
     * AliasZero forwards as customer mail. Extra fields go under the message,
     * sorted by name.
     */
    public static function fromContact(Contact $c, string $to, string $defaultSubject = '', ?int $date = null, string $messageIdDomain = ''): self
    {
        $to = Contact::cleanLine($to);
        $domain = $messageIdDomain;
        if ($domain === '') {
            $at = strrpos($to, '@');
            $domain = $at === false ? 'localhost' : substr($to, $at + 1);
        }
        $id = '<' . bin2hex(random_bytes(16)) . '@' . $domain . '>';
        $subject = Contact::cleanLine($c->subject);
        if ($subject === '') {
            $subject = $defaultSubject !== '' ? $defaultSubject : 'Contact form';
        }

        $text = str_replace(["\r\n", "\r"], "\n", $c->message);
        if ($c->fields !== []) {
            $fields = $c->fields;
            ksort($fields, SORT_STRING);
            $text .= "\n\n--";
            foreach ($fields as $k => $v) {
                $text .= "\n" . Contact::cleanLine((string) $k) . ': ' . Contact::cleanLine((string) $v);
            }
        }
        $enc = base64_encode(str_replace("\n", "\r\n", $text) . "\r\n");
        $body = implode("\r\n", str_split($enc, 76)) . "\r\n";

        $headers = [
            'From: ' . self::formatAddress($c->name, $c->email),
            'To: <' . $to . '>',
            'Subject: ' . self::encodeWord($subject),
            'Date: ' . gmdate('D, d M Y H:i:s', $date ?? time()) . ' +0000',
            'Message-ID: ' . $id,
            'MIME-Version: 1.0',
            'Content-Type: text/plain; charset=utf-8',
            'Content-Transfer-Encoding: base64',
        ];
        return new self(implode("\r\n", $headers) . "\r\n\r\n" . $body, $id, $c->email, $to);
    }
}

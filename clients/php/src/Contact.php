<?php

namespace AliasZero;

/**
 * Contact form input and the rules every AliasZero client uses to clean and
 * check it. The limits and messages match the Go, JavaScript and Python
 * clients, so a form behaves the same whatever backend it posts to.
 */
final class Contact
{
    public const LIMITS = [
        'name' => 100,
        'email' => 254,
        'subject' => 200,
        'message' => 20000,
        'fields' => 20,
        'field_value' => 500,
        'field_key' => 100,
    ];

    /**
     * What no address character may be: ASCII controls and space, DEL, the
     * C1 controls, the Unicode spaces and the specials. The same rule as
     * every other client.
     */
    private const NOT_ADDR = '\x{0}-\x{20}\x{7f}-\x{9f}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}@<>()\[\]",;:\\\\';
    /** An address whose domain has no empty label (RFC 5321 section 4.1.2). */
    public const EMAIL_RE = '/^[^' . self::NOT_ADDR . ']+@[^.' . self::NOT_ADDR . ']+(?:\.[^.' . self::NOT_ADDR . ']+)+\z/u';
    private const AS_RE = '/^[^=' . self::NOT_ADDR . ']+\z/u';
    private const CONTROL_RE = '/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/';
    private const SPACE = '[\s\x{85}\x{a0}\p{Zs}\x{2028}\x{2029}]';

    /** @param array<string,string> $fields */
    public function __construct(
        public readonly string $name = '',
        public readonly string $email = '',
        public readonly string $subject = '',
        public readonly string $message = '',
        public readonly array $fields = [],
        public readonly string $website = '',
    ) {
    }

    /**
     * Builds a Contact from a decoded JSON body or a form post. Anything that
     * is not a string is treated as empty, and so is a missing key.
     *
     * @param array<string,mixed> $in
     */
    public static function fromArray(array $in): self
    {
        $s = static fn (string $k): string => isset($in[$k]) && is_scalar($in[$k]) ? (string) $in[$k] : '';
        $fields = [];
        if (isset($in['fields']) && is_array($in['fields'])) {
            foreach ($in['fields'] as $k => $v) {
                $fields[(string) $k] = is_scalar($v) ? (string) $v : '';
            }
        }
        return new self($s('name'), $s('email'), $s('subject'), $s('message'), $fields, $s('website'));
    }

    /** Drops bytes that are not valid UTF-8, the way Go's strings.ToValidUTF8(s, "") does. */
    public static function validUtf8(string $v): string
    {
        if (mb_check_encoding($v, 'UTF-8')) {
            return $v;
        }
        $prev = mb_substitute_character();
        mb_substitute_character('none');
        $out = mb_convert_encoding($v, 'UTF-8', 'UTF-8');
        mb_substitute_character($prev);
        return $out;
    }

    private static function trim(string $v): string
    {
        return preg_replace('/^' . self::SPACE . '+|' . self::SPACE . '+$/u', '', $v) ?? '';
    }

    /** Trims a single-line value and removes line breaks and control characters, so it can't start a new mail header. */
    public static function cleanLine(string $v): string
    {
        $s = self::validUtf8($v);
        $s = preg_replace('/[\r\n]+/', ' ', $s) ?? '';
        $s = preg_replace('/[\x{85}\x{2028}\x{2029}]/u', ' ', $s) ?? '';
        $s = preg_replace(self::CONTROL_RE, '', $s) ?? '';
        return self::trim($s);
    }

    /** Cleans a message body: line breaks become \n and control characters go. */
    public static function cleanText(string $v): string
    {
        $s = self::validUtf8($v);
        $s = str_replace(["\r\n", "\r"], "\n", $s);
        $s = preg_replace(self::CONTROL_RE, '', $s) ?? '';
        return self::trim($s);
    }

    public function clean(): self
    {
        $fields = [];
        foreach ($this->fields as $k => $v) {
            $fields[self::cleanLine((string) $k)] = self::cleanLine((string) $v);
        }
        return new self(
            self::cleanLine($this->name),
            self::cleanLine($this->email),
            self::cleanLine($this->subject),
            self::cleanText($this->message),
            $fields,
            self::cleanLine($this->website),
        );
    }

    private static function tooLong(string $s, int $n): bool
    {
        return mb_strlen($s, 'UTF-8') > $n;
    }

    /**
     * Checks a cleaned Contact. Returns one message per bad field, or an empty
     * array when the input is fine.
     *
     * @return array<string,string>
     */
    public function errors(): array
    {
        $l = self::LIMITS;
        $e = [];
        if ($this->name === '') {
            $e['name'] = 'Please enter your name.';
        } elseif (self::tooLong($this->name, $l['name'])) {
            $e['name'] = sprintf('Keep your name under %d characters.', $l['name']);
        }
        if ($this->email === '') {
            $e['email'] = 'Please enter your email address.';
        } elseif (self::tooLong($this->email, $l['email']) || !preg_match(self::EMAIL_RE, $this->email)) {
            $e['email'] = 'Please enter a valid email address.';
        }
        if ($this->subject !== '' && self::tooLong($this->subject, $l['subject'])) {
            $e['subject'] = sprintf('Keep the subject under %d characters.', $l['subject']);
        }
        if ($this->message === '') {
            $e['message'] = 'Please write a message.';
        } elseif (self::tooLong($this->message, $l['message'])) {
            $e['message'] = sprintf('Keep the message under %d characters.', $l['message']);
        }
        if (count($this->fields) > $l['fields']) {
            $e['fields'] = 'Too many or too long extra fields.';
        } else {
            foreach ($this->fields as $k => $v) {
                $k = (string) $k;
                if ($k === '' || self::tooLong($k, $l['field_key']) || self::tooLong((string) $v, $l['field_value'])) {
                    $e['fields'] = 'Too many or too long extra fields.';
                    break;
                }
            }
        }
        return $e;
    }

    /** Lowers A to Z and nothing else, as the relay compares addresses. */
    private static function asciiLower(string $v): string
    {
        return strtr($v, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz');
    }

    private static function plainAddress(string $customer): string
    {
        $addr = self::asciiLower(self::cleanLine($customer));
        $i = strrpos($addr, '<');
        if ($i !== false && str_ends_with($addr, '>')) {
            $addr = substr($addr, $i + 1, -1);
        }
        return strlen($addr) <= self::LIMITS['email'] && preg_match(self::EMAIL_RE, $addr) ? $addr : '';
    }

    /**
     * The address the owner writes to, from the personal mailbox, to start a
     * conversation with a customer from the support address:
     * prefix + "new." + local + "=" + domain + "@" + supportDomain, for
     * example reply+new.jane=example.org@example.com. Pass $as to write as one
     * chosen support address, named by its local part: reply+new.jane=example.org=founder@example.com.
     * It is "" when the customer is not a plain address.
     */
    public static function startAddress(string $prefix, string $supportDomain, string $customer, string $as = ''): string
    {
        $addr = self::plainAddress($customer);
        if ($addr === '' || $supportDomain === '' || strpbrk($prefix . $supportDomain, '@ ') !== false) {
            return '';
        }
        [$local, $dom] = explode('@', $addr, 2);
        $s = self::asciiLower($prefix) . 'new.' . $local . '=' . $dom . '@' . self::asciiLower($supportDomain);
        $as = self::asciiLower(trim($as, " \t"));
        if ($as === '') {
            return self::fitSmtp($s);
        }
        if (preg_match(self::AS_RE, $as) !== 1) {
            return '';
        }
        $at = strrpos($s, '@');
        return self::fitSmtp(substr($s, 0, $at) . '=' . $as . substr($s, $at));
    }

    /**
     * The address when it keeps the limits of RFC 5321 section 4.5.3.1,
     * counted in octets: 64 for the local part and 254 for the address.
     * Otherwise ''. Matches fitSMTP in the Go client.
     */
    private static function fitSmtp(string $addr): string
    {
        $at = strrpos($addr, '@');
        return $at === false || $at < 1 || $at > 64 || strlen($addr) > 254 ? '' : $addr;
    }

    /**
     * The Subject for a Subject start: the owner writes a new mail to the
     * support address with this Subject, and the server sends it to the
     * customer from that address. For example "jane@example.org: Your listing
     * is live". It is "" when the customer is not a plain address.
     */
    public static function subjectStart(string $customer, string $subject): string
    {
        $addr = self::plainAddress($customer);
        return $addr === '' || self::fitSmtp($addr) === '' ? '' : $addr . ': ' . self::cleanLine($subject);
    }
}

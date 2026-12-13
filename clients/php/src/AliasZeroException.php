<?php

namespace AliasZero;

/**
 * A relay call that did not go through. $kind is one of the KIND_ constants,
 * the same four kinds the Go, JavaScript and Python clients use.
 */
class AliasZeroException extends \RuntimeException
{
    public const KIND_REJECTED = 'rejected';       // 413 or 422: AliasZero refused it for good
    public const KIND_AUTH = 'auth';               // 401: wrong secret or clock
    public const KIND_BAD_REQUEST = 'bad_request'; // 400
    public const KIND_TEMPORARY = 'temporary';     // anything else: try again later

    public function __construct(
        public readonly string $kind,
        public readonly string $reason,
        public readonly int $httpStatus = 0,
    ) {
        $msg = $httpStatus !== 0
            ? sprintf('aliaszero: %s (HTTP %d): %s', $kind, $httpStatus, $reason)
            : sprintf('aliaszero: %s: %s', $kind, $reason);
        parent::__construct($msg);
    }

    public function isRejected(): bool
    {
        return $this->kind === self::KIND_REJECTED;
    }
}

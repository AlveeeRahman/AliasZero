<?php

namespace AliasZero;

/** Contact form input that failed the checks. Nothing was sent. */
class ValidationException extends \InvalidArgumentException
{
    /** @param array<string,string> $errors one message per bad field */
    public function __construct(public readonly array $errors)
    {
        parent::__construct('aliaszero: contact input is not valid');
    }
}

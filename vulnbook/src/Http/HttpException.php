<?php

declare(strict_types=1);

namespace VulnBook\Http;

use RuntimeException;

/** Помилка, яку можна безпечно показати клієнту з відповідним HTTP-кодом. */
final class HttpException extends RuntimeException
{
    /** @param array<string, string> $details */
    public function __construct(
        public readonly int $status,
        string $message,
        public readonly array $details = [],
    ) {
        parent::__construct($message, $status);
    }

    public static function notFound(string $what = 'Resource'): self
    {
        return new self(404, $what . ' not found');
    }

    /** @param array<string, string> $details */
    public static function validation(array $details): self
    {
        return new self(422, 'Validation failed', $details);
    }
}

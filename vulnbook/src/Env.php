<?php

declare(strict_types=1);

namespace VulnBook;

final class Env
{
    public static function get(string $name, string $default = ''): string
    {
        $value = getenv($name);
        return ($value === false || $value === '') ? $default : $value;
    }

    public static function bool(string $name): bool
    {
        return in_array(strtolower(self::get($name, '0')), ['1', 'true', 'yes', 'on'], true);
    }
}

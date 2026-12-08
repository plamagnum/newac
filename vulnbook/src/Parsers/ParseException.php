<?php

declare(strict_types=1);

namespace VulnBook\Parsers;

use RuntimeException;

/** Файл не вдалося розібрати; повідомлення безпечно показувати користувачу. */
final class ParseException extends RuntimeException
{
}

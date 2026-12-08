<?php

declare(strict_types=1);

namespace VulnBook;

use PDO;

/** Єдине PDO-з'єднання на запит. */
final class Database
{
    private static ?PDO $pdo = null;

    public static function get(): PDO
    {
        if (self::$pdo === null) {
            $dsn = sprintf(
                'mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4',
                Env::get('DB_HOST', 'db'),
                (int) Env::get('DB_PORT', '3306'),
                Env::get('DB_NAME', 'vulnbook'),
            );
            self::$pdo = new PDO($dsn, Env::get('DB_USER', 'vulnbook'), Env::get('DB_PASSWORD', ''), [
                PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES   => false,
                PDO::ATTR_STRINGIFY_FETCHES  => false,
            ]);
            self::$pdo->exec("SET time_zone = '+00:00'");
        }
        return self::$pdo;
    }

    /** Для тестів: підставити власне з'єднання. */
    public static function set(?PDO $pdo): void
    {
        self::$pdo = $pdo;
    }

    private function __construct()
    {
    }
}

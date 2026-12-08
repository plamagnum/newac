<?php

declare(strict_types=1);

namespace VulnBook\Support;

use PDO;
use PDOException;

final class Db
{
    public static function isDuplicateKey(PDOException $e): bool
    {
        return ($e->errorInfo[1] ?? null) === 1062;
    }

    public static function exists(PDO $db, string $table, int $id): bool
    {
        // Ім'я таблиці лише з коду, не з вхідних даних
        if (!preg_match('/^[a-z_]+$/', $table)) {
            throw new \InvalidArgumentException('Bad table name');
        }
        $stmt = $db->prepare("SELECT 1 FROM {$table} WHERE id = ?");
        $stmt->execute([$id]);
        return $stmt->fetchColumn() !== false;
    }

    /**
     * Будує "SET a = ?, b = ?" для UPDATE з перевірених полів.
     *
     * @param array<string, mixed> $fields ключі — лише з allow-list валідатора
     * @return array{0: string, 1: list<mixed>}
     */
    public static function setClause(array $fields): array
    {
        $parts = [];
        $values = [];
        foreach ($fields as $column => $value) {
            if (!preg_match('/^[a-z_]+$/', $column)) {
                throw new \InvalidArgumentException('Bad column name');
            }
            $parts[] = "`{$column}` = ?";
            $values[] = $value;
        }
        return [implode(', ', $parts), $values];
    }

    /**
     * INSERT з перевірених полів.
     *
     * @param array<string, mixed> $fields
     */
    public static function insert(PDO $db, string $table, array $fields): int
    {
        if (!preg_match('/^[a-z_]+$/', $table)) {
            throw new \InvalidArgumentException('Bad table name');
        }
        $columns = array_keys($fields);
        foreach ($columns as $column) {
            if (!preg_match('/^[a-z_]+$/', $column)) {
                throw new \InvalidArgumentException('Bad column name');
            }
        }
        $sql = sprintf(
            'INSERT INTO %s (`%s`) VALUES (%s)',
            $table,
            implode('`, `', $columns),
            implode(', ', array_fill(0, count($columns), '?')),
        );
        $db->prepare($sql)->execute(array_values($fields));
        return (int) $db->lastInsertId();
    }
}

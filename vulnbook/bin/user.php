<?php

declare(strict_types=1);

/*
 * Керування користувачами з консолі:
 *   docker compose exec php php bin/user.php list
 *   docker compose exec php php bin/user.php create <username>
 *   docker compose exec php php bin/user.php passwd <username>
 *   docker compose exec php php bin/user.php delete <username>
 * Пароль читається з терміналу (без відображення) або з STDIN.
 */

use VulnBook\Auth;
use VulnBook\Database;
use VulnBook\Http\HttpException;

require dirname(__DIR__) . '/src/autoload.php';

if (PHP_SAPI !== 'cli') {
    exit(1);
}

function fail(string $message): never
{
    fwrite(STDERR, $message . PHP_EOL);
    exit(1);
}

function readPassword(string $prompt): string
{
    $interactive = function_exists('posix_isatty') && posix_isatty(STDIN);
    if ($interactive) {
        fwrite(STDERR, $prompt);
        shell_exec('stty -echo');
    }
    $line = fgets(STDIN);
    if ($interactive) {
        shell_exec('stty echo');
        fwrite(STDERR, PHP_EOL);
    }
    return rtrim((string) $line, "\r\n");
}

function askNewPassword(): string
{
    $password = readPassword('New password: ');
    if (function_exists('posix_isatty') && posix_isatty(STDIN)) {
        if (readPassword('Repeat password: ') !== $password) {
            fail('Passwords do not match');
        }
    }
    try {
        Auth::assertPasswordPolicy($password);
    } catch (HttpException $e) {
        fail(implode('; ', $e->details));
    }
    return $password;
}

[$command, $username] = [$argv[1] ?? '', $argv[2] ?? ''];
$db = Database::get();

switch ($command) {
    case 'list':
        foreach ($db->query('SELECT id, username, created_at, last_login_at FROM users ORDER BY id') as $row) {
            printf("%d\t%s\tcreated %s\tlast login %s\n", $row['id'], $row['username'], $row['created_at'], $row['last_login_at'] ?? '-');
        }
        break;

    case 'create':
        if (!preg_match('/^[A-Za-z0-9_.@-]{3,50}$/', $username)) {
            fail('Username: 3-50 chars, letters, digits, _ . @ -');
        }
        $hash = password_hash(askNewPassword(), PASSWORD_DEFAULT);
        try {
            $db->prepare('INSERT INTO users (username, password_hash) VALUES (?, ?)')->execute([$username, $hash]);
        } catch (PDOException $e) {
            fail('Cannot create user: ' . (($e->errorInfo[1] ?? 0) === 1062 ? 'already exists' : $e->getMessage()));
        }
        echo "User {$username} created\n";
        break;

    case 'passwd':
        $hash = password_hash(askNewPassword(), PASSWORD_DEFAULT);
        $stmt = $db->prepare('UPDATE users SET password_hash = ? WHERE username = ?');
        $stmt->execute([$hash, $username]);
        if ($stmt->rowCount() === 0) {
            fail("User {$username} not found");
        }
        $db->prepare('DELETE FROM login_attempts WHERE username = ?')->execute([$username]);
        echo "Password for {$username} updated\n";
        break;

    case 'delete':
        $stmt = $db->prepare('DELETE FROM users WHERE username = ?');
        $stmt->execute([$username]);
        echo $stmt->rowCount() > 0 ? "User {$username} deleted\n" : fail("User {$username} not found");
        break;

    default:
        fail("Usage: php bin/user.php list | create <username> | passwd <username> | delete <username>");
}

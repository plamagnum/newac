<?php

declare(strict_types=1);

namespace VulnBook;

use PDO;
use VulnBook\Http\HttpException;

/**
 * Сесійна автентифікація + CSRF-токен + обмеження спроб входу.
 */
final class Auth
{
    public const MIN_PASSWORD_LENGTH = 10;

    private const MAX_FAILS_PER_WINDOW = 10;
    private const FAIL_WINDOW_MINUTES = 15;
    // Хеш для вирівнювання часу відповіді, коли користувача не існує
    private const DUMMY_HASH = '$2y$10$TKMyjR0IW4.o57b0IDFVWeFCn/t/AEo1j9a0gbmyVhCMyOb9Cuz9.';

    private bool $started = false;

    public function __construct(private readonly PDO $db)
    {
    }

    public function startSession(): void
    {
        if ($this->started || session_status() === PHP_SESSION_ACTIVE) {
            $this->started = true;
            return;
        }
        $https = ($_SERVER['HTTPS'] ?? '') === 'on'
            || ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https';
        session_name('vbsid');
        session_set_cookie_params([
            'lifetime' => 0,
            'path'     => '/',
            'secure'   => $https,
            'httponly' => true,
            'samesite' => 'Strict',
        ]);
        session_start();
        $this->started = true;

        $idle = max(300, (int) Env::get('SESSION_IDLE_SECONDS', '28800'));
        $last = $_SESSION['last_activity'] ?? null;
        if (isset($_SESSION['user_id']) && is_int($last) && time() - $last > $idle) {
            $this->destroySession();
            session_id(session_create_id());
            session_start();
        }
        if (isset($_SESSION['user_id'])) {
            $_SESSION['last_activity'] = time();
        }
    }

    /** @return array{id: int, username: string}|null */
    public function user(): ?array
    {
        $this->startSession();
        if (!isset($_SESSION['user_id'], $_SESSION['username'])) {
            return null;
        }
        return ['id' => (int) $_SESSION['user_id'], 'username' => (string) $_SESSION['username']];
    }

    /** @return array{id: int, username: string} */
    public function requireUser(): array
    {
        $user = $this->user();
        if ($user === null) {
            throw new HttpException(401, 'Authentication required');
        }
        return $user;
    }

    public function csrfToken(): string
    {
        $this->startSession();
        if (!isset($_SESSION['csrf']) || !is_string($_SESSION['csrf'])) {
            $_SESSION['csrf'] = bin2hex(random_bytes(32));
        }
        return $_SESSION['csrf'];
    }

    public function verifyCsrf(string $token): void
    {
        $expected = $_SESSION['csrf'] ?? '';
        if (!is_string($expected) || $expected === '' || !hash_equals($expected, $token)) {
            throw new HttpException(403, 'Invalid or missing CSRF token');
        }
    }

    /** @return array{id: int, username: string} */
    public function login(string $username, string $password, string $ip): array
    {
        $this->startSession();
        $this->ensureBootstrapAdmin();

        if ($this->recentFailures($ip) >= self::MAX_FAILS_PER_WINDOW) {
            throw new HttpException(429, 'Too many failed login attempts, try again later');
        }

        $stmt = $this->db->prepare('SELECT id, username, password_hash FROM users WHERE username = ?');
        $stmt->execute([$username]);
        $row = $stmt->fetch();

        $hash = is_array($row) ? (string) $row['password_hash'] : self::DUMMY_HASH;
        $ok = password_verify($password, $hash) && is_array($row);
        $this->recordAttempt($ip, $username, $ok);

        if (!$ok) {
            throw new HttpException(401, 'Invalid username or password');
        }

        if (password_needs_rehash($hash, PASSWORD_DEFAULT)) {
            $this->db->prepare('UPDATE users SET password_hash = ? WHERE id = ?')
                ->execute([password_hash($password, PASSWORD_DEFAULT), $row['id']]);
        }
        $this->db->prepare('UPDATE users SET last_login_at = CURRENT_TIMESTAMP WHERE id = ?')->execute([$row['id']]);

        session_regenerate_id(true);
        $_SESSION = [
            'user_id'       => (int) $row['id'],
            'username'      => (string) $row['username'],
            'last_activity' => time(),
            'csrf'          => bin2hex(random_bytes(32)),
        ];
        return ['id' => (int) $row['id'], 'username' => (string) $row['username']];
    }

    public function logout(): void
    {
        $this->startSession();
        $this->destroySession();
    }

    public function changePassword(int $userId, string $current, string $new): void
    {
        $stmt = $this->db->prepare('SELECT password_hash FROM users WHERE id = ?');
        $stmt->execute([$userId]);
        $hash = $stmt->fetchColumn();
        if (!is_string($hash) || !password_verify($current, $hash)) {
            throw HttpException::validation(['current_password' => 'Current password is incorrect']);
        }
        self::assertPasswordPolicy($new, 'new_password');
        $this->db->prepare('UPDATE users SET password_hash = ? WHERE id = ?')
            ->execute([password_hash($new, PASSWORD_DEFAULT), $userId]);
        session_regenerate_id(true);
    }

    public static function assertPasswordPolicy(string $password, string $field = 'password'): void
    {
        if (mb_strlen($password) < self::MIN_PASSWORD_LENGTH) {
            throw HttpException::validation([$field => 'Password must be at least ' . self::MIN_PASSWORD_LENGTH . ' characters']);
        }
        if (strlen($password) > 1024) {
            throw HttpException::validation([$field => 'Password is too long']);
        }
    }

    /**
     * Якщо користувачів ще немає, створює першого адміністратора з ADMIN_USERNAME / ADMIN_PASSWORD.
     */
    public function ensureBootstrapAdmin(): void
    {
        if ((int) $this->db->query('SELECT COUNT(*) FROM users')->fetchColumn() > 0) {
            return;
        }
        $username = Env::get('ADMIN_USERNAME', 'admin');
        $password = Env::get('ADMIN_PASSWORD');
        if ($password === '') {
            throw new HttpException(503, 'No users exist yet: set ADMIN_PASSWORD in .env or create a user with bin/user.php');
        }
        if (mb_strlen($password) < self::MIN_PASSWORD_LENGTH) {
            throw new HttpException(503, 'ADMIN_PASSWORD in .env is shorter than ' . self::MIN_PASSWORD_LENGTH . ' characters');
        }
        $this->db->prepare('INSERT IGNORE INTO users (username, password_hash) VALUES (?, ?)')
            ->execute([$username, password_hash($password, PASSWORD_DEFAULT)]);
    }

    private function recentFailures(string $ip): int
    {
        $stmt = $this->db->prepare(
            'SELECT COUNT(*) FROM login_attempts
             WHERE ip = ? AND success = 0 AND attempted_at > (UTC_TIMESTAMP() - INTERVAL ' . self::FAIL_WINDOW_MINUTES . ' MINUTE)'
        );
        $stmt->execute([$ip]);
        return (int) $stmt->fetchColumn();
    }

    private function recordAttempt(string $ip, string $username, bool $success): void
    {
        $this->db->prepare('INSERT INTO login_attempts (ip, username, success) VALUES (?, ?, ?)')
            ->execute([$ip, mb_substr($username, 0, 50), $success ? 1 : 0]);
        if ($success) {
            // Успішний вхід скидає лічильник невдалих спроб для цієї IP
            $this->db->prepare('DELETE FROM login_attempts WHERE ip = ? AND success = 0')->execute([$ip]);
        }
        if (random_int(1, 50) === 1) {
            $this->db->exec('DELETE FROM login_attempts WHERE attempted_at < (UTC_TIMESTAMP() - INTERVAL 1 DAY)');
        }
    }

    private function destroySession(): void
    {
        $_SESSION = [];
        $params = session_get_cookie_params();
        setcookie(session_name(), '', [
            'expires'  => time() - 3600,
            'path'     => $params['path'],
            'secure'   => $params['secure'],
            'httponly' => true,
            'samesite' => 'Strict',
        ]);
        session_destroy();
    }
}

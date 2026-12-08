<?php

declare(strict_types=1);

namespace VulnBook\Parsers;

/**
 * Нормалізований результат будь-якого парсера.
 *
 * hosts:     list<array{ip: string, hostname: ?string, os: ?string, services: list<Service>}>
 *   Service: array{port: int, protocol: string, state: string, service_name: ?string, product: ?string,
 *                  version: ?string, extra_info: ?string, nse_scripts: list<array{id: string, output: string}>,
 *                  guessed?: bool}  guessed — назва сервісу лише вгадана за портом (не перезаписує відому)
 * webPaths:  list<array{host: string, url: string, status_code: ?int, content_length: ?int, words: ?int,
 *                  redirect_to: ?string, tool: string, template_or_info: ?string}>
 * findings:  list<array{host: string, ip: ?string, title: string, severity: string, cve: ?string, cvss: ?float,
 *                  location: ?string, description: ?string, payload_or_cmd: ?string, evidence: ?string,
 *                  source: string, fingerprint: string, port: ?int}>
 *
 * "host" у webPaths/findings — ім'я хоста або IP з URL; за ним імпорт розкладає дані по хостах.
 */
final class ParseResult
{
    /** @var list<array<string, mixed>> */
    public array $hosts = [];
    /** @var list<array<string, mixed>> */
    public array $webPaths = [];
    /** @var list<array<string, mixed>> */
    public array $findings = [];
    /** @var list<string> */
    public array $warnings = [];

    public function __construct(public readonly string $parser)
    {
    }

    public function isEmpty(): bool
    {
        return $this->hosts === [] && $this->webPaths === [] && $this->findings === [];
    }

    public function serviceCount(): int
    {
        return array_sum(array_map(static fn (array $h): int => count($h['services']), $this->hosts));
    }

    /** Обрізає рядок до довжини колонки; порожні рядки -> null. */
    public static function str(mixed $value, int $max = 255): ?string
    {
        if (is_int($value) || is_float($value)) {
            $value = (string) $value;
        }
        if (!is_string($value)) {
            return null;
        }
        $value = trim($value);
        if ($value === '') {
            return null;
        }
        if (!mb_check_encoding($value, 'UTF-8')) {
            $value = mb_convert_encoding($value, 'UTF-8', 'UTF-8');
        }
        return mb_substr($value, 0, $max);
    }

    public static function int(mixed $value, int $min = 0, int $max = PHP_INT_MAX): ?int
    {
        if (is_string($value) && preg_match('/^\s*\d+\s*$/', $value)) {
            $value = (int) $value;
        }
        if (is_float($value) && floor($value) === $value) {
            $value = (int) $value;
        }
        return is_int($value) && $value >= $min && $value <= $max ? $value : null;
    }

    /** Хост (ім'я або IP) з URL чи рядка "host:port". */
    public static function hostFromUrl(string $url): ?string
    {
        $parts = parse_url(str_contains($url, '://') ? $url : 'tcp://' . $url);
        $host = is_array($parts) ? ($parts['host'] ?? null) : null;
        return is_string($host) && $host !== '' ? strtolower(trim($host, '[]')) : null;
    }

    public static function portFromUrl(string $url): ?int
    {
        $parts = parse_url(str_contains($url, '://') ? $url : 'tcp://' . $url);
        if (!is_array($parts)) {
            return null;
        }
        if (isset($parts['port'])) {
            return (int) $parts['port'];
        }
        return match (strtolower($parts['scheme'] ?? '')) {
            'http'  => 80,
            'https' => 443,
            default => null,
        };
    }
}

<?php

declare(strict_types=1);

namespace VulnBook\Services;

use PDO;
use PDOStatement;
use Throwable;
use VulnBook\Parsers\ParseResult;

/**
 * Зберігає результат парсера в БД. Імпорт ідемпотентний:
 *  - services / web_paths: INSERT ... ON DUPLICATE KEY UPDATE, нові непорожні значення доповнюють старі
 *    (детальний скан -sV -sC доповнює швидкий -p-, а не дублює його);
 *  - findings: дедуплікація за (host_id, fingerprint), відредаговані вручну знахідки не перезаписуються.
 */
final class ImportService
{
    private ?PDOStatement $serviceStmt = null;
    private ?PDOStatement $webPathStmt = null;
    private ?PDOStatement $findingStmt = null;

    public function __construct(private readonly PDO $db)
    {
    }

    /**
     * Усі дані файлу — в один указаний хост.
     *
     * @return array<string, mixed> статистика
     */
    public function importIntoHost(int $hostId, ParseResult $result, string $filename): array
    {
        return $this->transaction(function () use ($hostId, $result, $filename): array {
            $stats = self::emptyStats();
            foreach ($result->hosts as $host) {
                $this->fillHostMeta($hostId, $host['ip'], $host['hostname'], $host['os'], $stats);
                $this->saveServices($hostId, $host['ip'], $host['services'], $stats);
            }
            if ($result->hosts === []) {
                // ffuf / nuclei: адресу хоста беремо з першого URL, якщо вона ще не заповнена
                $first = $result->webPaths[0]['host'] ?? $result->findings[0]['host'] ?? null;
                if ($first !== null) {
                    $this->fillHostMeta($hostId, $first, null, null, $stats);
                }
            }
            $this->saveWebPaths($hostId, $result->webPaths, $stats);
            $this->saveFindings($hostId, $result->findings, $stats);
            $this->logImport($hostId, $filename, $result->parser, $stats);

            return ['host_id' => $hostId] + $stats + ['warnings' => $result->warnings];
        });
    }

    /**
     * Розкладає дані по хостах: шукає існуючий хост за IP / ім'ям, інакше створює новий.
     *
     * @return array{hosts: list<array<string, mixed>>, totals: array<string, mixed>, warnings: list<string>}
     */
    public function importAuto(ParseResult $result, ?int $projectId, string $filename): array
    {
        return $this->transaction(function () use ($result, $projectId, $filename): array {
            /** @var array<string, array{ip: ?string, hostname: ?string, os: ?string, services: list<array>, web: list<array>, findings: list<array>}> $groups */
            $groups = [];
            foreach ($result->hosts as $host) {
                $key = strtolower($host['ip']);
                $groups[$key] ??= ['ip' => $host['ip'], 'hostname' => null, 'os' => null, 'services' => [], 'web' => [], 'findings' => []];
                $groups[$key]['hostname'] ??= $host['hostname'];
                $groups[$key]['os'] ??= $host['os'];
                array_push($groups[$key]['services'], ...$host['services']);
            }
            foreach ($result->webPaths as $path) {
                $key = strtolower($path['host']);
                $groups[$key] ??= self::groupFor($path['host'], null);
                $groups[$key]['web'][] = $path;
            }
            foreach ($result->findings as $finding) {
                $key = strtolower($finding['host']);
                $groups[$key] ??= self::groupFor($finding['host'], $finding['ip'] ?? null);
                $groups[$key]['findings'][] = $finding;
            }

            $hosts = [];
            $totals = self::emptyStats();
            foreach ($groups as $group) {
                [$hostId, $name, $created] = $this->resolveHost($group['ip'], $group['hostname'], $projectId);
                $stats = self::emptyStats();
                if ($group['ip'] !== null) {
                    $this->fillHostMeta($hostId, $group['ip'], $group['hostname'], $group['os'], $stats);
                }
                $this->saveServices($hostId, $group['ip'] ?? '', $group['services'], $stats);
                $this->saveWebPaths($hostId, $group['web'], $stats);
                $this->saveFindings($hostId, $group['findings'], $stats);
                $this->logImport($hostId, $filename, $result->parser, $stats);

                $hosts[] = ['host_id' => $hostId, 'name' => $name, 'created' => $created] + $stats;
                foreach (['services', 'web_paths', 'findings'] as $kind) {
                    foreach ($stats[$kind] as $k => $v) {
                        $totals[$kind][$k] += $v;
                    }
                }
            }
            $totals['hosts_created'] = count(array_filter($hosts, static fn (array $h): bool => $h['created']));
            $totals['hosts_matched'] = count($hosts) - $totals['hosts_created'];
            unset($totals['host_updated_fields']);

            return ['hosts' => $hosts, 'totals' => $totals, 'warnings' => $result->warnings];
        });
    }

    /** @param list<array<string, mixed>> $services */
    private function saveServices(int $hostId, string $ip, array $services, array &$stats): void
    {
        if ($services === []) {
            return;
        }
        // Нові непорожні значення доповнюють/оновлюють старі; стан порту завжди з останнього скану
        $this->serviceStmt ??= $this->db->prepare(
            'INSERT INTO services (host_id, ip, port, protocol, state, service_name, product, version, extra_info, nse_scripts)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) AS new
             ON DUPLICATE KEY UPDATE
                state        = new.state,
                service_name = IF(?, COALESCE(services.service_name, new.service_name),
                                     COALESCE(new.service_name, services.service_name)),
                product      = COALESCE(new.product, services.product),
                version      = COALESCE(new.version, services.version),
                extra_info   = COALESCE(new.extra_info, services.extra_info),
                nse_scripts  = COALESCE(new.nse_scripts, services.nse_scripts)'
        );
        foreach ($services as $s) {
            $this->serviceStmt->execute([
                $hostId,
                mb_substr($ip, 0, 45),
                $s['port'],
                $s['protocol'],
                $s['state'],
                $s['service_name'],
                $s['product'],
                $s['version'],
                $s['extra_info'],
                $s['nse_scripts'] === [] ? null : json_encode($s['nse_scripts'], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE),
                empty($s['guessed']) ? 0 : 1,
            ]);
            self::count($stats['services'], $this->serviceStmt->rowCount());
        }
    }

    /** @param list<array<string, mixed>> $paths */
    private function saveWebPaths(int $hostId, array $paths, array &$stats): void
    {
        if ($paths === []) {
            return;
        }
        $this->webPathStmt ??= $this->db->prepare(
            'INSERT INTO web_paths (host_id, url, status_code, content_length, words, redirect_to, tool, template_or_info)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?) AS new
             ON DUPLICATE KEY UPDATE
                status_code      = COALESCE(new.status_code, web_paths.status_code),
                content_length   = COALESCE(new.content_length, web_paths.content_length),
                words            = COALESCE(new.words, web_paths.words),
                redirect_to      = COALESCE(new.redirect_to, web_paths.redirect_to),
                template_or_info = COALESCE(new.template_or_info, web_paths.template_or_info)'
        );
        foreach ($paths as $p) {
            $this->webPathStmt->execute([
                $hostId, $p['url'], $p['status_code'], $p['content_length'], $p['words'],
                $p['redirect_to'], $p['tool'], $p['template_or_info'],
            ]);
            self::count($stats['web_paths'], $this->webPathStmt->rowCount());
        }
    }

    /** @param list<array<string, mixed>> $findings */
    private function saveFindings(int $hostId, array $findings, array &$stats): void
    {
        if ($findings === []) {
            return;
        }
        $this->findingStmt ??= $this->db->prepare(
            'INSERT INTO findings (host_id, service_id, title, severity, status, stage, cve, cvss, location,
                                   description, payload_or_cmd, evidence, source, fingerprint)
             VALUES (?, ?, ?, ?, \'suspected\', \'recon\', ?, ?, ?, ?, ?, ?, ?, ?)
             ON DUPLICATE KEY UPDATE id = id'
        );
        $serviceLookup = $this->db->prepare(
            "SELECT id FROM services WHERE host_id = ? AND port = ? AND protocol = 'tcp' ORDER BY id LIMIT 1"
        );
        foreach ($findings as $f) {
            $serviceId = null;
            if ($f['port'] !== null) {
                $serviceLookup->execute([$hostId, $f['port']]);
                $serviceId = $serviceLookup->fetchColumn() ?: null;
            }
            $this->findingStmt->execute([
                $hostId, $serviceId, $f['title'], $f['severity'], $f['cve'], $f['cvss'], $f['location'],
                $f['description'], $f['payload_or_cmd'], $f['evidence'], $f['source'], $f['fingerprint'],
            ]);
            if ($this->findingStmt->rowCount() === 1) {
                $stats['findings']['inserted']++;
            } else {
                $stats['findings']['existing']++;
            }
        }
    }

    /** Заповнює порожні address / hostname / os хоста даними зі скану (заповнене вручну не чіпає). */
    private function fillHostMeta(int $hostId, ?string $ip, ?string $hostname, ?string $os, array &$stats): void
    {
        $stmt = $this->db->prepare('SELECT address, hostname, os FROM hosts WHERE id = ?');
        $stmt->execute([$hostId]);
        $current = $stmt->fetch();
        if (!$current) {
            return;
        }
        $updates = [];
        foreach (['address' => $ip, 'hostname' => $hostname, 'os' => $os] as $column => $value) {
            if ($value !== null && $value !== '' && ($current[$column] === null || $current[$column] === '')) {
                $updates[$column] = $value;
            }
        }
        if ($updates === []) {
            return;
        }
        $set = implode(', ', array_map(static fn (string $c): string => "{$c} = ?", array_keys($updates)));
        $this->db->prepare("UPDATE hosts SET {$set} WHERE id = ?")->execute([...array_values($updates), $hostId]);
        $stats['host_updated_fields'] = array_values(array_unique([...$stats['host_updated_fields'], ...array_keys($updates)]));
    }

    /**
     * Знаходить хост за IP / іменем (спершу в межах проєкту) або створює новий.
     *
     * @return array{0: int, 1: string, 2: bool}
     */
    private function resolveHost(?string $ip, ?string $hostname, ?int $projectId): array
    {
        $keys = array_values(array_unique(array_filter([$ip, $hostname], static fn ($v): bool => $v !== null && $v !== '')));
        $in = implode(', ', array_fill(0, count($keys), '?'));
        $stmt = $this->db->prepare(
            "SELECT id, name FROM hosts
             WHERE address IN ({$in}) OR hostname IN ({$in}) OR name IN ({$in})
             ORDER BY (project_id <=> ?) DESC, id
             LIMIT 1"
        );
        $stmt->execute([...$keys, ...$keys, ...$keys, $projectId]);
        $row = $stmt->fetch();
        if ($row) {
            return [(int) $row['id'], (string) $row['name'], false];
        }

        $name = mb_substr($hostname ?? $ip ?? 'unknown', 0, 120);
        $exists = $this->db->prepare('SELECT 1 FROM hosts WHERE name = ?');
        $exists->execute([$name]);
        if ($exists->fetchColumn() !== false && $ip !== null) {
            $name = mb_substr("{$name} ({$ip})", 0, 120);
        }
        $this->db->prepare('INSERT INTO hosts (project_id, name, address, hostname) VALUES (?, ?, ?, ?)')
            ->execute([$projectId, $name, $ip, $hostname]);
        return [(int) $this->db->lastInsertId(), $name, true];
    }

    private function logImport(int $hostId, string $filename, string $parser, array $stats): void
    {
        $inserted = $stats['services']['inserted'] + $stats['web_paths']['inserted'] + $stats['findings']['inserted'];
        $updated = $stats['services']['updated'] + $stats['web_paths']['updated'];
        $this->db->prepare(
            'INSERT INTO scan_imports (host_id, filename, parser_type, items_imported, items_updated) VALUES (?, ?, ?, ?, ?)'
        )->execute([$hostId, mb_substr($filename, 0, 255), $parser, $inserted, $updated]);
    }

    /** rowCount для ON DUPLICATE KEY UPDATE: 1 — вставка, 2 — оновлення, 0 — без змін. */
    private static function count(array &$bucket, int $rowCount): void
    {
        match ($rowCount) {
            1       => $bucket['inserted']++,
            2       => $bucket['updated']++,
            default => $bucket['unchanged']++,
        };
    }

    private static function emptyStats(): array
    {
        return [
            'services'            => ['inserted' => 0, 'updated' => 0, 'unchanged' => 0],
            'web_paths'           => ['inserted' => 0, 'updated' => 0, 'unchanged' => 0],
            'findings'            => ['inserted' => 0, 'existing' => 0],
            'host_updated_fields' => [],
        ];
    }

    private static function groupFor(string $host, ?string $ip): array
    {
        $isIp = filter_var($host, FILTER_VALIDATE_IP) !== false;
        return [
            'ip'       => $isIp ? $host : $ip,
            'hostname' => $isIp ? null : $host,
            'os'       => null,
            'services' => [],
            'web'      => [],
            'findings' => [],
        ];
    }

    private function transaction(callable $work): array
    {
        $this->db->beginTransaction();
        try {
            $result = $work();
            $this->db->commit();
            return $result;
        } catch (Throwable $e) {
            $this->db->rollBack();
            throw $e;
        }
    }
}

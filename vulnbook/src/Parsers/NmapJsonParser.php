<?php

declare(strict_types=1);

namespace VulnBook\Parsers;

/**
 * JSON-звіти про порти. Підтримує:
 *  - nmap XML, перетворений у JSON (xmltodict / xmljson: "@addr"; xml2js: "$": {...}; nmap-formatter: "HostAddress", "PortID");
 *  - naabu -json (JSON Lines: {"ip", "host", "port", "protocol"});
 *  - masscan -oJ ([{"ip", "ports": [{"port", "proto", "status"}]}]);
 *  - rustscan -g (текст "10.0.0.1 -> [22,80]");
 *  - простий масив [{"ip": "...", "ports": [22, 80]}] або [{"ip": "...", "port": 22}].
 * Ключі нормалізуються: нижній регістр, без префіксів @ - _ $.
 */
final class NmapJsonParser implements ParserInterface
{
    /** @var array<string, array{ip: string, hostname: ?string, os: ?string, services: array<string, array<string, mixed>>}> */
    private array $hosts = [];

    public static function name(): string
    {
        return 'nmap_json';
    }

    public function parse(string $rawContent): ParseResult
    {
        $this->hosts = [];
        $result = new ParseResult(self::name());
        $raw = trim(preg_replace('/^\xEF\xBB\xBF/', '', $rawContent) ?? $rawContent);

        if ($this->looksLikeRustscanGreppable($raw)) {
            $this->parseGreppable($raw);
            $result->hosts = $this->finish();
            if ($result->hosts === []) {
                throw new ParseException('No ports found in rustscan output');
            }
            return $result;
        }

        $data = self::decode($raw);
        if ($data === null) {
            throw new ParseException('Not valid JSON or JSON Lines');
        }
        $data = self::normalize($data);

        if (is_array($data) && isset($data['nmaprun']) && is_array($data['nmaprun'])) {
            $data = $data['nmaprun'];
        }

        if (self::isAssoc($data) && isset($data['host'])) {
            foreach (self::listOf($data['host']) as $host) {
                if (is_array($host)) {
                    $this->addNmapHost($host);
                }
            }
        } else {
            foreach (self::listOf($data) as $record) {
                if (!is_array($record)) {
                    continue;
                }
                if (isset($record['address']) || isset($record['hostaddress'])) {
                    $this->addNmapHost($record);
                } else {
                    $this->addFlatRecord($record, $result);
                }
            }
        }

        $result->hosts = $this->finish();
        if ($result->hosts === []) {
            throw new ParseException('No hosts or ports recognised in the JSON report (supported: nmap XML-as-JSON, nmap-formatter, naabu, masscan, rustscan)');
        }
        return $result;
    }

    /** Розбирає JSON, JSON Lines або JSON masscan із «висячою» комою. */
    public static function decode(string $raw): mixed
    {
        if ($raw === '') {
            return null;
        }
        $data = json_decode($raw, true, 512, JSON_BIGINT_AS_STRING);
        if (json_last_error() === JSON_ERROR_NONE) {
            return $data;
        }
        // masscan іноді пише ",\n]" наприкінці
        $fixed = preg_replace('/,\s*\]\s*$/', ']', $raw);
        if ($fixed !== null && $fixed !== $raw) {
            $data = json_decode($fixed, true, 512, JSON_BIGINT_AS_STRING);
            if (json_last_error() === JSON_ERROR_NONE) {
                return $data;
            }
        }
        // JSON Lines
        $rows = [];
        foreach (preg_split('/\R/', $raw) ?: [] as $line) {
            $line = trim($line);
            if ($line === '' || $line === '[' || $line === ']') {
                continue;
            }
            $row = json_decode(rtrim($line, ','), true, 512, JSON_BIGINT_AS_STRING);
            if (!is_array($row)) {
                return null;
            }
            $rows[] = $row;
        }
        return $rows === [] ? null : $rows;
    }

    /** Рекурсивно: ключі в нижній регістр без префіксів, атрибути xml2js ("$") зливаються з вузлом. */
    public static function normalize(mixed $node): mixed
    {
        if (!is_array($node)) {
            return $node;
        }
        if (isset($node['$']) && is_array($node['$'])) {
            $attrs = $node['$'];
            unset($node['$']);
            $node = $attrs + $node;
        }
        $out = [];
        foreach ($node as $key => $value) {
            if (is_string($key)) {
                $key = strtolower(ltrim($key, '@-_$#'));
            }
            $out[$key] = self::normalize($value);
        }
        return $out;
    }

    private function addNmapHost(array $host): void
    {
        $status = self::scalar($host['status'] ?? null, 'state');
        $ip = null;
        foreach (self::listOf($host['address'] ?? $host['hostaddress'] ?? null) as $address) {
            $type = is_array($address) ? self::scalar($address, 'addrtype', 'addresstype', 'type') : null;
            $addr = is_array($address) ? self::scalar($address, 'addr', 'address') : self::scalar($address);
            if ($addr !== null && ($type === null || in_array($type, ['ipv4', 'ipv6'], true))) {
                $ip = $addr;
                break;
            }
        }
        if ($ip === null) {
            return;
        }

        $hostname = null;
        $hostnames = $host['hostnames'] ?? null;
        $hostnames = is_array($hostnames) && array_key_exists('hostname', $hostnames) ? $hostnames['hostname'] : $hostnames;
        foreach (self::listOf($hostnames) as $hn) {
            $name = is_array($hn) ? self::scalar($hn, 'name') : self::scalar($hn);
            if ($name !== null && ($hostname === null || (is_array($hn) && self::scalar($hn, 'type') === 'user'))) {
                $hostname = $name;
            }
        }

        $os = null;
        $best = -1;
        $osNode = $host['os'] ?? null;
        foreach (self::listOf(is_array($osNode) ? ($osNode['osmatch'] ?? null) : null) as $match) {
            $accuracy = (int) (self::scalar($match, 'accuracy') ?? 0);
            if ($accuracy > $best && ($name = self::scalar($match, 'name')) !== null) {
                $best = $accuracy;
                $os = $name;
            }
        }

        $entry = &$this->host($ip, $hostname);
        $entry['os'] ??= ParseResult::str($os, 100);

        $ports = $host['ports'] ?? $host['port'] ?? null;
        if (is_array($ports) && self::isAssoc($ports) && array_key_exists('port', $ports)) {
            $ports = $ports['port'];
        }
        $count = 0;
        foreach (self::listOf($ports) as $port) {
            if (!is_array($port)) {
                continue;
            }
            $number = ParseResult::int(self::scalar($port, 'portid', 'port'), 0, 65535);
            if ($number === null) {
                continue;
            }
            $service = is_array($port['service'] ?? null) ? $port['service'] : [];
            $name = ParseResult::str(self::scalar($service, 'name'), 100);
            if ($name !== null && self::scalar($service, 'tunnel') === 'ssl' && !str_starts_with($name, 'ssl/')) {
                $name = 'ssl/' . $name;
            }
            $state = $port['state'] ?? null;
            $this->addService($entry, [
                'port'         => $number,
                'protocol'     => self::protocol(self::scalar($port, 'protocol', 'proto')),
                'state'        => ParseResult::str(is_array($state) ? self::scalar($state, 'state') : self::scalar($state), 20) ?? 'unknown',
                'service_name' => $name,
                'product'      => ParseResult::str(self::scalar($service, 'product')),
                'version'      => ParseResult::str(self::scalar($service, 'version')),
                'extra_info'   => ParseResult::str(self::scalar($service, 'extrainfo'), 1000),
                'nse_scripts'  => $this->scripts($port['script'] ?? null),
                'guessed'      => self::scalar($service, 'method') === 'table',
            ]);
            $count++;
        }

        $hostScripts = $host['hostscript'] ?? null;
        $scripts = $this->scripts(is_array($hostScripts) && array_key_exists('script', $hostScripts) ? $hostScripts['script'] : $hostScripts);
        if ($scripts !== []) {
            $this->addService($entry, [
                'port' => 0, 'protocol' => 'host', 'state' => 'info', 'service_name' => 'host-scripts',
                'product' => null, 'version' => null, 'extra_info' => null, 'nse_scripts' => $scripts,
            ]);
            $count++;
        }

        if ($count === 0 && $status !== null && $status !== 'up') {
            unset($this->hosts[$ip]);
        }
        unset($entry);
    }

    /** naabu / masscan / простий масив. */
    private function addFlatRecord(array $record, ParseResult $result): void
    {
        $ip = self::scalar($record, 'ip', 'addr', 'ip_address');
        $hostname = self::scalar($record, 'host', 'hostname');
        $ip ??= $hostname;
        if ($ip === null) {
            return;
        }
        if ($hostname === $ip) {
            $hostname = null;
        }
        $entry = &$this->host($ip, $hostname);

        $ports = [];
        if (isset($record['ports'])) {
            $ports = self::listOf($record['ports']);
        } elseif (isset($record['port'])) {
            $ports = [$record];
        }
        foreach ($ports as $port) {
            if (is_array($port)) {
                // naabu (старі версії): "port": {"Port": 80, "Protocol": 0, "TLS": false}
                $inner = is_array($port['port'] ?? null) ? $port['port'] : $port;
                $number = ParseResult::int(self::scalar($inner, 'port', 'portid'), 0, 65535);
                $service = is_array($inner['service'] ?? null) ? $inner['service'] : [];
                $name = ParseResult::str(self::scalar($service, 'name') ?? self::scalar($inner, 'service'), 100);
                if (($inner['tls'] ?? false) === true && $name === null) {
                    $name = 'ssl';
                }
                $svc = [
                    'port'         => $number,
                    'protocol'     => self::protocol(self::scalar($inner, 'protocol', 'proto') ?? self::scalar($port, 'protocol', 'proto')),
                    'state'        => ParseResult::str(self::scalar($inner, 'state', 'status'), 20) ?? 'open',
                    'service_name' => $name,
                    'product'      => ParseResult::str(self::scalar($service, 'product')),
                    'version'      => ParseResult::str(self::scalar($service, 'version')),
                    'extra_info'   => ParseResult::str(self::scalar($service, 'banner'), 1000),
                    'nse_scripts'  => [],
                ];
            } else {
                $svc = [
                    'port' => ParseResult::int($port, 0, 65535), 'protocol' => 'tcp', 'state' => 'open',
                    'service_name' => null, 'product' => null, 'version' => null, 'extra_info' => null, 'nse_scripts' => [],
                ];
            }
            if ($svc['port'] === null) {
                continue;
            }
            $this->addService($entry, $svc);
        }
        unset($entry);
    }

    private function looksLikeRustscanGreppable(string $raw): bool
    {
        return $raw !== '' && $raw[0] !== '{' && $raw[0] !== '['
            && preg_match('/^\S+\s*->\s*\[[\d,\s]*\]\s*$/m', $raw) === 1;
    }

    private function parseGreppable(string $raw): void
    {
        preg_match_all('/^(\S+)\s*->\s*\[([\d,\s]*)\]\s*$/m', $raw, $matches, PREG_SET_ORDER);
        foreach ($matches as [, $ip, $list]) {
            $entry = &$this->host($ip, null);
            foreach (preg_split('/\s*,\s*/', trim($list), -1, PREG_SPLIT_NO_EMPTY) ?: [] as $port) {
                $number = ParseResult::int($port, 0, 65535);
                if ($number !== null) {
                    $this->addService($entry, [
                        'port' => $number, 'protocol' => 'tcp', 'state' => 'open', 'service_name' => null,
                        'product' => null, 'version' => null, 'extra_info' => null, 'nse_scripts' => [],
                    ]);
                }
            }
            unset($entry);
        }
    }

    /** @return array<string, mixed> посилання на запис хоста */
    private function &host(string $ip, ?string $hostname): array
    {
        $ip = trim($ip);
        if (!isset($this->hosts[$ip])) {
            $this->hosts[$ip] = ['ip' => mb_substr($ip, 0, 45), 'hostname' => null, 'os' => null, 'services' => []];
        }
        if ($hostname !== null) {
            $this->hosts[$ip]['hostname'] ??= ParseResult::str($hostname);
        }
        return $this->hosts[$ip];
    }

    private function addService(array &$host, array $service): void
    {
        $key = $service['port'] . '/' . $service['protocol'];
        if (isset($host['services'][$key])) {
            // Злиття: непорожні значення з новішого запису доповнюють існуючі
            foreach ($service as $field => $value) {
                if ($value !== null && $value !== []) {
                    $host['services'][$key][$field] = $value;
                }
            }
            return;
        }
        $host['services'][$key] = $service;
    }

    /** @return list<array<string, mixed>> */
    private function finish(): array
    {
        $out = [];
        foreach ($this->hosts as $host) {
            $host['services'] = array_values($host['services']);
            $out[] = $host;
        }
        return $out;
    }

    /** @return list<array{id: string, output: string}> */
    private function scripts(mixed $scripts): array
    {
        $out = [];
        foreach (self::listOf($scripts) as $script) {
            if (!is_array($script) || ($id = self::scalar($script, 'id')) === null) {
                continue;
            }
            $out[] = ['id' => $id, 'output' => trim((string) (self::scalar($script, 'output') ?? ''))];
        }
        return $out;
    }

    private static function protocol(?string $value): string
    {
        return match ($value) {
            null, '', '0' => 'tcp',
            '1'           => 'udp',
            default       => mb_substr(strtolower($value), 0, 10),
        };
    }

    /** Перше скалярне значення з вузла за списком ключів (або сам скаляр, якщо ключів немає). */
    private static function scalar(mixed $node, string ...$keys): ?string
    {
        if ($keys === []) {
            if (is_array($node)) {
                $node = $node['text'] ?? $node['value'] ?? null;
            }
            if (is_bool($node)) {
                return null;
            }
            return is_scalar($node) && (string) $node !== '' ? (string) $node : null;
        }
        if (!is_array($node)) {
            return null;
        }
        foreach ($keys as $key) {
            if (array_key_exists($key, $node) && ($value = self::scalar($node[$key])) !== null) {
                return $value;
            }
        }
        return null;
    }

    /** Один об'єкт або список -> список. */
    private static function listOf(mixed $value): array
    {
        if ($value === null) {
            return [];
        }
        if (is_array($value) && array_is_list($value)) {
            return $value;
        }
        return [$value];
    }

    private static function isAssoc(mixed $value): bool
    {
        return is_array($value) && !array_is_list($value);
    }
}

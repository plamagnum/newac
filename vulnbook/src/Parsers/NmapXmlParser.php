<?php

declare(strict_types=1);

namespace VulnBook\Parsers;

use DOMDocument;
use SimpleXMLElement;
use XMLReader;

/**
 * nmap -oX. Читає файл потоково (XMLReader) по одному <host>, тому:
 *  - великі звіти не розгортаються в пам'яті цілком;
 *  - якщо скан перервано (Ctrl+C) і файл обірвано, усі завершені <host> все одно імпортуються.
 */
final class NmapXmlParser implements ParserInterface
{
    public static function name(): string
    {
        return 'nmap_xml';
    }

    public function parse(string $rawContent): ParseResult
    {
        $result = new ParseResult(self::name());
        if (!str_contains($rawContent, '<nmaprun')) {
            throw new ParseException('Not an nmap XML report: <nmaprun> element not found');
        }

        $previous = libxml_use_internal_errors(true);
        libxml_clear_errors();
        $reader = new XMLReader();
        try {
            // Без LIBXML_NOENT / LIBXML_DTDLOAD: зовнішні сутності не підставляються (захист від XXE)
            if (!$reader->XML($rawContent, 'UTF-8', LIBXML_NONET | LIBXML_COMPACT | LIBXML_PARSEHUGE)) {
                throw new ParseException('Cannot read XML');
            }
            $sawRoot = false;
            $onHost = false;
            while (@$reader->read()) {
                if ($reader->nodeType !== XMLReader::ELEMENT) {
                    continue;
                }
                if ($reader->name === 'nmaprun') {
                    $sawRoot = true;
                } elseif ($reader->name === 'host' && $reader->depth === 1) {
                    $onHost = true;
                    break;
                }
            }
            // Далі йдемо лише по сусідніх <host> (taskbegin/hosthint тощо пропускаються)
            while ($onHost) {
                $node = @$reader->expand();
                if ($node === false) {
                    break;
                }
                $doc = new DOMDocument();
                $doc->appendChild($doc->importNode($node, true));
                $xml = simplexml_import_dom($doc);
                if ($xml instanceof SimpleXMLElement && ($host = $this->parseHost($xml)) !== null) {
                    $result->hosts[] = $host;
                }
                $onHost = @$reader->next('host');
            }

            $errors = libxml_get_errors();
            if (!$sawRoot && $errors !== []) {
                throw new ParseException(sprintf('Invalid XML (line %d: %s)', $errors[0]->line, trim($errors[0]->message)));
            }
            if (!$sawRoot) {
                throw new ParseException('Not an nmap XML report: <nmaprun> element not found');
            }
            if ($errors !== []) {
                $first = $errors[0];
                $message = sprintf('XML is damaged or truncated (line %d: %s)', $first->line, trim($first->message));
                if ($result->hosts === []) {
                    throw new ParseException($message . '; no complete <host> elements found');
                }
                $result->warnings[] = $message . '; imported ' . count($result->hosts) . ' complete host(s)';
            }
        } finally {
            $reader->close();
            libxml_clear_errors();
            libxml_use_internal_errors($previous);
        }

        if ($result->hosts === []) {
            throw new ParseException('The nmap report contains no hosts that are up');
        }
        return $result;
    }

    /** @return array<string, mixed>|null */
    private function parseHost(SimpleXMLElement $host): ?array
    {
        $state = (string) ($host->status['state'] ?? 'up');

        $ip = null;
        foreach ($host->address as $address) {
            $type = (string) $address['addrtype'];
            if ($type === 'ipv4' || $type === 'ipv6') {
                $ip = (string) $address['addr'];
                break;
            }
        }
        if ($ip === null) {
            return null;
        }

        $hostname = null;
        foreach ($host->hostnames->hostname ?? [] as $hn) {
            $name = (string) $hn['name'];
            if ($name === '') {
                continue;
            }
            if ((string) $hn['type'] === 'user' || $hostname === null) {
                $hostname = $name;
            }
        }

        $os = null;
        $bestAccuracy = -1;
        foreach ($host->os->osmatch ?? [] as $match) {
            $accuracy = (int) $match['accuracy'];
            if ($accuracy > $bestAccuracy) {
                $bestAccuracy = $accuracy;
                $os = (string) $match['name'];
            }
        }

        $services = [];
        $osFromService = null;
        foreach ($host->ports->port ?? [] as $port) {
            $svc = isset($port->service) ? $port->service : null;
            $name = self::attr($svc, 'name', 100);
            if ($name !== null && self::attr($svc, 'tunnel') === 'ssl' && !str_starts_with($name, 'ssl/')) {
                $name = 'ssl/' . $name;
            }
            $osFromService ??= self::attr($svc, 'ostype', 100);

            $extra = array_filter([
                self::attr($svc, 'extrainfo', 1000),
                ($v = self::attr($svc, 'hostname')) !== null ? 'Host: ' . $v : null,
                ($v = self::attr($svc, 'ostype')) !== null ? 'OS: ' . $v : null,
            ]);

            $services[] = [
                'port'         => (int) $port['portid'],
                'protocol'     => self::attr($port, 'protocol', 10) ?? 'tcp',
                'state'        => self::attr(isset($port->state) ? $port->state : null, 'state', 20) ?? 'unknown',
                'service_name' => $name,
                'product'      => self::attr($svc, 'product'),
                'version'      => self::attr($svc, 'version'),
                'extra_info'   => $extra === [] ? null : implode('; ', $extra),
                'nse_scripts'  => $this->scripts($port->script),
                // method="table": назву вгадано за номером порту, без -sV
                'guessed'      => self::attr($svc, 'method') === 'table',
            ];
        }

        // Скрипти рівня хоста (smb-os-discovery, smb2-security-mode...) — окремий псевдосервіс port 0
        $hostScripts = $this->scripts($host->hostscript->script ?? null);
        if ($hostScripts !== []) {
            $services[] = [
                'port'         => 0,
                'protocol'     => 'host',
                'state'        => 'info',
                'service_name' => 'host-scripts',
                'product'      => null,
                'version'      => null,
                'extra_info'   => null,
                'nse_scripts'  => $hostScripts,
            ];
        }

        if ($state !== 'up' && $services === []) {
            return null;
        }

        return [
            'ip'       => $ip,
            'hostname' => ParseResult::str($hostname),
            'os'       => ParseResult::str($os ?? $osFromService, 100),
            'services' => $services,
        ];
    }

    private static function attr(?SimpleXMLElement $el, string $name, int $max = 255): ?string
    {
        if ($el === null || !isset($el[$name])) {
            return null;
        }
        return ParseResult::str((string) $el[$name], $max);
    }

    /** @return list<array{id: string, output: string}> */
    private function scripts(?SimpleXMLElement $scripts): array
    {
        $out = [];
        foreach ($scripts ?? [] as $script) {
            $id = (string) $script['id'];
            if ($id === '') {
                continue;
            }
            $out[] = ['id' => $id, 'output' => trim((string) $script['output'])];
        }
        return $out;
    }
}

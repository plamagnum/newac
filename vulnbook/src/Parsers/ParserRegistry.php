<?php

declare(strict_types=1);

namespace VulnBook\Parsers;

final class ParserRegistry
{
    /** @var array<string, class-string<ParserInterface>> */
    private const PARSERS = [
        'nmap_xml'  => NmapXmlParser::class,
        'nmap_json' => NmapJsonParser::class,
        'ffuf'      => FfufJsonParser::class,
        'nuclei'    => NucleiJsonlParser::class,
    ];

    /** @return list<string> */
    public static function names(): array
    {
        return array_keys(self::PARSERS);
    }

    public static function create(string $name): ParserInterface
    {
        $class = self::PARSERS[$name] ?? null;
        if ($class === null) {
            throw new ParseException('Unknown parser: ' . $name);
        }
        return new $class();
    }

    /**
     * Визначає формат за вмістом (ім'я файлу лише як підказка).
     *
     * @throws ParseException
     */
    public static function detect(string $raw, string $filename = ''): string
    {
        $head = ltrim(substr($raw, 0, 4096), "\xEF\xBB\xBF \t\r\n");
        if ($head === '') {
            throw new ParseException('File is empty');
        }

        if ($head[0] === '<') {
            if (str_contains($head, '<nmaprun') || str_contains($head, 'nmap.xsl') || str_contains($head, '<!DOCTYPE nmaprun')) {
                return 'nmap_xml';
            }
            throw new ParseException('Unsupported XML format (only nmap -oX is supported)');
        }

        // rustscan -g: "10.0.0.1 -> [22,80]"
        if (preg_match('/^\S+\s*->\s*\[[\d,\s]*\]\s*$/m', $head) === 1) {
            return 'nmap_json';
        }

        if ($head[0] === '{' || $head[0] === '[') {
            $first = self::firstRecord($raw);
            if ($first !== null) {
                $keys = array_map(static fn ($k): string => strtolower(ltrim((string) $k, '@-_$')), array_keys($first));
                $has = static fn (string ...$names): bool => array_intersect($names, $keys) !== [];

                if ($has('template-id', 'templateid') && $has('matched-at', 'host')) {
                    return 'nuclei';
                }
                if ($has('results') && $has('commandline', 'config', 'time')) {
                    return 'ffuf';
                }
                if ($has('url') && $has('status') && $has('input', 'length', 'words')) {
                    return 'ffuf';
                }
                if ($has('nmaprun', 'host', 'hostaddress', 'address', 'ip', 'ports', 'port')) {
                    return 'nmap_json';
                }
            }
        }

        $ext = strtolower(pathinfo($filename, PATHINFO_EXTENSION));
        $hint = match ($ext) {
            'xml'   => ' (.xml: only nmap -oX is supported)',
            'jsonl' => ' (.jsonl: expected nuclei -jsonl or naabu -json)',
            default => '',
        };
        throw new ParseException('Cannot detect report format' . $hint . '; choose the parser explicitly');
    }

    /** Перший об'єкт файлу: сам об'єкт, перший елемент масиву або перший рядок JSON Lines. */
    private static function firstRecord(string $raw): ?array
    {
        $raw = trim($raw);
        $data = json_decode($raw, true, 512, JSON_BIGINT_AS_STRING);
        if ($data === null) {
            $line = strtok($raw, "\r\n");
            $data = $line === false ? null : json_decode(rtrim(trim($line), ','), true, 512, JSON_BIGINT_AS_STRING);
            if ($data === null && $raw[0] === '[') {
                // masscan: "[" на першому рядку, далі об'єкти
                $data = NmapJsonParser::decode($raw);
            }
        }
        if (!is_array($data)) {
            return null;
        }
        if (array_is_list($data)) {
            $data = $data[0] ?? null;
        }
        return is_array($data) ? $data : null;
    }
}

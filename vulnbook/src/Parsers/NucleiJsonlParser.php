<?php

declare(strict_types=1);

namespace VulnBook\Parsers;

/**
 * nuclei -jsonl (по одному JSON-об'єкту в рядку) та nuclei -je (JSON-масив).
 * Кожна знахідка стає веб-шляхом (tool = nuclei); знахідки medium / high / critical
 * додатково стають записами у findings (з дедуплікацією за fingerprint).
 */
final class NucleiJsonlParser implements ParserInterface
{
    public const FINDING_SEVERITIES = ['medium', 'high', 'critical'];

    private const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'];

    public static function name(): string
    {
        return 'nuclei';
    }

    public function parse(string $rawContent): ParseResult
    {
        $result = new ParseResult(self::name());
        $raw = trim($rawContent);

        $rows = [];
        $badLines = 0;
        $whole = $raw !== '' && $raw[0] === '[' ? json_decode($raw, true, 512, JSON_BIGINT_AS_STRING) : null;
        if (is_array($whole) && array_is_list($whole)) {
            $rows = $whole;
        } else {
            foreach (preg_split('/\R/', $raw) ?: [] as $line) {
                $line = trim($line);
                if ($line === '') {
                    continue;
                }
                $row = json_decode($line, true, 512, JSON_BIGINT_AS_STRING);
                if (is_array($row)) {
                    $rows[] = $row;
                } else {
                    $badLines++;
                }
            }
        }

        $seenPaths = [];
        foreach ($rows as $row) {
            if (!is_array($row)) {
                continue;
            }
            $templateId = ParseResult::str($row['template-id'] ?? $row['templateID'] ?? null, 200);
            $matchedAt = ParseResult::str($row['matched-at'] ?? $row['matched'] ?? $row['host'] ?? null, 1024);
            if ($templateId === null || $matchedAt === null) {
                $badLines++;
                continue;
            }
            $info = is_array($row['info'] ?? null) ? $row['info'] : [];
            $name = ParseResult::str($info['name'] ?? null, 200) ?? $templateId;
            $severity = strtolower((string) ($info['severity'] ?? 'info'));
            if (!in_array($severity, self::SEVERITIES, true)) {
                $severity = 'info';
            }
            $matcher = ParseResult::str($row['matcher-name'] ?? $row['matcher_name'] ?? null, 100);
            $host = ParseResult::hostFromUrl($matchedAt)
                ?? ParseResult::hostFromUrl((string) ($row['host'] ?? ''))
                ?? ParseResult::str($row['ip'] ?? null, 45);
            if ($host === null) {
                $badLines++;
                continue;
            }

            $label = sprintf('[%s] %s: %s%s', $severity, $templateId, $name, $matcher !== null ? " ({$matcher})" : '');
            $pathKey = $templateId . '|' . $matcher . '|' . $matchedAt;
            if (!isset($seenPaths[$pathKey])) {
                $seenPaths[$pathKey] = true;
                $result->webPaths[] = [
                    'host'             => $host,
                    'url'              => $matchedAt,
                    'status_code'      => null,
                    'content_length'   => null,
                    'words'            => null,
                    'redirect_to'      => null,
                    'tool'             => 'nuclei',
                    'template_or_info' => $label,
                ];
            }

            if (!in_array($severity, self::FINDING_SEVERITIES, true)) {
                continue;
            }

            $classification = is_array($info['classification'] ?? null) ? $info['classification'] : [];
            $cves = $classification['cve-id'] ?? null;
            $cve = is_array($cves) ? ($cves[0] ?? null) : $cves;
            $cvss = $classification['cvss-score'] ?? null;

            $extracted = $row['extracted-results'] ?? null;
            $evidence = array_filter([
                is_array($extracted) && $extracted !== [] ? "Extracted:\n" . implode("\n", array_map('strval', array_filter($extracted, 'is_scalar'))) : null,
                is_string($row['request'] ?? null) ? "Request:\n" . mb_substr($row['request'], 0, 20000) : null,
            ]);

            $references = $info['reference'] ?? null;
            $references = is_array($references) ? array_filter($references, 'is_string') : (is_string($references) ? [$references] : []);
            $description = trim(implode("\n\n", array_filter([
                ParseResult::str($info['description'] ?? null, 20000),
                $references !== [] ? "References:\n" . implode("\n", $references) : null,
            ])));

            $result->findings[] = [
                'host'           => $host,
                'ip'             => ParseResult::str($row['ip'] ?? null, 45),
                'title'          => mb_substr($name . ($matcher !== null ? " ({$matcher})" : ''), 0, 255),
                'severity'       => $severity,
                'cve'            => is_string($cve) ? ParseResult::str(strtoupper($cve), 32) : null,
                'cvss'           => is_numeric($cvss) ? max(0.0, min(10.0, round((float) $cvss, 1))) : null,
                'location'       => $matchedAt,
                'description'    => $description === '' ? null : $description,
                'payload_or_cmd' => ParseResult::str($row['curl-command'] ?? null, 20000),
                'evidence'       => $evidence === [] ? null : implode("\n\n", $evidence),
                'source'         => 'nuclei',
                'fingerprint'    => sha1('nuclei|' . $templateId . '|' . $matcher . '|' . $matchedAt),
                'port'           => ParseResult::portFromUrl($matchedAt),
            ];
        }

        if ($badLines > 0) {
            $result->warnings[] = "{$badLines} line(s) skipped: not valid nuclei JSON results";
        }
        if ($result->webPaths === []) {
            throw new ParseException('No nuclei results found (expected JSON Lines with "template-id" and "matched-at")');
        }
        return $result;
    }
}

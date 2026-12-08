<?php

declare(strict_types=1);

namespace VulnBook\Parsers;

/**
 * ffuf -of json (об'єкт із масивом "results") та ffuf -json (JSON Lines по одному результату).
 */
final class FfufJsonParser implements ParserInterface
{
    public static function name(): string
    {
        return 'ffuf';
    }

    public function parse(string $rawContent): ParseResult
    {
        $result = new ParseResult(self::name());
        $data = NmapJsonParser::decode(trim($rawContent));
        if (!is_array($data)) {
            throw new ParseException('Not valid JSON or JSON Lines');
        }

        if (isset($data['results']) && is_array($data['results'])) {
            $rows = $data['results'];
        } elseif (array_is_list($data)) {
            $rows = $data;
        } else {
            throw new ParseException('Not an ffuf report: "results" array not found');
        }

        $seen = [];
        foreach ($rows as $row) {
            if (!is_array($row) || !is_string($row['url'] ?? null)) {
                continue;
            }
            $url = ParseResult::str($row['url'], 1024);
            $host = $url !== null ? ParseResult::hostFromUrl($url) : null;
            if ($url === null || $host === null || isset($seen[$url])) {
                continue;
            }
            $seen[$url] = true;

            $info = [];
            $input = $row['input'] ?? null;
            if (is_array($input)) {
                foreach ($input as $keyword => $value) {
                    // FFUFHASH — службове поле ffuf, не цікаве
                    if (is_string($keyword) && $keyword !== 'FFUFHASH' && is_scalar($value)) {
                        $info[] = $keyword . '=' . $value;
                    }
                }
            }
            if (is_string($row['content-type'] ?? null) && $row['content-type'] !== '') {
                $info[] = 'content-type: ' . $row['content-type'];
            }
            if (isset($row['lines']) && is_int($row['lines'])) {
                $info[] = 'lines: ' . $row['lines'];
            }

            $result->webPaths[] = [
                'host'             => $host,
                'url'              => $url,
                'status_code'      => ParseResult::int($row['status'] ?? null, 0, 999),
                'content_length'   => ParseResult::int($row['length'] ?? null, 0, 4294967295),
                'words'            => ParseResult::int($row['words'] ?? null, 0, 4294967295),
                'redirect_to'      => ParseResult::str($row['redirectlocation'] ?? null, 1024),
                'tool'             => 'ffuf',
                'template_or_info' => $info === [] ? null : implode('; ', $info),
            ];
        }

        if ($result->webPaths === []) {
            if ($rows === [] && isset($data['results'])) {
                throw new ParseException('ffuf report has no results');
            }
            throw new ParseException('No ffuf results with a "url" field found');
        }
        return $result;
    }
}

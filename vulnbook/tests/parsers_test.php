<?php

declare(strict_types=1);

/*
 * Тести парсерів без БД:  php tests/parsers_test.php
 * (у контейнері: docker compose exec php php tests/parsers_test.php)
 */

use VulnBook\Parsers\ParseException;
use VulnBook\Parsers\ParserRegistry;
use VulnBook\Parsers\ParseResult;

require dirname(__DIR__) . '/src/autoload.php';

$passed = 0;
$failed = 0;

function check(string $name, bool $ok, string $detail = ''): void
{
    global $passed, $failed;
    if ($ok) {
        $passed++;
        echo "ok   {$name}\n";
    } else {
        $failed++;
        echo "FAIL {$name}" . ($detail !== '' ? ": {$detail}" : '') . "\n";
    }
}

function fixture(string $name): string
{
    return (string) file_get_contents(__DIR__ . '/fixtures/' . $name);
}

function parse(string $file, ?string $parser = null): ParseResult
{
    $raw = fixture($file);
    return ParserRegistry::create($parser ?? ParserRegistry::detect($raw, $file))->parse($raw);
}

/** @return array<string, array<string, mixed>> "port/proto" => service */
function servicesOf(array $host): array
{
    $out = [];
    foreach ($host['services'] as $s) {
        $out[$s['port'] . '/' . $s['protocol']] = $s;
    }
    return $out;
}

function expectParseError(string $name, callable $fn, string $needle): void
{
    try {
        $fn();
        check($name, false, 'no exception');
    } catch (ParseException $e) {
        check($name, str_contains($e->getMessage(), $needle), $e->getMessage());
    }
}

echo "== Автовизначення формату\n";
$expected = [
    'nmap_quick.xml' => 'nmap_xml', 'nmap_detailed.xml' => 'nmap_xml', 'nmap_truncated.xml' => 'nmap_xml',
    'nmap_xmltodict.json' => 'nmap_json', 'nmap_formatter.json' => 'nmap_json', 'naabu.jsonl' => 'nmap_json',
    'masscan.json' => 'nmap_json', 'rustscan.txt' => 'nmap_json', 'ffuf.json' => 'ffuf', 'nuclei.jsonl' => 'nuclei',
];
foreach ($expected as $file => $parser) {
    $got = ParserRegistry::detect(fixture($file), $file);
    check("detect {$file}", $got === $parser, "got {$got}");
}
expectParseError('detect: порожній файл', fn () => ParserRegistry::detect("  \n"), 'empty');
expectParseError('detect: чужий XML', fn () => ParserRegistry::detect('<html><body/></html>', 'a.xml'), 'Unsupported XML');
expectParseError('detect: невідомий JSON', fn () => ParserRegistry::detect('{"foo": 1}', 'x.json'), 'Cannot detect');

echo "== nmap XML\n";
$r = parse('nmap_quick.xml');
check('quick: 2 хости', count($r->hosts) === 2);
check('quick: hosthint не рахується як хост', count(array_unique(array_column($r->hosts, 'ip'))) === 2);
$h1 = servicesOf($r->hosts[0]);
check('quick: 3 порти на 10.10.10.5', array_keys($h1) === ['22/tcp', '80/tcp', '445/tcp']);
check('quick: PTR hostname + mac ігнорується', $r->hosts[1]['ip'] === '10.10.10.6' && $r->hosts[1]['hostname'] === 'dc01.corp.local');

$r = parse('nmap_detailed.xml');
$h = $r->hosts[0];
$s = servicesOf($h);
check('detailed: hostname type=user', $h['hostname'] === 'web01.htb');
check('detailed: ОС з найвищою accuracy', $h['os'] === 'Linux 5.0 - 5.5', (string) $h['os']);
check('detailed: product/version', $s['22/tcp']['product'] === 'OpenSSH' && $s['22/tcp']['version'] === '8.9p1 Ubuntu 3ubuntu0.10');
check('detailed: extrainfo', str_contains((string) $s['22/tcp']['extra_info'], 'protocol 2.0'));
check('detailed: 2 NSE-скрипти на 80', count($s['80/tcp']['nse_scripts']) === 2 && $s['80/tcp']['nse_scripts'][0]['id'] === 'http-title');
check('detailed: багаторядковий вивід скрипта', str_contains($s['22/tcp']['nse_scripts'][0]['output'], "\n"));
check('detailed: hostscript як port 0', isset($s['0/host']) && count($s['0/host']['nse_scripts']) === 2);

$r = parse('nmap_truncated.xml');
check('truncated: перший (завершений) хост імпортовано', count($r->hosts) === 1 && $r->hosts[0]['ip'] === '10.10.10.5');
check('truncated: попередження про обрізаний файл', count($r->warnings) === 1 && str_contains($r->warnings[0], 'truncated'), implode('|', $r->warnings));

expectParseError('truncated до першого host -> помилка', fn () => ParserRegistry::create('nmap_xml')->parse(substr(fixture('nmap_quick.xml'), 0, 900)), 'no complete');
expectParseError('nmap_xml без nmaprun', fn () => ParserRegistry::create('nmap_xml')->parse('<a/>'), 'nmaprun');

try {
    $r = parse('xxe.xml', 'nmap_xml');
    $product = (string) (servicesOf($r->hosts[0])['80/tcp']['product'] ?? '');
    check('XXE: /etc/passwd не підставляється', !str_contains($product, 'root:'), $product);
} catch (ParseException $e) {
    check('XXE: файл відхилено (' . $e->getMessage() . ')', str_contains($e->getMessage(), 'external entity'));
}

echo "== nmap JSON / naabu / masscan / rustscan\n";
$r = parse('nmap_xmltodict.json');
$s = servicesOf($r->hosts[0]);
check('xmltodict: ip, hostname', $r->hosts[0]['ip'] === '10.10.10.7' && $r->hosts[0]['hostname'] === 'files.corp.local');
check('xmltodict: ftp-anon скрипт', ($s['21/tcp']['nse_scripts'][0]['id'] ?? '') === 'ftp-anon');
check('xmltodict: ssl/http', $s['443/tcp']['service_name'] === 'ssl/http');

$r = parse('nmap_formatter.json');
$s = servicesOf($r->hosts[0]);
check('nmap-formatter: mysql 8.0.35', ($s['3306/tcp']['version'] ?? '') === '8.0.35');
check('nmap-formatter: udp + стан', ($s['161/udp']['state'] ?? '') === 'open|filtered');
check('nmap-formatter: ОС', $r->hosts[0]['os'] === 'Linux 5.X');

$r = parse('naabu.jsonl');
check('naabu: 2 хости', count($r->hosts) === 2);
$s = servicesOf($r->hosts[0]);
check('naabu: hostname + порти', $r->hosts[0]['hostname'] === 'scanme.lab' && isset($s['22/tcp'], $s['443/tcp']));
check('naabu: tls -> ssl', $s['443/tcp']['service_name'] === 'ssl');
check('naabu (стара схема): вкладений port', isset(servicesOf($r->hosts[1])['8080/tcp']));

$r = parse('masscan.json');
check('masscan: висяча кома, злиття записів одного IP', count($r->hosts) === 1 && count($r->hosts[0]['services']) === 2);

$r = parse('rustscan.txt');
check('rustscan -g: 2 хости, 4 порти', count($r->hosts) === 2 && $r->serviceCount() === 4);

echo "== ffuf\n";
$r = parse('ffuf.json');
check('ffuf: 3 шляхи', count($r->webPaths) === 3);
$admin = $r->webPaths[0];
check('ffuf: поля', $admin['status_code'] === 301 && $admin['content_length'] === 310 && $admin['words'] === 20 && $admin['redirect_to'] === 'http://web01.htb/admin/');
check('ffuf: host з URL', $admin['host'] === 'web01.htb');
check('ffuf: FFUFHASH прибрано', !str_contains((string) $admin['template_or_info'], 'FFUFHASH') && str_contains((string) $admin['template_or_info'], 'FUZZ=admin'));
$lines = implode("\n", array_map(fn ($row) => json_encode($row), json_decode(fixture('ffuf.json'), true)['results']));
check('ffuf JSON Lines', count(ParserRegistry::create('ffuf')->parse($lines)->webPaths) === 3);
expectParseError('ffuf без results', fn () => ParserRegistry::create('ffuf')->parse('{"a":1}'), 'results');

echo "== nuclei\n";
$r = parse('nuclei.jsonl');
check('nuclei: усі 4 результати у web_paths', count($r->webPaths) === 4);
check('nuclei: лише medium+ у findings', count($r->findings) === 2);
$cve = $r->findings[1];
check('nuclei: CVE, CVSS, severity', $cve['cve'] === 'CVE-2021-41773' && $cve['cvss'] === 9.8 && $cve['severity'] === 'critical');
check('nuclei: matcher-name у назві', str_contains($cve['title'], '(lfi)'));
check('nuclei: extracted-results у доказах', str_contains((string) $cve['evidence'], 'root:x:0:0'));
check('nuclei: curl-команда', str_starts_with((string) $cve['payload_or_cmd'], 'curl'));
check('nuclei: references в описі', str_contains((string) $cve['description'], 'nvd.nist.gov'));
check('nuclei: порт 80 з http://', $cve['port'] === 80);
check('nuclei: tcp-результат host:port', $r->webPaths[3]['host'] === '10.10.10.5' && $r->webPaths[3]['url'] === '10.10.10.5:22');
check('nuclei: стабільний fingerprint', $r->findings[0]['fingerprint'] === parse('nuclei.jsonl')->findings[0]['fingerprint']);
$withJunk = fixture('nuclei.jsonl') . "\nnot json\n{\"foo\":1}\n";
$r = ParserRegistry::create('nuclei')->parse($withJunk);
check('nuclei: биті рядки пропускаються з попередженням', count($r->webPaths) === 4 && str_contains($r->warnings[0] ?? '', '2 line'));
$array = '[' . implode(',', array_filter(preg_split('/\R/', fixture('nuclei.jsonl')))) . ']';
check('nuclei -je (JSON-масив)', count(ParserRegistry::create('nuclei')->parse($array)->findings) === 2);

echo "\nPassed: {$passed}, failed: {$failed}\n";
exit($failed === 0 ? 0 : 1);

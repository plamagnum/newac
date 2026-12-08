#!/usr/bin/env bash
# Інтеграційний тест імпорту сканів (етап 2) на фікстурах з tests/fixtures.
# Використання:  BASE_URL=http://127.0.0.1:8080 ADMIN_PASSWORD=... tests/import_smoke.sh
#
# Фікстури містять IP 10.10.10.x, а автоімпорт прив'язує дані до існуючих хостів з такими адресами,
# тому тест запускається лише на ПОРОЖНІЙ базі (без хостів). FORCE=1 — запустити все одно.
set -u

BASE_URL="${BASE_URL:-http://127.0.0.1:8080}"
USER="${ADMIN_USERNAME:-admin}"
PASS="${ADMIN_PASSWORD:?Set ADMIN_PASSWORD}"
FIX="$(cd "$(dirname "$0")/fixtures" && pwd)"
JAR="$(mktemp)"
TMPBODY="$(mktemp)"
trap 'rm -f "$JAR" "$TMPBODY"' EXIT

PASSED=0; FAILED=0; CSRF=""; BODY=""; CODE=""

req() { # req METHOD PATH [JSON] [extra curl args...]
    local method="$1" path="$2" data="${3:-}"
    shift 3 2>/dev/null || shift $#
    local args=(-s -o "$TMPBODY" -w '%{http_code}' --noproxy '*' -b "$JAR" -c "$JAR" -X "$method" "$BASE_URL$path")
    [ -n "$CSRF" ] && args+=(-H "X-CSRF-Token: $CSRF")
    [ -n "$data" ] && args+=(-H 'Content-Type: application/json' --data "$data")
    CODE="$(curl "${args[@]}" "$@")"
    BODY="$(cat "$TMPBODY")"
}
upload() { # upload PATH FILE [parser] [project_id]
    local extra=(-F "file=@$2")
    [ -n "${3:-}" ] && extra+=(-F "parser=$3")
    [ -n "${4:-}" ] && extra+=(-F "project_id=$4")
    req POST "$1" "" "${extra[@]}"
}
# jq-подібний доступ через PHP: j 'totals.services.inserted'
j() { php -r '$d=json_decode(stream_get_contents(STDIN), true); foreach(explode(".", $argv[1]) as $k){ $d = is_array($d) ? ($d[$k] ?? null) : null; } echo is_scalar($d) ? var_export($d, true) : json_encode($d, JSON_UNESCAPED_SLASHES|JSON_UNESCAPED_UNICODE);' "$1" <<<"$BODY"; }
check() { # check "назва" expected_code [php-вираз над $d, що має бути true]
    local name="$1" expected="$2" expr="${3:-true}" ok
    ok="$(php -r '$d=json_decode(stream_get_contents(STDIN), true); echo (eval("return " . $argv[1] . ";") ? "1" : "0");' "$expr" <<<"$BODY" 2>/dev/null)"
    if [ "$CODE" = "$expected" ] && [ "$ok" = "1" ]; then
        PASSED=$((PASSED + 1)); echo "ok   $name"
    else
        FAILED=$((FAILED + 1)); echo "FAIL $name: HTTP $CODE (expected $expected), check: $expr"; echo "     ${BODY:0:600}"
    fi
}
host_id_by() { # host_id_by NAME -> id з /api/hosts
    req GET /api/hosts
    php -r '$d=json_decode(stream_get_contents(STDIN), true); foreach($d["items"] as $h){ if($h["name"]===$argv[1]){ echo $h["id"]; } }' "$1" <<<"$BODY"
}

req POST /api/auth/login '{"username":"'"$USER"'","password":"'"$PASS"'"}'
[ "$CODE" = 200 ] || { echo "Login failed: $CODE $BODY"; exit 1; }
CSRF="$(j csrf_token | tr -d "'")"

ids_now() { req GET /api/hosts; php -r '$d=json_decode(stream_get_contents(STDIN), true); foreach($d["items"] as $h) echo $h["id"], " ";' <<<"$BODY"; }
BEFORE=" $(ids_now)"
req GET /api/hosts
if [ "$(j items)" != "[]" ] && [ "${FORCE:-0}" != 1 ]; then
    echo "База містить хости. Запусти на порожній базі або з FORCE=1."; exit 1
fi

echo "== Помилки"
req GET /api/import/parsers;                         check "список парсерів" 200 'in_array("nuclei", $d["items"])'
CSRF_SAVED="$CSRF"; CSRF=""
upload /api/import "$FIX/nmap_quick.xml";             check "без CSRF -> 403" 403
CSRF="$CSRF_SAVED"
req POST /api/import '{"a":1}';                      check "JSON замість multipart -> 415" 415
req POST /api/import "" -F "parser=auto";            check "без файлу -> 422" 422 'isset($d["details"]["file"])'
upload /api/import "$FIX/nmap_quick.xml" bogus;      check "невідомий parser -> 422" 422 'isset($d["details"]["parser"])'
upload /api/import "$FIX/ffuf.json" nmap_xml;        check "nmap_xml на ffuf-файлі -> 422" 422 'str_contains($d["error"], "nmaprun")'
printf 'hello world' > "$TMPBODY.txt"
upload /api/import "$TMPBODY.txt";                   check "невідомий формат -> 422" 422 'str_contains($d["error"], "Cannot detect")'
rm -f "$TMPBODY.txt"
upload /api/hosts/999999999/import "$FIX/ffuf.json"; check "імпорт у неіснуючий хост -> 404" 404
upload /api/import "$FIX/xxe.xml";                   check "XXE відхилено -> 422" 422 'str_contains($d["error"], "external entity")'

echo "== Автоімпорт nmap (кілька хостів)"
req POST /api/projects '{"name":"import-smoke-'"$RANDOM"'","kind":"lab"}'
PROJECT_ID="$(j id)"
upload /api/import "$FIX/nmap_quick.xml" auto "$PROJECT_ID"
check "nmap_quick: 2 нові хости, 5 сервісів" 201 '$d["parser"]==="nmap_xml" && $d["totals"]["hosts_created"]===2 && $d["totals"]["services"]["inserted"]===5'
WEB_ID="$(host_id_by 10.10.10.5)"
DC_ID="$(host_id_by dc01.corp.local)"
req GET "/api/hosts/$DC_ID"
check "dc01: назва з PTR, адреса, проєкт" 200 '$d["address"]==="10.10.10.6" && $d["project_id"]=='"$PROJECT_ID"' && count($d["services"])===2'

echo "== Детальний скан доповнює швидкий (ідемпотентність)"
upload "/api/hosts/$WEB_ID/import" "$FIX/nmap_detailed.xml"
check "detailed: 3 оновлено, +1 (host-scripts)" 201 '$d["services"]["updated"]===3 && $d["services"]["inserted"]===1 && in_array("os", $d["host_updated_fields"]) && in_array("hostname", $d["host_updated_fields"])'
upload "/api/hosts/$WEB_ID/import" "$FIX/nmap_detailed.xml"
check "detailed повторно: без змін" 201 '$d["services"]["unchanged"]===4 && $d["services"]["inserted"]===0 && $d["services"]["updated"]===0'
upload /api/import "$FIX/nmap_quick.xml"
check "quick повторно: хости знайдено, нових немає" 201 '$d["totals"]["hosts_created"]===0 && $d["totals"]["hosts_matched"]===2 && $d["totals"]["services"]["inserted"]===0'
req GET "/api/hosts/$WEB_ID"
check "версії та NSE не затерті швидким сканом" 200 '
    ($s = array_column($d["services"], null, "port")) &&
    $s[445]["service_name"]==="netbios-ssn" && $s[445]["product"]==="Samba smbd" &&
    $s[22]["version"]==="8.9p1 Ubuntu 3ubuntu0.10" && count($s[80]["nse_scripts"])===2 &&
    $d["os"]==="Linux 5.0 - 5.5" && $d["hostname"]==="web01.htb" && count($d["services"])===4'

echo "== ffuf і nuclei прив'язуються до хоста за hostname"
upload /api/import "$FIX/ffuf.json"
check "ffuf: 3 шляхи до web01.htb" 201 '$d["parser"]==="ffuf" && $d["totals"]["hosts_matched"]===1 && $d["hosts"][0]["host_id"]=='"$WEB_ID"' && $d["totals"]["web_paths"]["inserted"]===3'
upload /api/import "$FIX/nuclei.jsonl"
check "nuclei: 4 шляхи, 2 знахідки, той самий хост" 201 '$d["totals"]["web_paths"]["inserted"]===4 && $d["totals"]["findings"]["inserted"]===2 && $d["totals"]["hosts_created"]===0'
upload /api/import "$FIX/nuclei.jsonl"
check "nuclei повторно: знахідки не дублюються" 201 '$d["totals"]["findings"]["inserted"]===0 && $d["totals"]["findings"]["existing"]===2 && $d["totals"]["web_paths"]["inserted"]===0'
req GET "/api/hosts/$WEB_ID"
check "картка: знахідки, CVE, прив'язка до сервісу 80" 200 '
    count($d["findings"])===2 && $d["findings"][0]["severity"]==="critical" && $d["findings"][0]["cve"]==="CVE-2021-41773" &&
    $d["findings"][0]["service_id"]!==null && $d["findings"][0]["source"]==="nuclei" &&
    count($d["web_paths"])===7 && $d["max_severity"]==="critical"'
check "історія імпортів" 200 'count($d["imports"])>=6'

echo "== Обрізаний XML і інші формати"
upload /api/import "$FIX/nmap_truncated.xml"
check "обрізаний XML: імпорт з попередженням" 201 'count($d["warnings"])===1 && $d["totals"]["hosts_matched"]===1'
for f in nmap_xmltodict.json nmap_formatter.json naabu.jsonl masscan.json rustscan.txt; do
    upload /api/import "$FIX/$f"
    check "$f" 201 '$d["parser"]==="nmap_json" && $d["totals"]["services"]["inserted"]>0'
done

echo "== Прибирання (лише хости, створені цим тестом)"
for id in $(ids_now); do
    case "$BEFORE " in *" $id "*) ;; *) req DELETE "/api/hosts/$id" ;; esac
done
req DELETE "/api/projects/$PROJECT_ID"
AFTER=" $(ids_now)"
CODE=200; BODY='{}'
check "залишились лише хости, що були до тесту" 200 'true'
[ "$AFTER" = "$BEFORE" ] || { FAILED=$((FAILED + 1)); PASSED=$((PASSED - 1)); echo "FAIL cleanup: before [$BEFORE] after [$AFTER]"; }

echo
echo "Passed: $PASSED, failed: $FAILED"
[ "$FAILED" -eq 0 ]

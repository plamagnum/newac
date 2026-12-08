#!/usr/bin/env bash
# Димовий тест API етапу 1 (автентифікація, проєкти, хости).
# Використання:  BASE_URL=http://127.0.0.1:8080 ADMIN_USERNAME=admin ADMIN_PASSWORD=... tests/api_smoke.sh
# Увага: створює й видаляє тестові записи в базі.
set -u

BASE_URL="${BASE_URL:-http://127.0.0.1:8080}"
USER="${ADMIN_USERNAME:-admin}"
PASS="${ADMIN_PASSWORD:?Set ADMIN_PASSWORD}"
JAR="$(mktemp)"
trap 'rm -f "$JAR"' EXIT

PASSED=0
FAILED=0
CSRF=""
BODY=""
CODE=""

# req METHOD PATH [JSON] [extra curl args...]
req() {
    local method="$1" path="$2" data="${3:-}"
    shift 3 2>/dev/null || shift $#
    local args=(-s -o /tmp/vb_body.$$ -w '%{http_code}' --noproxy '*' -b "$JAR" -c "$JAR" -X "$method" "$BASE_URL$path")
    [ -n "$CSRF" ] && args+=(-H "X-CSRF-Token: $CSRF")
    [ -n "$data" ] && args+=(-H 'Content-Type: application/json' --data "$data")
    CODE="$(curl "${args[@]}" "$@")"
    BODY="$(cat /tmp/vb_body.$$)"
    rm -f /tmp/vb_body.$$
}

check() { # check "назва" expected_code [рядок, який має бути у відповіді]
    local name="$1" expected="$2" needle="${3:-}"
    if [ "$CODE" = "$expected" ] && { [ -z "$needle" ] || grep -qF -- "$needle" <<<"$BODY"; }; then
        PASSED=$((PASSED + 1)); echo "ok   $name"
    else
        FAILED=$((FAILED + 1)); echo "FAIL $name: got $CODE, expected $expected ${needle:+containing '$needle'}"; echo "     $BODY"
    fi
}

json_field() { php -r '$d=json_decode(stream_get_contents(STDIN), true); $p=explode(".", $argv[1]); foreach($p as $k){$d=$d[$k]??null;} echo is_scalar($d)?$d:json_encode($d);' "$1" <<<"$BODY"; }

echo "== Без авторизації"
req GET /api/health;                 check "health" 200 '"ok"'
req GET /api/hosts;                  check "hosts без входу -> 401" 401
req GET /api/auth/me;                check "me без входу -> 401" 401
req GET /api/nope;                   check "невідомий маршрут -> 404" 404
req POST /api/auth/login '{"username":"'"$USER"'","password":"wrong-password"}'
check "невірний пароль -> 401" 401

echo "== Вхід"
req POST /api/auth/login '{"username":"'"$USER"'","password":"'"$PASS"'"}'
check "login" 200 csrf_token
CSRF_REAL="$(json_field csrf_token)"
req GET /api/auth/me;                check "me" 200 "\"username\":\"$USER\""

echo "== CSRF"
req POST /api/projects '{"name":"no-csrf"}'
check "POST без CSRF -> 403" 403
CSRF="bad-token"
req POST /api/projects '{"name":"bad-csrf"}'
check "POST з поганим CSRF -> 403" 403
CSRF="$CSRF_REAL"

echo "== Проєкти"
SUFFIX="$RANDOM$RANDOM"
req POST /api/projects '{"name":"Smoke '"$SUFFIX"'","kind":"pentest"}'
check "створити проєкт" 201 '"kind":"pentest"'
PROJECT_ID="$(json_field id)"
req POST /api/projects '{"name":"Smoke '"$SUFFIX"'"}'
check "дублікат проєкту -> 409" 409
req POST /api/projects '{"name":"x","kind":"bogus"}'
check "невірний kind -> 422" 422 '"kind"'
req GET /api/projects;               check "список проєктів" 200 "Smoke $SUFFIX"

echo "== Хости"
req POST /api/hosts '{"name":"web01-'"$SUFFIX"'","address":"10.10.10.5","os":"Linux","project_id":'"$PROJECT_ID"',"tags":"Web, Linux ,web"}'
check "створити хост" 201 '"tags":"web,linux"'
HOST_ID="$(json_field id)"
req POST /api/hosts '{"address":"10.0.0.1"}'
check "хост без name -> 422" 422 '"name"'
req POST /api/hosts '{"name":"web01-'"$SUFFIX"'"}'
check "дублікат хоста -> 409" 409
req POST /api/hosts '{"name":"bad-'"$SUFFIX"'","project_id":999999999}'
check "неіснуючий проєкт -> 422" 422 project_id
req POST /api/hosts 'not json'
check "битий JSON -> 400" 400
req GET "/api/hosts/$HOST_ID";       check "картка хоста" 200 '"services":[]'
req PATCH "/api/hosts/$HOST_ID" '{"status":"in_progress","notes":"Знайдено **login** форму"}'
check "PATCH статус і нотатки" 200 '"status":"in_progress"'
req PATCH "/api/hosts/$HOST_ID" '{"name":""}'
check "PATCH порожнє name -> 422" 422
req PATCH "/api/hosts/$HOST_ID" '{"status":"pwned"}'
check "PATCH невірний статус -> 422" 422
req GET "/api/hosts?status=in_progress&project_id=$PROJECT_ID"
check "фільтр status+project" 200 "web01-$SUFFIX"
req GET "/api/hosts?tag=linux&q=10.10.10"
check "фільтр tag+q" 200 "web01-$SUFFIX"
req GET "/api/hosts?status=done&project_id=$PROJECT_ID"
check "фільтр без збігів" 200 '"items":[]'
req GET /api/hosts/999999999;        check "неіснуючий хост -> 404" 404
req PUT "/api/hosts/$HOST_ID" '{}';  check "PUT -> 405" 405

echo "== Видалення"
req DELETE "/api/projects/$PROJECT_ID"; check "видалити проєкт" 204
req GET "/api/hosts/$HOST_ID";       check "хост лишився без проєкту" 200 '"project_id":null'
req DELETE "/api/hosts/$HOST_ID";    check "видалити хост" 204
req DELETE "/api/hosts/$HOST_ID";    check "повторне видалення -> 404" 404

echo "== Вихід"
req POST /api/auth/logout;           check "logout" 204
req GET /api/hosts;                  check "після виходу -> 401" 401

echo
echo "Passed: $PASSED, failed: $FAILED"
[ "$FAILED" -eq 0 ]

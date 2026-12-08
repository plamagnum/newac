# VulnBook — записник вразливостей

Локальний self-hosted веб-додаток для обліку вразливостей. Підходить для пентесту, CTF, bug bounty та домашніх лабораторій.
Зберігає хости, порти й сервіси, знахідки (вразливості) із PoC/payload-ами, облікові дані, веб-шляхи, посилання, а також каталог типів вразливостей як базу знань.

Стек: nginx + PHP 8.3-FPM (чистий PHP, без фреймворків і Composer) + MySQL 8.0, усе в Docker Compose.

## Стан розробки

| Етап | Зміст | Стан |
|------|-------|------|
| 1 | Інфраструктура, схема БД, авторизація, API проєктів і хостів | ✅ готово |
| 2 | Парсери nmap (XML/JSON), ffuf, nuclei та імпорт файлів | ✅ готово |
| 3 | Знахідки, credentials, посилання, каталог, пошук, експорт у Markdown | ⏳ |
| 4 | Веб-інтерфейс (SPA) | ⏳ |

## Запуск

```bash
cp .env.example .env
# відредагуй .env: DB_PASSWORD, DB_ROOT_PASSWORD, ADMIN_PASSWORD (мінімум 10 символів)
docker compose up -d --build
```

Додаток відкривається на http://127.0.0.1:8080 (порт задається в `APP_PORT`).
Порт бази даних назовні не відкривається.

> Схема БД (`docker/mysql/init.sql`) застосовується лише при першому створенні тому.
> Щоб почати з чистої бази: `docker compose down -v` (усі дані буде видалено).

## Авторизація

- Вхід за логіном і паролем, сесія в cookie (`HttpOnly`, `SameSite=Strict`).
- Перший адміністратор створюється автоматично при першій спробі входу з `ADMIN_USERNAME` / `ADMIN_PASSWORD` з `.env`, якщо в базі ще немає жодного користувача. Після цього `ADMIN_PASSWORD` можна прибрати з `.env`.
- Усі змінюючі запити (POST/PATCH/DELETE) вимагають заголовок `X-CSRF-Token`. Токен повертають `POST /api/auth/login` і `GET /api/auth/me`.
- Після 10 невдалих спроб входу з однієї IP вхід блокується на 15 хвилин.
- Після `SESSION_IDLE_SECONDS` бездіяльності (8 годин за замовчуванням) потрібно увійти знову.

Керування користувачами з консолі:

```bash
docker compose exec php php bin/user.php list
docker compose exec php php bin/user.php create alice     # пароль запитається
docker compose exec php php bin/user.php passwd admin     # також знімає блокування входу
docker compose exec php php bin/user.php delete alice
```

## Модель даних

- **projects** — групування хостів (pentest / ctf / bugbounty / lab / other).
- **hosts** — ціль: адреса, hostname, ОС, статус (`new`, `in_progress`, `done`, `archived`), теги, нотатки.
- **services** — порти й сервіси, включно з виводом NSE-скриптів.
- **findings** — знахідка на хості: severity, статус (`suspected` → `confirmed` → `exploited`, або `false_positive` / `fixed`), етап атаки, CVE, CVSS, місце, payload/команда, докази, рекомендації. Може посилатися на сервіс і на тип із каталогу.
- **vuln_catalog** — база знань про типи вразливостей (опис, CWE, як виправити). Наповнена ~30 поширеними типами.
- **credentials**, **web_paths**, **links** (до хоста, до типу вразливості або глобальні), **scan_imports**.

## API (етап 1)

| Метод | Шлях | Опис |
|-------|------|------|
| GET | `/api/health` | перевірка роботи (без авторизації) |
| POST | `/api/auth/login` | `{username, password}` → `{user, csrf_token}` |
| GET | `/api/auth/me` | поточний користувач і CSRF-токен, або 401 |
| POST | `/api/auth/logout` | вихід |
| POST | `/api/auth/password` | `{current_password, new_password}` |
| GET | `/api/projects` | список проєктів із кількістю хостів |
| POST | `/api/projects` | `{name, kind?, description?}` |
| PATCH / DELETE | `/api/projects/{id}` | оновлення / видалення (хости лишаються без проєкту) |
| GET | `/api/hosts?status=&project_id=&tag=&q=` | список хостів із лічильниками (відкриті порти, знахідки, найвищий severity, credentials); `project_id=none` — хости без проєкту |
| POST | `/api/hosts` | `{name, address?, hostname?, os?, status?, tags?, notes?, project_id?}` |
| GET | `/api/hosts/{id}` | повна картка: сервіси, знахідки, credentials, веб-шляхи, посилання, історія імпорту |
| PATCH | `/api/hosts/{id}` | часткове оновлення тих самих полів |
| DELETE | `/api/hosts/{id}` | видалення разом з усіма пов'язаними даними |

Коди відповідей: 200, 201, 204, 400 (битий JSON), 401, 403 (CSRF), 404, 405, 409 (дублікат), 415, 422 (валідація з полем `details`), 429, 500.

Приклад через curl:

```bash
curl -c jar -H 'Content-Type: application/json' \
     -d '{"username":"admin","password":"..."}' http://127.0.0.1:8080/api/auth/login
# у відповіді csrf_token
curl -b jar -H "X-CSRF-Token: <token>" -H 'Content-Type: application/json' \
     -d '{"name":"web01","address":"10.10.10.5","tags":"web,linux"}' http://127.0.0.1:8080/api/hosts
curl -b jar http://127.0.0.1:8080/api/hosts
```

## Імпорт сканів (етап 2)

Файл передається як `multipart/form-data`: поле `file` і необов'язкове `parser` (`auto` за замовчуванням).
Файл не зберігається на диску: його одразу розбирають і записують у базу. Максимальний розмір — 50 МБ.

| Парсер | Що приймає |
|--------|-----------|
| `nmap_xml` | `nmap -oX`. Якщо скан перервано (Ctrl+C) і файл обрізаний, імпортуються всі завершені `<host>`, а у відповідь додається попередження |
| `nmap_json` | nmap XML, перетворений у JSON (xmltodict, xml2js), nmap-formatter, `naabu -json`, `masscan -oJ`, `rustscan -g` (текст `IP -> [порти]`) |
| `ffuf` | `ffuf -of json` і `ffuf -json` (JSON Lines) |
| `nuclei` | `nuclei -jsonl` і `nuclei -je`. Усі результати потрапляють у веб-шляхи, а medium/high/critical стають ще й знахідками (CVE, CVSS, curl-команда, extracted-results) |

Ендпоінти:

| Метод | Шлях | Опис |
|-------|------|------|
| GET | `/api/import/parsers` | список парсерів |
| POST | `/api/hosts/{id}/import` | усе з файлу додається до вказаного хоста |
| POST | `/api/import` | автоімпорт: дані розкладаються по хостах. Існуючий хост знаходиться за IP / hostname / ім'ям, інакше створюється новий. Необов'язкове поле `project_id` |

Повторний імпорт нічого не дублює:
- Сервіси та веб-шляхи оновлюються через `ON DUPLICATE KEY UPDATE`, і нові непорожні значення доповнюють старі. Тому детальний скан `-sV -sC` доповнює швидкий `-p-`, а повторний швидкий скан не затирає версії й NSE-скрипти. Назви сервісів, які nmap лише вгадав за номером порту, не перезаписують точні.
- Знахідки з nuclei дедуплікуються за fingerprint (шаблон + matcher + URL). Відредаговані вручну знахідки повторний імпорт не змінює.
- Порожні `address`, `hostname` і `os` хоста заповнюються зі скану. Заповнене вручну не змінюється.

Приклад:

```bash
curl -b jar -H "X-CSRF-Token: <token>" -F file=@scan.xml http://127.0.0.1:8080/api/import
curl -b jar -H "X-CSRF-Token: <token>" -F file=@ffuf.json -F parser=ffuf http://127.0.0.1:8080/api/hosts/1/import
```

## Тести

```bash
# юніт-тести парсерів на фікстурах (без БД)
docker compose exec php php tests/parsers_test.php

# димовий тест API: створює й видаляє тестові записи
BASE_URL=http://127.0.0.1:8080 ADMIN_PASSWORD='...' tests/api_smoke.sh

# інтеграційний тест імпорту: лише на ПОРОЖНІЙ базі, бо фікстури використовують IP 10.10.10.x
BASE_URL=http://127.0.0.1:8080 ADMIN_PASSWORD='...' tests/import_smoke.sh
```

Приклади звітів усіх підтримуваних форматів лежать у `tests/fixtures/`.

## Структура

```text
vulnbook/
├── docker-compose.yml, .env.example
├── docker/{nginx,php,mysql}/     конфіги та init.sql
├── public/                       index.html, api.php (єдина точка входу API), assets/
├── src/                          Router, Auth, Database, Http/, Controllers/, Support/
│   ├── Parsers/                  NmapXml, NmapJson, FfufJson, NucleiJsonl, ParserRegistry (автовизначення)
│   └── Services/ImportService.php  ідемпотентне збереження в БД
├── bin/user.php                  керування користувачами
└── tests/                        api_smoke.sh, import_smoke.sh, parsers_test.php, fixtures/
```

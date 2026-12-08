-- VulnBook: записник вразливостей
-- Виконується один раз, при першому створенні тому db_data.

SET NAMES utf8mb4;
SET time_zone = '+00:00';

-- ---------------------------------------------------------------------------
-- Користувачі та захист входу
-- ---------------------------------------------------------------------------
CREATE TABLE users (
    id            BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    username      VARCHAR(50)  NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    created_at    TIMESTAMP    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login_at TIMESTAMP    NULL,
    UNIQUE KEY uq_users_username (username)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE login_attempts (
    id           BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    ip           VARCHAR(45) NOT NULL,
    username     VARCHAR(50) NOT NULL,
    success      TINYINT(1)  NOT NULL DEFAULT 0,
    attempted_at TIMESTAMP   NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY ix_login_ip_time (ip, attempted_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------------
-- Проєкти: пентест, CTF-платформа, bug bounty, лабораторія...
-- ---------------------------------------------------------------------------
CREATE TABLE projects (
    id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    name        VARCHAR(120) NOT NULL,
    kind        ENUM('pentest','ctf','bugbounty','lab','other') NOT NULL DEFAULT 'other',
    description TEXT NULL,
    created_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_projects_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------------
-- Хости / цілі (машина, веб-застосунок, CTF-завдання)
-- ---------------------------------------------------------------------------
CREATE TABLE hosts (
    id         BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    project_id BIGINT UNSIGNED NULL,
    name       VARCHAR(120) NOT NULL,
    address    VARCHAR(255) NULL COMMENT 'IP або URL',
    hostname   VARCHAR(255) NULL,
    os         VARCHAR(100) NULL,
    status     ENUM('new','in_progress','done','archived') NOT NULL DEFAULT 'new',
    tags       VARCHAR(255) NULL COMMENT 'через кому',
    notes      MEDIUMTEXT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_hosts_name (name),
    KEY ix_hosts_status (status),
    KEY ix_hosts_address (address),
    KEY ix_hosts_hostname (hostname),
    CONSTRAINT fk_hosts_project FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE SET NULL,
    FULLTEXT KEY ft_hosts (name, address, hostname, os, tags, notes)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------------
-- Порти та сервіси (nmap, naabu, rustscan)
-- ---------------------------------------------------------------------------
CREATE TABLE services (
    id           BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    host_id      BIGINT UNSIGNED NOT NULL,
    ip           VARCHAR(45)  NOT NULL DEFAULT '',
    port         INT UNSIGNED NOT NULL,
    protocol     VARCHAR(10)  NOT NULL DEFAULT 'tcp',
    state        VARCHAR(20)  NOT NULL DEFAULT 'open',
    service_name VARCHAR(100) NULL,
    product      VARCHAR(255) NULL,
    version      VARCHAR(255) NULL,
    extra_info   TEXT NULL,
    nse_scripts  JSON NULL COMMENT '[{"id": "...", "output": "..."}]',
    created_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at   TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_service (host_id, ip, port, protocol),
    CONSTRAINT fk_services_host FOREIGN KEY (host_id) REFERENCES hosts(id) ON DELETE CASCADE,
    FULLTEXT KEY ft_services (service_name, product, version, extra_info)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------------
-- Каталог типів вразливостей (база знань: опис, вплив, як виправити)
-- ---------------------------------------------------------------------------
CREATE TABLE vuln_catalog (
    id               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    name             VARCHAR(150) NOT NULL,
    category         ENUM('web','network','ad','linux','windows','crypto','cloud','other') NOT NULL DEFAULT 'other',
    default_severity ENUM('info','low','medium','high','critical') NOT NULL DEFAULT 'medium',
    cwe              VARCHAR(20) NULL,
    description      TEXT NULL,
    remediation      TEXT NULL,
    created_at       TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at       TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_catalog_name (name),
    FULLTEXT KEY ft_catalog (name, cwe, description, remediation)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------------
-- Знахідки: конкретна вразливість на конкретному хості (головна сутність)
-- ---------------------------------------------------------------------------
CREATE TABLE findings (
    id             BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    host_id        BIGINT UNSIGNED NOT NULL,
    service_id     BIGINT UNSIGNED NULL,
    catalog_id     BIGINT UNSIGNED NULL,
    title          VARCHAR(255) NOT NULL,
    severity       ENUM('info','low','medium','high','critical') NOT NULL DEFAULT 'medium',
    status         ENUM('suspected','confirmed','exploited','false_positive','fixed') NOT NULL DEFAULT 'suspected',
    stage          ENUM('recon','initial_access','privesc','lateral_movement','post_exploit') NULL,
    cve            VARCHAR(32) NULL,
    cvss           DECIMAL(3,1) NULL,
    location       VARCHAR(1024) NULL COMMENT 'URL, параметр, шлях до файлу...',
    description    TEXT NULL,
    payload_or_cmd TEXT NULL,
    evidence       MEDIUMTEXT NULL,
    remediation    TEXT NULL,
    source         VARCHAR(32) NOT NULL DEFAULT 'manual' COMMENT 'manual, nuclei, ...',
    fingerprint    CHAR(40) NULL COMMENT 'для дедуплікації автоматичних знахідок',
    created_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_findings_fp (host_id, fingerprint),
    KEY ix_findings_severity (severity),
    CONSTRAINT fk_findings_host    FOREIGN KEY (host_id)    REFERENCES hosts(id)        ON DELETE CASCADE,
    CONSTRAINT fk_findings_service FOREIGN KEY (service_id) REFERENCES services(id)     ON DELETE SET NULL,
    CONSTRAINT fk_findings_catalog FOREIGN KEY (catalog_id) REFERENCES vuln_catalog(id) ON DELETE SET NULL,
    FULLTEXT KEY ft_findings (title, cve, location, description, payload_or_cmd)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------------
-- Облікові дані та хеші
-- ---------------------------------------------------------------------------
CREATE TABLE credentials (
    id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    host_id     BIGINT UNSIGNED NOT NULL,
    username    VARCHAR(255) NULL,
    secret      TEXT NULL,
    secret_type ENUM('password','hash','key','token','other') NOT NULL DEFAULT 'password',
    service     VARCHAR(100) NULL,
    source      VARCHAR(255) NULL COMMENT 'звідки отримано',
    valid       TINYINT(1) NULL COMMENT 'NULL = не перевірено',
    notes       TEXT NULL,
    created_at  TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_credentials_host FOREIGN KEY (host_id) REFERENCES hosts(id) ON DELETE CASCADE,
    FULLTEXT KEY ft_credentials (username, service, source, notes)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------------
-- Веб-шляхи (ffuf, nuclei)
-- ---------------------------------------------------------------------------
CREATE TABLE web_paths (
    id               BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    host_id          BIGINT UNSIGNED NOT NULL,
    url              VARCHAR(1024) NOT NULL,
    status_code      SMALLINT UNSIGNED NULL,
    content_length   INT UNSIGNED NULL,
    words            INT UNSIGNED NULL,
    redirect_to      VARCHAR(1024) NULL,
    tool             VARCHAR(32) NOT NULL DEFAULT 'manual',
    template_or_info TEXT NULL,
    created_at       TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at       TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_web_path (host_id, tool, url(255)),
    CONSTRAINT fk_web_paths_host FOREIGN KEY (host_id) REFERENCES hosts(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------------
-- Посилання: до хоста, до типу вразливості або глобальні (обидва NULL)
-- ---------------------------------------------------------------------------
CREATE TABLE links (
    id         BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    host_id    BIGINT UNSIGNED NULL,
    catalog_id BIGINT UNSIGNED NULL,
    url        VARCHAR(1024) NOT NULL,
    title      VARCHAR(255) NULL,
    link_type  ENUM('writeup','exploit','cve','docs','tool','cheatsheet','other') NOT NULL DEFAULT 'other',
    tags       VARCHAR(255) NULL,
    notes      TEXT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_links_host    FOREIGN KEY (host_id)    REFERENCES hosts(id)        ON DELETE CASCADE,
    CONSTRAINT fk_links_catalog FOREIGN KEY (catalog_id) REFERENCES vuln_catalog(id) ON DELETE CASCADE,
    FULLTEXT KEY ft_links (title, tags, notes, url)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------------
-- Історія імпорту файлів сканерів
-- ---------------------------------------------------------------------------
CREATE TABLE scan_imports (
    id             BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    host_id        BIGINT UNSIGNED NOT NULL,
    filename       VARCHAR(255) NOT NULL,
    parser_type    VARCHAR(32)  NOT NULL,
    items_imported INT UNSIGNED NOT NULL DEFAULT 0,
    items_updated  INT UNSIGNED NOT NULL DEFAULT 0,
    imported_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_imports_host FOREIGN KEY (host_id) REFERENCES hosts(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ---------------------------------------------------------------------------
-- Початкове наповнення каталогу (зі старої адмінки + поширені для пентесту/CTF)
-- ---------------------------------------------------------------------------
INSERT INTO vuln_catalog (name, category, default_severity, cwe, description, remediation) VALUES
('SQL Injection', 'web', 'high', 'CWE-89', 'Можливість виконання SQL-запитів через вхідні дані.', 'Параметризовані запити (prepared statements), мінімальні права облікового запису БД.'),
('Cross-Site Scripting (XSS)', 'web', 'high', 'CWE-79', 'Виконання шкідливого скрипта у браузері жертви.', 'Контекстне екранування виводу, Content-Security-Policy, HttpOnly-cookie.'),
('Cross-Site Request Forgery (CSRF)', 'web', 'medium', 'CWE-352', 'Виконання небажаних дій від імені авторизованого користувача.', 'CSRF-токени, SameSite-cookie, перевірка Origin.'),
('Remote Code Execution', 'web', 'critical', 'CWE-94', 'Можливість виконання довільного коду на сервері.', 'Не передавати вхідні дані в інтерпретатори та системні виклики; оновлення компонентів.'),
('OS Command Injection', 'web', 'critical', 'CWE-78', 'Вхідні дані потрапляють у системну команду.', 'Уникати shell-викликів, використовувати масиви аргументів та allow-list.'),
('Directory Traversal', 'web', 'high', 'CWE-22', 'Доступ до файлів поза межами веб-кореня.', 'Нормалізація шляхів, allow-list імен файлів, chroot.'),
('Local File Inclusion (LFI)', 'web', 'high', 'CWE-98', 'Підключення локальних файлів через параметр (часто веде до RCE через лог-файли або wrappers).', 'Не включати файли за вхідними даними; allow-list; вимкнути небезпечні wrappers.'),
('Server-Side Request Forgery (SSRF)', 'web', 'high', 'CWE-918', 'Сервер виконує запити на адреси, контрольовані атакувальником.', 'Allow-list адрес, блокування внутрішніх діапазонів і metadata-endpoint.'),
('Server-Side Template Injection (SSTI)', 'web', 'critical', 'CWE-1336', 'Вхідні дані інтерпретуються шаблонізатором.', 'Не формувати шаблони з вхідних даних; sandbox-режим шаблонізатора.'),
('File Upload Vulnerability', 'web', 'high', 'CWE-434', 'Завантаження небезпечних файлів на сервер.', 'Перевірка типу та вмісту, зберігання поза веб-коренем, випадкові імена.'),
('Insecure Deserialization', 'web', 'critical', 'CWE-502', 'Десеріалізація недовірених даних призводить до виконання коду.', 'Не десеріалізувати недовірені дані; формати без виконання коду (JSON).'),
('XML External Entities (XXE)', 'web', 'high', 'CWE-611', 'Вразливості при обробці XML із зовнішніми сутностями.', 'Вимкнути DTD та зовнішні сутності в XML-парсері.'),
('Information Disclosure', 'web', 'medium', 'CWE-200', 'Витік конфіденційної інформації.', 'Прибрати debug-вивід, банери версій, зайві файли (.git, бекапи).'),
('Broken Authentication', 'web', 'critical', 'CWE-287', 'Недоліки в системі автентифікації.', 'MFA, обмеження спроб, безпечне керування сесіями.'),
('Broken Access Control', 'web', 'high', 'CWE-284', 'Порушення контролю доступу.', 'Перевірка прав на кожному запиті на боці сервера.'),
('Insecure Direct Object References (IDOR)', 'web', 'medium', 'CWE-639', 'Прямий доступ до об''єктів без перевірки прав.', 'Перевірка належності об''єкта поточному користувачу.'),
('Security Misconfiguration', 'web', 'high', 'CWE-16', 'Неправильні налаштування безпеки.', 'Hardening-чеклисти, вимкнення зайвих сервісів і стандартних облікових записів.'),
('Using Components with Known Vulnerabilities', 'web', 'medium', 'CWE-1104', 'Використання компонентів з відомими вразливостями.', 'Інвентаризація залежностей, регулярні оновлення.'),
('Unvalidated Redirects and Forwards', 'web', 'medium', 'CWE-601', 'Незахищені перенаправлення.', 'Allow-list адрес перенаправлення.'),
('Default / Weak Credentials', 'network', 'high', 'CWE-521', 'Стандартні або слабкі паролі на сервісах.', 'Зміна стандартних паролів, парольна політика.'),
('Anonymous FTP / SMB Access', 'network', 'medium', 'CWE-284', 'Анонімний доступ до файлових сервісів.', 'Вимкнути анонімний доступ або обмежити його.'),
('Kerberoasting', 'ad', 'high', NULL, 'Отримання TGS-квитків сервісних облікових записів для офлайн-підбору пароля.', 'Довгі паролі для сервісних облікових записів, gMSA, AES-шифрування.'),
('AS-REP Roasting', 'ad', 'high', NULL, 'Облікові записи без попередньої автентифікації Kerberos.', 'Увімкнути Kerberos pre-authentication.'),
('SUID / SGID Misconfiguration', 'linux', 'high', 'CWE-250', 'Бінарні файли з SUID, що дозволяють підвищення привілеїв.', 'Прибрати SUID із непотрібних бінарників (див. GTFOBins).'),
('Sudo Misconfiguration', 'linux', 'high', 'CWE-269', 'Небезпечні правила sudo (NOPASSWD, wildcard, GTFOBins).', 'Мінімальні правила sudo без shell-escape.'),
('Writable Cron Job / Script', 'linux', 'high', 'CWE-732', 'Задача cron виконує файл, доступний на запис користувачу.', 'Правильні права на скрипти й каталоги.'),
('Unquoted Service Path', 'windows', 'medium', 'CWE-428', 'Шлях до служби з пробілами без лапок.', 'Взяти шлях у лапки, обмежити права на каталоги.'),
('SeImpersonatePrivilege Abuse', 'windows', 'high', NULL, 'Привілей імперсонації дозволяє отримати SYSTEM (Potato-атаки).', 'Не видавати привілей сервісним обліковим записам без потреби.');

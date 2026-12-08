<?php

declare(strict_types=1);

namespace VulnBook\Http;

final class Request
{
    /** @var array<string, int> параметри шляху, заповнює Router */
    public array $params = [];

    private ?array $jsonBody = null;

    /**
     * @param array<string, mixed> $query
     * @param array<string, string> $headers ключі в нижньому регістрі
     * @param array<string, mixed> $files
     * @param array<string, mixed> $form
     */
    public function __construct(
        public readonly string $method,
        public readonly string $path,
        public readonly array $query = [],
        public readonly array $headers = [],
        private readonly string $rawBody = '',
        public readonly array $files = [],
        public readonly array $form = [],
        public readonly string $ip = '',
    ) {
    }

    public static function fromGlobals(): self
    {
        $headers = [];
        foreach ($_SERVER as $key => $value) {
            if (str_starts_with($key, 'HTTP_')) {
                $headers[strtolower(str_replace('_', '-', substr($key, 5)))] = (string) $value;
            }
        }
        if (isset($_SERVER['CONTENT_TYPE'])) {
            $headers['content-type'] = (string) $_SERVER['CONTENT_TYPE'];
        }

        $path = parse_url((string) ($_SERVER['REQUEST_URI'] ?? '/'), PHP_URL_PATH);
        $path = is_string($path) ? rtrim($path, '/') : '';

        $contentType = $headers['content-type'] ?? '';
        $raw = str_starts_with($contentType, 'multipart/form-data') ? '' : (string) file_get_contents('php://input');

        return new self(
            strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET')),
            $path === '' ? '/' : $path,
            $_GET,
            $headers,
            $raw,
            $_FILES,
            $_POST,
            (string) ($_SERVER['REMOTE_ADDR'] ?? ''),
        );
    }

    public function header(string $name): string
    {
        return $this->headers[strtolower($name)] ?? '';
    }

    public function param(string $name): int
    {
        return $this->params[$name] ?? 0;
    }

    public function queryString(string $name): ?string
    {
        $value = $this->query[$name] ?? null;
        if (!is_string($value)) {
            return null;
        }
        $value = trim($value);
        return $value === '' ? null : $value;
    }

    /** Тіло JSON-запиту як асоціативний масив. */
    public function json(): array
    {
        if ($this->jsonBody !== null) {
            return $this->jsonBody;
        }
        if (trim($this->rawBody) === '') {
            return $this->jsonBody = [];
        }
        if (!str_contains($this->header('content-type'), 'application/json')) {
            throw new HttpException(415, 'Expected Content-Type: application/json');
        }
        try {
            $data = json_decode($this->rawBody, true, 64, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new HttpException(400, 'Malformed JSON body');
        }
        if (!is_array($data) || array_is_list($data) && $data !== []) {
            throw new HttpException(400, 'JSON body must be an object');
        }
        return $this->jsonBody = $data;
    }
}

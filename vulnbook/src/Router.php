<?php

declare(strict_types=1);

namespace VulnBook;

use VulnBook\Http\HttpException;
use VulnBook\Http\Request;
use VulnBook\Http\Response;

/**
 * Легкий REST-роутер. Шаблони виду /api/hosts/{id}; параметри — додатні цілі числа.
 * Маршрути за замовчуванням вимагають авторизації, а змінюючі методи — CSRF-токен.
 */
final class Router
{
    /** @var list<array{method: string, regex: string, handler: callable, public: bool}> */
    private array $routes = [];

    public function __construct(private readonly Auth $auth)
    {
    }

    public function get(string $pattern, callable $handler, bool $public = false): void
    {
        $this->add('GET', $pattern, $handler, $public);
    }

    public function post(string $pattern, callable $handler, bool $public = false): void
    {
        $this->add('POST', $pattern, $handler, $public);
    }

    public function patch(string $pattern, callable $handler): void
    {
        $this->add('PATCH', $pattern, $handler, false);
    }

    public function delete(string $pattern, callable $handler): void
    {
        $this->add('DELETE', $pattern, $handler, false);
    }

    public function add(string $method, string $pattern, callable $handler, bool $public = false): void
    {
        $regex = preg_replace('#\{([a-zA-Z_]+)\}#', '(?P<$1>[1-9][0-9]{0,18})', rtrim($pattern, '/'));
        $this->routes[] = [
            'method'  => strtoupper($method),
            'regex'   => '#^' . $regex . '$#',
            'handler' => $handler,
            'public'  => $public,
        ];
    }

    public function dispatch(Request $request): Response
    {
        $allowed = [];
        foreach ($this->routes as $route) {
            if (!preg_match($route['regex'], $request->path, $m)) {
                continue;
            }
            if ($route['method'] !== $request->method) {
                $allowed[] = $route['method'];
                continue;
            }

            if (!$route['public']) {
                $this->auth->requireUser();
                if (!in_array($request->method, ['GET', 'HEAD', 'OPTIONS'], true)) {
                    $this->auth->verifyCsrf($request->header('x-csrf-token'));
                }
            }

            foreach ($m as $key => $value) {
                if (is_string($key)) {
                    $request->params[$key] = (int) $value;
                }
            }
            return ($route['handler'])($request);
        }

        if ($allowed !== []) {
            return new Response(405, (string) json_encode(['error' => 'Method not allowed']), [
                'Content-Type' => 'application/json; charset=utf-8',
                'Allow'        => implode(', ', array_unique($allowed)),
            ]);
        }
        throw new HttpException(404, 'Endpoint not found');
    }
}

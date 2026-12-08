<?php

declare(strict_types=1);

namespace VulnBook\Controllers;

use VulnBook\Auth;
use VulnBook\Http\HttpException;
use VulnBook\Http\Request;
use VulnBook\Http\Response;

final class AuthController
{
    public function __construct(private readonly Auth $auth)
    {
    }

    /** POST /api/auth/login  {username, password} */
    public function login(Request $request): Response
    {
        $body = $request->json();
        $username = $body['username'] ?? null;
        $password = $body['password'] ?? null;
        if (!is_string($username) || trim($username) === '' || !is_string($password) || $password === '') {
            throw HttpException::validation(['credentials' => 'username and password are required']);
        }
        $user = $this->auth->login(trim($username), $password, $request->ip);
        return Response::json(['user' => $user, 'csrf_token' => $this->auth->csrfToken()]);
    }

    /** POST /api/auth/logout */
    public function logout(Request $request): Response
    {
        $this->auth->logout();
        return Response::noContent();
    }

    /** GET /api/auth/me — поточний користувач і CSRF-токен (401, якщо не увійшов). */
    public function me(Request $request): Response
    {
        $user = $this->auth->requireUser();
        return Response::json(['user' => $user, 'csrf_token' => $this->auth->csrfToken()]);
    }

    /** POST /api/auth/password  {current_password, new_password} */
    public function changePassword(Request $request): Response
    {
        $user = $this->auth->requireUser();
        $body = $request->json();
        $current = $body['current_password'] ?? null;
        $new = $body['new_password'] ?? null;
        if (!is_string($current) || !is_string($new)) {
            throw HttpException::validation(['password' => 'current_password and new_password are required']);
        }
        $this->auth->changePassword($user['id'], $current, $new);
        return Response::json(['ok' => true, 'csrf_token' => $this->auth->csrfToken()]);
    }
}

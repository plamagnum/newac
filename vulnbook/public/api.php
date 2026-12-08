<?php

declare(strict_types=1);

use VulnBook\Auth;
use VulnBook\Controllers\AuthController;
use VulnBook\Controllers\HostController;
use VulnBook\Controllers\ImportController;
use VulnBook\Controllers\ProjectController;
use VulnBook\Database;
use VulnBook\Env;
use VulnBook\Http\HttpException;
use VulnBook\Http\Request;
use VulnBook\Http\Response;
use VulnBook\Router;

require dirname(__DIR__) . '/src/autoload.php';

$request = Request::fromGlobals();

try {
    $db = Database::get();
    $auth = new Auth($db);
    $router = new Router($auth);

    $authCtl = new AuthController($auth);
    $projects = new ProjectController($db);
    $hosts = new HostController($db);
    $import = new ImportController($db);

    // --- службові та автентифікація (публічні маршрути) ---
    $router->get('/api/health', static function () use ($db): Response {
        $db->query('SELECT 1');
        return Response::json(['status' => 'ok']);
    }, public: true);
    $router->post('/api/auth/login', $authCtl->login(...), public: true);
    $router->get('/api/auth/me', $authCtl->me(...), public: true);

    // --- далі лише для авторизованих (+ CSRF для POST/PATCH/DELETE) ---
    $router->post('/api/auth/logout', $authCtl->logout(...));
    $router->post('/api/auth/password', $authCtl->changePassword(...));

    $router->get('/api/projects', $projects->index(...));
    $router->post('/api/projects', $projects->store(...));
    $router->patch('/api/projects/{id}', $projects->update(...));
    $router->delete('/api/projects/{id}', $projects->destroy(...));

    $router->get('/api/hosts', $hosts->index(...));
    $router->post('/api/hosts', $hosts->store(...));
    $router->get('/api/hosts/{id}', $hosts->show(...));
    $router->patch('/api/hosts/{id}', $hosts->update(...));
    $router->delete('/api/hosts/{id}', $hosts->destroy(...));

    $router->get('/api/import/parsers', $import->parsers(...));
    $router->post('/api/import', $import->importAuto(...));
    $router->post('/api/hosts/{id}/import', $import->importIntoHost(...));

    $response = $router->dispatch($request);
} catch (HttpException $e) {
    $response = Response::error($e->status, $e->getMessage(), $e->details);
} catch (Throwable $e) {
    error_log(sprintf('[vulnbook] %s: %s in %s:%d', $e::class, $e->getMessage(), $e->getFile(), $e->getLine()));
    $response = Response::error(500, Env::bool('APP_DEBUG') ? $e->getMessage() : 'Internal server error');
}

$response->send();

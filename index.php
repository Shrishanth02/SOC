<?php
/**
 * Spectranox SOC Platform — Front Controller
 *
 * Single entry point. Handles bootstrap, routing, error handling.
 */
declare(strict_types=1);

define('SPECTRANOX_START', microtime(true));
define('BASE_PATH', __DIR__);

// PHP built-in dev server: serve real static files directly so we don't 404 CSS/JS/img.
if (PHP_SAPI === 'cli-server') {
    $reqPath = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH) ?: '/';
    $file = __DIR__ . $reqPath;
    if ($reqPath !== '/' && is_file($file)) {
        // Block access to sensitive files
        $denied = ['.env', '.htaccess', 'composer.json', 'composer.lock', 'schema.sql'];
        $base = basename($file);
        if (in_array($base, $denied, true) || preg_match('#\.(sql|md|ya?ml|ini|log)$#i', $base)) {
            http_response_code(403);
            exit('Forbidden');
        }
        // Forbid directories outside webroot-allowed list
        foreach (['/core/', '/config/', '/modules/', '/storage/', '/cli/', '/detections/', '/playbooks/', '/agents/'] as $prefix) {
            if (str_starts_with($reqPath, $prefix)) { http_response_code(404); exit; }
        }
        return false; // let the built-in server serve it
    }
}

require __DIR__ . '/config/bootstrap.php';

use Spectranox\Core\Http\Router;
use Spectranox\Core\Http\Request;
use Spectranox\Core\Http\Response;

$router = require __DIR__ . '/config/routes.php';

try {
    $request  = Request::fromGlobals();
    $response = $router->dispatch($request);
    $response->send();
} catch (\Throwable $e) {
    \Spectranox\Core\Logger::error('Unhandled exception', [
        'message' => $e->getMessage(),
        'file'    => $e->getFile(),
        'line'    => $e->getLine(),
        'trace'   => $e->getTraceAsString(),
    ]);

    if (env('APP_DEBUG', 'false') === 'true') {
        http_response_code(500);
        header('Content-Type: text/plain');
        echo "Error: " . $e->getMessage() . "\n\n" . $e->getTraceAsString();
    } else {
        http_response_code(500);
        if (str_starts_with($_SERVER['REQUEST_URI'] ?? '', '/api/')) {
            header('Content-Type: application/json');
            echo json_encode(['error' => 'internal_server_error', 'request_id' => bin2hex(random_bytes(8))]);
        } else {
            require __DIR__ . '/views/500.php';
        }
    }
}

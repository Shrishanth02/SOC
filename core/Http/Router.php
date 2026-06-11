<?php
declare(strict_types=1);

namespace Spectranox\Core\Http;

use Spectranox\Core\Auth;
use Spectranox\Core\Logger;

final class Router
{
    /** @var array<int, array{method:string, pattern:string, handler:mixed, middleware:array}> */
    private array $routes = [];
    private string $prefix = '';
    private array  $middlewareStack = [];

    public function get(string $p, mixed $h): void    { $this->add('GET', $p, $h); }
    public function post(string $p, mixed $h): void   { $this->add('POST', $p, $h); }
    public function put(string $p, mixed $h): void    { $this->add('PUT', $p, $h); }
    public function patch(string $p, mixed $h): void  { $this->add('PATCH', $p, $h); }
    public function delete(string $p, mixed $h): void { $this->add('DELETE', $p, $h); }

    public function group(array $opts, callable $fn): void
    {
        $oldPrefix = $this->prefix;
        $oldMW     = $this->middlewareStack;
        $this->prefix .= $opts['prefix'] ?? '';
        $this->middlewareStack = array_merge($this->middlewareStack, $opts['middleware'] ?? []);
        $fn($this);
        $this->prefix = $oldPrefix;
        $this->middlewareStack = $oldMW;
    }

    private function add(string $method, string $path, mixed $handler): void
    {
        $full = rtrim($this->prefix . $path, '/') ?: '/';
        $this->routes[] = [
            'method'     => $method,
            'pattern'    => $full,
            'handler'    => $handler,
            'middleware' => $this->middlewareStack,
        ];
    }

    public function dispatch(Request $req): Response
    {
        foreach ($this->routes as $r) {
            if ($r['method'] !== $req->method && !($r['method'] === 'GET' && $req->method === 'HEAD')) continue;
            $params = [];
            if ($this->match($r['pattern'], $req->path, $params)) {
                $req->params = $params;

                foreach ($r['middleware'] as $mw) {
                    $resp = $this->runMiddleware($mw, $req);
                    if ($resp instanceof Response) return $resp;
                }

                return $this->invoke($r['handler'], $req);
            }
        }
        if (str_starts_with($req->path, '/api/')) {
            return Response::json(['error' => 'not_found', 'path' => $req->path], 404);
        }
        return Response::html(self::renderView(BASE_PATH . '/views/404.php', []), 404);
    }

    private function match(string $pattern, string $path, array &$params): bool
    {
        $regex = preg_replace('#\{([a-z_][a-z0-9_]*)\}#i', '(?P<$1>[^/]+)', $pattern);
        if (preg_match("#^$regex$#", $path, $m)) {
            foreach ($m as $k => $v) if (!is_int($k)) $params[$k] = $v;
            return true;
        }
        return false;
    }

    private function runMiddleware(string $name, Request $req): ?Response
    {
        if ($name === 'auth') {
            if (!Auth::check()) {
                if (str_starts_with($req->path, '/api/')) {
                    if (!Auth::tryApiAuth()) return Response::json(['error' => 'unauthenticated'], 401);
                    return null;
                }
                return Response::redirect('/login');
            }
            return null;
        }
        return null;
    }

    private function invoke(mixed $handler, Request $req): Response
    {
        if (is_callable($handler)) {
            $r = $handler($req);
            return $r instanceof Response ? $r : Response::html((string)$r);
        }

        if (is_string($handler)) {
            // "path/to/file.php?action=foo"
            [$file, $qs] = array_pad(explode('?', $handler, 2), 2, '');
            if ($qs) {
                parse_str($qs, $extra);
                $req->query = array_merge($req->query, $extra);
                // Propagate to $_GET so legacy-style handlers can read it.
                foreach ($extra as $k => $v) $_GET[$k] = $v;
            }
            $path = BASE_PATH . '/' . ltrim($file, '/');
            if (!is_file($path)) {
                Logger::error('handler_missing', ['file' => $path]);
                return Response::json(['error' => 'handler_missing'], 500);
            }
            ob_start();
            $GLOBALS['request'] = $req;
            require $path;
            $body = (string)ob_get_clean();
            // Preserve the status code the handler set via http_response_code()
            // or Response::send(). Default 200 if none set.
            $status = http_response_code();
            if (!is_int($status)) $status = 200;
            // Return raw Response — don't override Content-Type. The handler
            // already queued its own headers via header(...) which PHP will emit.
            return new Response($status, $body);
        }

        return Response::json(['error' => 'invalid_handler'], 500);
    }

    public static function renderView(string $path, array $data = []): string
    {
        extract($data, EXTR_SKIP);
        ob_start();
        include $path;
        return (string)ob_get_clean();
    }
}

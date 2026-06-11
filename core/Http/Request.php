<?php
declare(strict_types=1);

namespace Spectranox\Core\Http;

final class Request
{
    public function __construct(
        public readonly string $method,
        public readonly string $path,
        public array            $query,
        public readonly array   $post,
        public readonly array   $headers,
        public readonly ?string $body,
        public array            $params = [],
    ) {}

    public static function fromGlobals(): self
    {
        $uri  = $_SERVER['REQUEST_URI'] ?? '/';
        $path = parse_url($uri, PHP_URL_PATH) ?: '/';

        $headers = [];
        foreach ($_SERVER as $k => $v) {
            if (str_starts_with($k, 'HTTP_')) {
                $name = strtolower(str_replace('_', '-', substr($k, 5)));
                $headers[$name] = $v;
            }
        }

        $body = null;
        if (in_array($_SERVER['REQUEST_METHOD'] ?? 'GET', ['POST', 'PUT', 'PATCH', 'DELETE'], true)) {
            $body = file_get_contents('php://input') ?: null;
        }

        return new self(
            method:  strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET'),
            path:    rtrim($path, '/') ?: '/',
            query:   $_GET,
            post:    $_POST,
            headers: $headers,
            body:    $body,
        );
    }

    public function json(): array
    {
        if ($this->body === null) return [];
        $d = json_decode($this->body, true);
        return is_array($d) ? $d : [];
    }

    public function input(string $key, mixed $default = null): mixed
    {
        $j = $this->json();
        return $j[$key] ?? $this->post[$key] ?? $this->query[$key] ?? $default;
    }

    public function param(string $key, mixed $default = null): mixed
    {
        return $this->params[$key] ?? $default;
    }

    public function header(string $key): ?string
    {
        return $this->headers[strtolower($key)] ?? null;
    }

    public function ip(): string
    {
        $h = $_SERVER['HTTP_X_FORWARDED_FOR'] ?? '';
        if ($h) return trim(explode(',', $h)[0]);
        return $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    }
}

<?php
declare(strict_types=1);

namespace Spectranox\Core\Http;

use Spectranox\Core\Csrf;

final class View
{
    public static function render(string $template, array $data = [], ?string $layout = 'app'): string
    {
        $content = self::partial($template, $data);
        if ($layout === null) return $content;

        $data['_content']    = $content;
        $data['_csrf_token'] = Csrf::token();
        return self::partial("layouts/$layout", $data);
    }

    public static function partial(string $template, array $data = []): string
    {
        $path = BASE_PATH . '/views/' . ltrim($template, '/') . '.php';
        if (!is_file($path)) $path = BASE_PATH . '/views/' . $template;
        if (!is_file($path)) throw new \RuntimeException("Template not found: $template");

        extract($data, EXTR_SKIP);
        ob_start();
        include $path;
        return (string)ob_get_clean();
    }

    public static function e(?string $s): string
    {
        return htmlspecialchars((string)$s, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    }
}

function e(?string $s): string { return View::e($s); }

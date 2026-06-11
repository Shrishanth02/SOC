<?php
declare(strict_types=1);

namespace Spectranox\Core;

/** Structured JSON logger to file + stderr. */
final class Logger
{
    public const DEBUG = 'debug';
    public const INFO  = 'info';
    public const WARN  = 'warn';
    public const ERROR = 'error';
    public const FATAL = 'fatal';

    public static function log(string $level, string $message, array $ctx = []): void
    {
        $rec = [
            'ts'      => date('c'),
            'level'   => $level,
            'message' => $message,
            'ctx'     => $ctx,
            'pid'     => getmypid(),
        ];
        $line = json_encode($rec, JSON_UNESCAPED_SLASHES) . PHP_EOL;
        @file_put_contents(BASE_PATH . '/storage/logs/app-' . date('Y-m-d') . '.log', $line, FILE_APPEND | LOCK_EX);
        if ($level === self::ERROR || $level === self::FATAL) {
            error_log($line);
        }
    }

    public static function debug(string $m, array $c = []): void { self::log(self::DEBUG, $m, $c); }
    public static function info(string $m, array $c = []): void  { self::log(self::INFO,  $m, $c); }
    public static function warn(string $m, array $c = []): void  { self::log(self::WARN,  $m, $c); }
    public static function error(string $m, array $c = []): void { self::log(self::ERROR, $m, $c); }
    public static function fatal(string $m, array $c = []): void { self::log(self::FATAL, $m, $c); }
}

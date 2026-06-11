<?php
declare(strict_types=1);

namespace Spectranox\Core;

use PDO;
use PDOException;
use PDOStatement;

/**
 * PDO singleton + thin prepared-statement helper.
 *
 * Hard rule: no raw query() is exposed. Every call is parameterised.
 */
final class DB
{
    private static ?PDO $pdo = null;

    public static function pdo(): PDO
    {
        if (self::$pdo !== null) return self::$pdo;

        $pdo = self::connect();
        if ($pdo === null) {
            http_response_code(503);
            exit(json_encode(['error' => 'service_unavailable']));
        }
        return self::$pdo = $pdo;
    }

    /**
     * Non-fatal connectivity check. Returns true if a connection can be
     * established (caching it for reuse), false otherwise — without exiting.
     * Lets resilient subsystems (e.g. JwtKeys) degrade gracefully and makes
     * the code testable without a live database.
     */
    public static function available(): bool
    {
        if (self::$pdo !== null) return true;
        $pdo = self::connect();
        if ($pdo === null) return false;
        self::$pdo = $pdo;
        return true;
    }

    private static function connect(): ?PDO
    {
        $driver = env('DB_DRIVER', 'mysql');
        $host   = env('DB_HOST', '127.0.0.1');
        $port   = env('DB_PORT', '3306');
        $name   = env('DB_NAME', 'spectranox');
        $user   = env('DB_USER', 'root');
        $pass   = env('DB_PASSWORD', '') ?: env('DB_PASS', '');
        $charset= env('DB_CHARSET', 'utf8mb4');

        $dsn = "$driver:host=$host;port=$port;dbname=$name;charset=$charset";

        // PHP 8.5 deprecated PDO::MYSQL_ATTR_INIT_COMMAND in favor of Pdo\Mysql::ATTR_INIT_COMMAND.
        $initCmdAttr = defined('Pdo\\Mysql::ATTR_INIT_COMMAND')
            ? constant('Pdo\\Mysql::ATTR_INIT_COMMAND')
            : PDO::MYSQL_ATTR_INIT_COMMAND;

        try {
            return new PDO($dsn, $user, $pass, [
                PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES   => false,
                PDO::ATTR_STRINGIFY_FETCHES  => false,
                $initCmdAttr => "SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci, sql_mode='STRICT_TRANS_TABLES,NO_ZERO_DATE,NO_ZERO_IN_DATE,ERROR_FOR_DIVISION_BY_ZERO'",
            ]);
        } catch (PDOException $e) {
            Logger::error('DB connect failed', ['err' => $e->getMessage()]);
            return null;
        }
    }

    public static function run(string $sql, array $params = []): PDOStatement
    {
        $stmt = self::pdo()->prepare($sql);
        $stmt->execute($params);
        return $stmt;
    }

    /** First row or null. */
    public static function first(string $sql, array $params = []): ?array
    {
        $r = self::run($sql, $params)->fetch();
        return $r === false ? null : $r;
    }

    /** All rows. */
    public static function all(string $sql, array $params = []): array
    {
        return self::run($sql, $params)->fetchAll();
    }

    /** Scalar value (first column of first row). */
    public static function value(string $sql, array $params = []): mixed
    {
        $r = self::run($sql, $params)->fetch(PDO::FETCH_NUM);
        return $r === false ? null : $r[0];
    }

    /** Insert and return ULID id (caller passes id in $data). */
    public static function insert(string $table, array $data): string
    {
        $cols = array_keys($data);
        $place = implode(',', array_map(fn($c) => ':' . $c, $cols));
        $colsq = implode(',', array_map(fn($c) => "`$c`", $cols));
        $sql = "INSERT INTO `$table` ($colsq) VALUES ($place)";
        self::run($sql, $data);
        return (string)($data['id'] ?? self::pdo()->lastInsertId());
    }

    public static function update(string $table, array $data, array $where): int
    {
        $set = implode(',', array_map(fn($c) => "`$c` = :s_$c", array_keys($data)));
        $wh  = implode(' AND ', array_map(fn($c) => "`$c` = :w_$c", array_keys($where)));
        $params = [];
        foreach ($data as $k => $v)  $params["s_$k"] = $v;
        foreach ($where as $k => $v) $params["w_$k"] = $v;
        $stmt = self::run("UPDATE `$table` SET $set WHERE $wh", $params);
        return $stmt->rowCount();
    }

    public static function delete(string $table, array $where): int
    {
        $wh = implode(' AND ', array_map(fn($c) => "`$c` = :w_$c", array_keys($where)));
        $params = [];
        foreach ($where as $k => $v) $params["w_$k"] = $v;
        return self::run("DELETE FROM `$table` WHERE $wh", $params)->rowCount();
    }

    public static function transaction(callable $fn): mixed
    {
        $pdo = self::pdo();
        $pdo->beginTransaction();
        try {
            $r = $fn($pdo);
            $pdo->commit();
            return $r;
        } catch (\Throwable $e) {
            $pdo->rollBack();
            throw $e;
        }
    }
}

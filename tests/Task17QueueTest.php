<?php
/**
 * Task 17 — Performance & Scale unit tests (database-free).
 *
 * Covers the pure queue helpers: exponential retry backoff, worker identity,
 * and driver selection with graceful fallback to `db`.
 */
declare(strict_types=1);

use Spectranox\Core\Queue;

return [
    'backoff_is_exponential_and_capped' => function (): void {
        assertEquals(5, Queue::backoffSeconds(1), 'attempt 1 = base');
        assertEquals(10, Queue::backoffSeconds(2), 'attempt 2 = 2x');
        assertEquals(20, Queue::backoffSeconds(3), 'attempt 3 = 4x');
        assertEquals(40, Queue::backoffSeconds(4), 'attempt 4 = 8x');
        assertEquals(3600, Queue::backoffSeconds(20), 'capped at 3600');
        assertTrue(Queue::backoffSeconds(0) >= 5, 'attempt floored at 1');
    },

    'worker_id_unique_shape' => function (): void {
        $w = Queue::workerId();
        assertTrue(str_contains($w, ':'), 'host:pid shape');
        assertTrue(strlen($w) > 2, 'non-empty');
    },

    'driver_defaults_and_falls_back' => function (): void {
        // No QUEUE_DRIVER in the test env → db.
        assertEquals('db', Queue::driver(), 'defaults to db');
        // Requesting redis without ext-redis falls back to db.
        $_ENV['QUEUE_DRIVER'] = 'redis';
        putenv('QUEUE_DRIVER=redis');
        if (!class_exists('Redis')) assertEquals('db', Queue::driver(), 'redis falls back to db without ext-redis');
        // Unknown driver → db.
        $_ENV['QUEUE_DRIVER'] = 'bogus';
        putenv('QUEUE_DRIVER=bogus');
        assertEquals('db', Queue::driver(), 'unknown driver → db');
        unset($_ENV['QUEUE_DRIVER']); putenv('QUEUE_DRIVER');
    },
];

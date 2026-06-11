<?php
declare(strict_types=1);

use Spectranox\Core\DB;

header('Content-Type: application/json');

$checks = ['db' => false, 'storage_writable' => false, 'time' => date('c')];
try { DB::value("SELECT 1"); $checks['db'] = true; } catch (\Throwable) {}
$checks['storage_writable'] = is_writable(BASE_PATH . '/storage/logs');
$status = $checks['db'] && $checks['storage_writable'] ? 200 : 503;
http_response_code($status);
echo json_encode($checks);

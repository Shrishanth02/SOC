<?php
/**
 * Task 11 — Threat-hunt packs (database-free).
 *
 * Validates that every builtin hunt pack JSON is well-formed and uses a hunt
 * mode the API/HuntEngine actually supports, so one-click packs really run.
 */
declare(strict_types=1);

use Spectranox\Modules\Hunt\Manager;

return [
    'builtin_packs_present_and_valid' => function (): void {
        $dir = __DIR__ . '/../data_hunts/builtin';
        $files = glob($dir . '/*.json') ?: [];
        assertTrue(count($files) >= 6, 'at least 6 builtin hunt packs shipped (got ' . count($files) . ')');
        foreach ($files as $f) {
            $d = json_decode((string)file_get_contents($f), true);
            $base = basename($f);
            assertTrue(is_array($d), "$base is valid JSON");
            assertTrue(!empty($d['name']), "$base has a name");
            assertTrue(in_array($d['hunt_type'] ?? '', Manager::TYPES, true), "$base hunt_type is a supported mode");
            assertTrue(isset($d['query_json']) && is_array($d['query_json']), "$base has a query_json object");
            $mode = $d['query_json']['mode'] ?? '';
            assertTrue(in_array($mode, Manager::TYPES, true), "$base query_json.mode is supported ($mode)");
            // Mode-specific required params actually consumed by the hunt API.
            if (in_array($mode, ['attack', 'timeline', 'entity'], true)) {
                assertTrue(($d['query_json']['value'] ?? '') !== '' || ($d['query_json']['type'] ?? '') !== '', "$base ($mode) carries a value/type");
            }
            if ($mode === 'kql') {
                assertTrue(($d['query_json']['q'] ?? '') !== '', "$base (kql) carries a query string");
            }
        }
    },
    'manager_types_cover_engine_modes' => function (): void {
        foreach (['kql', 'sigma', 'ioc', 'timeline', 'attack', 'entity'] as $m) {
            assertTrue(in_array($m, Manager::TYPES, true), "Manager supports $m");
        }
    },
];

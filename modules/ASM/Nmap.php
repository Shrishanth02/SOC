<?php
declare(strict_types=1);

namespace Spectranox\Modules\ASM;

use Spectranox\Core\DB;

/**
 * Nmap result ingestion. Parses Nmap XML output (`nmap -oX`) into per-host open
 * ports/services, updates the asset's open-ports + scan time, and refreshes
 * exposure. The XML parser is pure and unit-tested (no shelling out — the scan
 * is run out-of-band and its XML uploaded).
 */
final class Nmap
{
    /**
     * Parse Nmap XML into hosts. (pure)
     * @return array<int,array{ip:string,hostname:?string,ports:array<int,array{port:int,proto:string,state:string,service:?string,product:?string}>}>
     */
    public static function parseXml(string $xml): array
    {
        if (trim($xml) === '') return [];
        $prev = libxml_use_internal_errors(true);
        $doc = simplexml_load_string($xml);
        libxml_use_internal_errors($prev);
        if ($doc === false) return [];

        $hosts = [];
        foreach ($doc->host as $host) {
            $ip = null; $hostname = null;
            foreach ($host->address as $addr) {
                if ((string)$addr['addrtype'] === 'ipv4' || (string)$addr['addrtype'] === 'ipv6') $ip = (string)$addr['addr'];
            }
            if (isset($host->hostnames->hostname[0])) $hostname = (string)$host->hostnames->hostname[0]['name'];
            if ($ip === null) continue;

            $ports = [];
            if (isset($host->ports)) {
                foreach ($host->ports->port as $port) {
                    $state = (string)($port->state['state'] ?? '');
                    if ($state !== 'open') continue;
                    $ports[] = [
                        'port'    => (int)$port['portid'],
                        'proto'   => (string)$port['protocol'],
                        'state'   => $state,
                        'service' => isset($port->service) ? (string)$port->service['name'] : null,
                        'product' => isset($port->service) ? ((string)$port->service['product'] ?: null) : null,
                    ];
                }
            }
            $hosts[] = ['ip' => $ip, 'hostname' => $hostname, 'ports' => $ports];
        }
        return $hosts;
    }

    /** Import parsed Nmap XML into the asset inventory; returns assets touched. */
    public static function import(string $tenantId, string $xml, bool $externalFacing = false): int
    {
        $hosts = self::parseXml($xml);
        $touched = 0;
        foreach ($hosts as $h) {
            $asset = DB::first("SELECT id FROM assets WHERE tenant_id=:t AND (ip_primary=:ip OR hostname=:hn) LIMIT 1",
                               ['t' => $tenantId, 'ip' => $h['ip'], 'hn' => $h['hostname']]);
            $ports = array_map(fn($p) => $p['port'], $h['ports']);
            if ($asset) {
                $assetId = $asset['id'];
                DB::run("UPDATE assets SET open_ports=:p, external_facing=:e, last_scanned_at=NOW() WHERE id=:i",
                        ['p' => json_encode($ports), 'e' => $externalFacing ? 1 : 0, 'i' => $assetId]);
            } else {
                $assetId = \Spectranox\Core\Ulid::generate();
                DB::insert('assets', [
                    'id' => $assetId, 'tenant_id' => $tenantId, 'hostname' => $h['hostname'], 'ip_primary' => $h['ip'],
                    'asset_type' => 'network', 'agent_status' => 'never',
                    'open_ports' => json_encode($ports), 'external_facing' => $externalFacing ? 1 : 0,
                    'last_scanned_at' => date('Y-m-d H:i:s'), 'first_seen' => date('Y-m-d H:i:s'), 'last_seen' => date('Y-m-d H:i:s'),
                ]);
            }
            Exposure::recompute($tenantId, $assetId);
            $touched++;
        }
        return $touched;
    }
}

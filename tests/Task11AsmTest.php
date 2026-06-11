<?php
/**
 * Task 11 — Asset & Attack Surface Management unit tests (database-free).
 *
 * Covers the pure exposure-scoring function, the Nmap XML parser, and the
 * Shodan/Censys host normalizers.
 */
declare(strict_types=1);

use Spectranox\Modules\ASM\{Exposure, Nmap, Shodan, Censys};

return [
    'exposure_scoring' => function (): void {
        // External, risky port (RDP 3389), a critical vuln, crown-jewel asset → high.
        $hot = Exposure::score([3389, 445], true, 5, ['CRITICAL', 'HIGH']);
        assertTrue($hot > 70, "exposed critical asset scores high: $hot");
        // Internal, no ports, no vulns → low.
        $cold = Exposure::score([], false, 3, []);
        assertTrue($cold < 15, "internal clean asset scores low: $cold");
        // External raises score vs internal for the same ports/vulns.
        $ext = Exposure::score([3389], true, 3, ['HIGH']);
        $int = Exposure::score([3389], false, 3, ['HIGH']);
        assertTrue($ext > $int, 'external-facing raises exposure');
        // Score is clamped to 100.
        assertTrue(Exposure::score([3389,445,23,21,3306,5900], true, 5, ['CRITICAL','CRITICAL','CRITICAL']) <= 100.0, 'clamped to 100');
    },

    'nmap_xml_parsing' => function (): void {
        $xml = '<?xml version="1.0"?><nmaprun>'
             . '<host><address addr="10.0.0.5" addrtype="ipv4"/>'
             . '<hostnames><hostname name="web01"/></hostnames>'
             . '<ports>'
             . '<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH"/></port>'
             . '<port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>'
             . '<port protocol="tcp" portid="23"><state state="closed"/></port>'
             . '</ports></host></nmaprun>';
        $hosts = Nmap::parseXml($xml);
        assertEquals(1, count($hosts), 'one host parsed');
        assertEquals('10.0.0.5', $hosts[0]['ip'], 'ip');
        assertEquals('web01', $hosts[0]['hostname'], 'hostname');
        assertEquals(2, count($hosts[0]['ports']), 'only open ports kept (closed dropped)');
        assertEquals(22, $hosts[0]['ports'][0]['port'], 'port 22');
        assertEquals('ssh', $hosts[0]['ports'][0]['service'], 'service name');
    },

    'nmap_empty_and_malformed' => function (): void {
        assertEquals([], Nmap::parseXml(''), 'empty input');
        assertEquals([], Nmap::parseXml('not xml at all <<<'), 'malformed input is safe');
    },

    'shodan_normalize' => function (): void {
        $n = Shodan::normalize('1.2.3.4', [
            'org' => 'ACME', 'ports' => [80, 443, 22],
            'data' => [['port' => 80, 'product' => 'nginx', 'transport' => 'tcp']],
            'vulns' => ['CVE-2021-1234'],
        ]);
        assertEquals([80, 443, 22], $n['ports'], 'ports');
        assertEquals('ACME', $n['org'], 'org');
        assertEquals(['CVE-2021-1234'], $n['vulns'], 'vulns');
        assertEquals('nginx', $n['services'][0]['product'], 'service product');
    },

    'censys_normalize' => function (): void {
        $n = Censys::normalize('5.6.7.8', [
            'services' => [
                ['port' => 443, 'transport_protocol' => 'TCP', 'service_name' => 'HTTPS'],
                ['port' => 22, 'transport_protocol' => 'TCP', 'service_name' => 'SSH'],
            ],
        ]);
        assertEquals([443, 22], $n['ports'], 'ports extracted');
        assertEquals('HTTPS', $n['services'][0]['service'], 'service name');
    },
];

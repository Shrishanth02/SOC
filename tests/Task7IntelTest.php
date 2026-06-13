<?php
/**
 * Task 7 — Threat Intelligence Platform unit tests (database-free).
 *
 * Covers the pure logic: STIX 2.x pattern parsing / bundle extraction and the
 * IOC scoring + aging math.
 */
declare(strict_types=1);

use Spectranox\Modules\Intel\{Stix, IocScoring, Enrichment, FeedRunner};

return [
    'kev_catalog_parsing' => function (): void {
        $body = json_encode(['vulnerabilities' => [
            ['cveID' => 'CVE-2021-44228', 'vendorProject' => 'Apache', 'product' => 'Log4j',
             'knownRansomwareCampaignUse' => 'Known'],
            ['cveID' => 'CVE-2019-19781', 'vendorProject' => 'Citrix', 'product' => 'ADC',
             'knownRansomwareCampaignUse' => 'Unknown'],
            ['cveID' => 'not-a-cve'],            // skipped (invalid)
            ['vendorProject' => 'no cve id'],    // skipped (missing)
        ]]);
        $iocs = FeedRunner::parseKev($body);
        assertEquals(2, count($iocs), 'two valid CVEs parsed, invalid/missing skipped');
        assertEquals('cve', $iocs[0]['kind'], 'KEV entries are cve IOCs');
        assertEquals('CVE-2021-44228', $iocs[0]['value']);
        assertEquals('CRITICAL', $iocs[0]['severity'], 'ransomware-linked KEV → CRITICAL');
        assertEquals('HIGH', $iocs[1]['severity'], 'non-ransomware KEV → HIGH');
        assertEquals(90, $iocs[0]['confidence'], 'KEV is exploited-in-the-wild → high confidence');
    },
    'kev_handles_empty_and_garbage' => function (): void {
        assertEquals([], FeedRunner::parseKev('not json'), 'garbage → empty');
        assertEquals([], FeedRunner::parseKev('{"vulnerabilities":[]}'), 'empty catalog → empty');
        assertEquals([], FeedRunner::parseKev('{}'), 'missing key → empty');
    },
    'stix_pattern_parsing' => function (): void {
        assertEquals([['ip', '1.2.3.4']], Stix::parsePattern("[ipv4-addr:value = '1.2.3.4']"), 'ipv4 pattern');
        assertEquals([['domain', 'evil.com']], Stix::parsePattern("[domain-name:value = 'evil.com']"), 'domain pattern');
        $sha = Stix::parsePattern("[file:hashes.'SHA-256' = 'abc123']");
        assertEquals([['sha256', 'abc123']], $sha, 'sha256 pattern');
        // Compound OR pattern yields both.
        $both = Stix::parsePattern("[domain-name:value = 'a.com' OR url:value = 'http://b']");
        assertEquals(2, count($both), 'compound pattern yields two iocs');
    },

    'stix_bundle_extraction' => function (): void {
        $bundle = [
            'type' => 'bundle',
            'objects' => [
                ['type' => 'identity', 'name' => 'ignore me'],
                ['type' => 'indicator', 'pattern' => "[ipv4-addr:value = '9.9.9.9']",
                 'confidence' => 90, 'labels' => ['malicious-activity'], 'name' => 'bad ip'],
            ],
        ];
        $iocs = Stix::extractIocs($bundle);
        assertEquals(1, count($iocs), 'one indicator extracted');
        assertEquals('ip', $iocs[0]['kind']);
        assertEquals('9.9.9.9', $iocs[0]['value']);
        assertEquals(90, $iocs[0]['confidence'], 'confidence carried through');
        assertEquals('HIGH', $iocs[0]['severity'], 'malicious label → HIGH');
    },

    'ioc_aging_decays_confidence' => function (): void {
        $fresh = IocScoring::agedConfidence(80, 0);
        $oneHalfLife = IocScoring::agedConfidence(80, 30, 30);   // ~half
        $twoHalfLives = IocScoring::agedConfidence(80, 60, 30);  // ~quarter
        assertEquals(80.0, $fresh, 'no decay at age 0');
        assertTrue(abs($oneHalfLife - 40.0) < 0.5, "half-life halves: $oneHalfLife");
        assertTrue($twoHalfLives < $oneHalfLife, 'monotonic decay');
    },

    'ioc_composite_score' => function (): void {
        // Fresh, two providers malicious, some hits → high score.
        $hot = IocScoring::compositeScore(80, [true, true], 20, 0);
        assertTrue($hot > 70, "hot ioc scores high: $hot");
        // Old, no malicious verdicts, no hits → low score → retire.
        $stale = IocScoring::compositeScore(60, [false, false], 0, 120);
        assertTrue($stale < IocScoring::RETIRE_BELOW, "stale ioc retires: $stale");
        assertTrue(IocScoring::shouldRetire($stale), 'shouldRetire true for stale');
        assertTrue(!IocScoring::shouldRetire($hot), 'hot ioc not retired');
    },

    'enrichment_provider_routing' => function (): void {
        // Provider selection per indicator kind (no network calls).
        assertTrue(in_array('greynoise', Enrichment::providersFor('ip'), true), 'ip uses greynoise');
        assertTrue(in_array('abuseipdb', Enrichment::providersFor('ip'), true), 'ip uses abuseipdb');
        assertTrue(in_array('circl', Enrichment::providersFor('sha256'), true), 'hash uses circl');
        assertEquals([], Enrichment::providersFor('filename'), 'no providers for filename');
    },
];

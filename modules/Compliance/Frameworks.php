<?php
declare(strict_types=1);

namespace Spectranox\Modules\Compliance;

/**
 * Compliance control mappings. Each framework maps a representative set of
 * controls to the Spectranox capability that satisfies it and a `signal` the
 * reporting engine uses to auto-assess status. Pure/static data — no I/O.
 *
 * Signals (assessed live by ReportEngine):
 *   mfa, audit_chain, encryption, rbac, retention, logging, ssrf, ioc,
 *   detection, access_review, vuln_mgmt, incident_mgmt, always(=met), manual.
 */
final class Frameworks
{
    public static function list(): array
    {
        return array_keys(self::ALL);
    }

    public static function controls(string $framework): array
    {
        return self::ALL[$framework] ?? [];
    }

    public const ALL = [
        'ISO 27001' => [
            ['id' => 'A.5.15',  'name' => 'Access control',                 'signal' => 'rbac'],
            ['id' => 'A.5.17',  'name' => 'Authentication information',      'signal' => 'mfa'],
            ['id' => 'A.8.5',   'name' => 'Secure authentication',           'signal' => 'mfa'],
            ['id' => 'A.8.15',  'name' => 'Logging',                         'signal' => 'logging'],
            ['id' => 'A.8.16',  'name' => 'Monitoring activities',           'signal' => 'detection'],
            ['id' => 'A.8.24',  'name' => 'Use of cryptography',             'signal' => 'encryption'],
            ['id' => 'A.8.8',   'name' => 'Management of technical vulnerabilities', 'signal' => 'vuln_mgmt'],
            ['id' => 'A.5.28',  'name' => 'Collection of evidence',          'signal' => 'audit_chain'],
            ['id' => 'A.5.25',  'name' => 'Assessment of security events',   'signal' => 'incident_mgmt'],
        ],
        'SOC 2' => [
            ['id' => 'CC6.1',  'name' => 'Logical access controls',          'signal' => 'rbac'],
            ['id' => 'CC6.6',  'name' => 'Authentication (MFA)',             'signal' => 'mfa'],
            ['id' => 'CC6.7',  'name' => 'Data transmission/encryption',     'signal' => 'encryption'],
            ['id' => 'CC7.1',  'name' => 'Detection of anomalies',           'signal' => 'detection'],
            ['id' => 'CC7.2',  'name' => 'Security monitoring',              'signal' => 'logging'],
            ['id' => 'CC7.3',  'name' => 'Incident evaluation & response',   'signal' => 'incident_mgmt'],
            ['id' => 'CC4.1',  'name' => 'Monitoring controls',             'signal' => 'audit_chain'],
            ['id' => 'A1.2',   'name' => 'Availability / retention',         'signal' => 'retention'],
        ],
        'PCI DSS' => [
            ['id' => 'Req 7',  'name' => 'Restrict access by need-to-know',  'signal' => 'rbac'],
            ['id' => 'Req 8',  'name' => 'Identify & authenticate (MFA)',    'signal' => 'mfa'],
            ['id' => 'Req 3',  'name' => 'Protect stored data (encryption)', 'signal' => 'encryption'],
            ['id' => 'Req 10', 'name' => 'Log & monitor all access',         'signal' => 'logging'],
            ['id' => 'Req 10.2','name' => 'Audit trail integrity',           'signal' => 'audit_chain'],
            ['id' => 'Req 11', 'name' => 'Test security regularly (vuln)',   'signal' => 'vuln_mgmt'],
            ['id' => 'Req 12.10','name' => 'Incident response plan',         'signal' => 'incident_mgmt'],
            ['id' => 'Req 6.3','name' => 'Address known threats (IOC/intel)','signal' => 'ioc'],
        ],
        'HIPAA' => [
            ['id' => '164.312(a)', 'name' => 'Access control',               'signal' => 'rbac'],
            ['id' => '164.312(d)', 'name' => 'Person/entity authentication', 'signal' => 'mfa'],
            ['id' => '164.312(a)(2)(iv)', 'name' => 'Encryption & decryption','signal' => 'encryption'],
            ['id' => '164.312(b)', 'name' => 'Audit controls',               'signal' => 'audit_chain'],
            ['id' => '164.308(a)(1)(ii)(D)', 'name' => 'Information system activity review', 'signal' => 'logging'],
            ['id' => '164.308(a)(6)', 'name' => 'Security incident procedures','signal' => 'incident_mgmt'],
            ['id' => '164.308(a)(8)', 'name' => 'Evaluation (monitoring)',   'signal' => 'detection'],
        ],
        'NIST CSF' => [
            ['id' => 'PR.AC',  'name' => 'Identity Mgmt & Access Control',   'signal' => 'rbac'],
            ['id' => 'PR.AC-7','name' => 'Users authenticated (MFA)',        'signal' => 'mfa'],
            ['id' => 'PR.DS',  'name' => 'Data Security (encryption)',       'signal' => 'encryption'],
            ['id' => 'DE.CM',  'name' => 'Security Continuous Monitoring',   'signal' => 'detection'],
            ['id' => 'DE.AE',  'name' => 'Anomalies & Events',               'signal' => 'logging'],
            ['id' => 'ID.RA',  'name' => 'Risk Assessment (vuln/exposure)',  'signal' => 'vuln_mgmt'],
            ['id' => 'RS.AN',  'name' => 'Response Analysis',                'signal' => 'incident_mgmt'],
            ['id' => 'PR.IP-8','name' => 'Protection effectiveness (audit)', 'signal' => 'audit_chain'],
            ['id' => 'ID.RA-2','name' => 'Threat intelligence received',     'signal' => 'ioc'],
        ],
    ];
}

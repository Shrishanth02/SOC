<?php
/**
 * SLA escalation — recipient routing (pure, no DB).
 * HIGH → SOC only; CRITICAL → SOC + incident-response; de-duplicated; empty cfg safe.
 */
declare(strict_types=1);

use Spectranox\Modules\Cases\SlaEscalation;

return [
    'sla_high_routes_to_soc_only' => function (): void {
        $r = SlaEscalation::recipientsFor('HIGH', 'soc@x.com', 'ir@x.com');
        assertEquals(['soc@x.com'], $r, 'HIGH → SOC only');
    },
    'sla_critical_routes_to_soc_and_ir' => function (): void {
        $r = SlaEscalation::recipientsFor('CRITICAL', 'soc@x.com', 'ir@x.com');
        assertEquals(['soc@x.com', 'ir@x.com'], $r, 'CRITICAL → SOC + IR');
    },
    'sla_medium_routes_to_soc' => function (): void {
        $r = SlaEscalation::recipientsFor('MEDIUM', 'soc@x.com', 'ir@x.com');
        assertEquals(['soc@x.com'], $r, 'non-critical → SOC');
    },
    'sla_dedupes_when_soc_equals_ir' => function (): void {
        $r = SlaEscalation::recipientsFor('CRITICAL', 'soc@x.com', 'SOC@x.com');
        assertEquals(1, count($r), 'same address de-duplicated case-insensitively to one recipient');
        assertEquals('soc@x.com', strtolower($r[0]), 'the surviving recipient is that address');
    },
    'sla_empty_config_yields_nothing' => function (): void {
        assertEquals([], SlaEscalation::recipientsFor('CRITICAL', '', ''), 'no config → no recipients');
    },
];

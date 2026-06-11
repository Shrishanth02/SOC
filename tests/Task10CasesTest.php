<?php
/**
 * Task 10 — Advanced Case Management unit tests (database-free).
 *
 * Covers the pure timeline-merge logic that reconstructs a single chronological
 * case timeline from heterogeneous activity streams.
 */
declare(strict_types=1);

use Spectranox\Modules\Cases\Manager;

return [
    'timeline_merges_and_sorts' => function (): void {
        $alerts = [
            ['at' => '2026-06-11 10:00:00', 'type' => 'alert', 'title' => 'Brute force'],
            ['at' => '2026-06-11 09:00:00', 'type' => 'alert', 'title' => 'Recon'],
        ];
        $notes = [['at' => '2026-06-11 09:30:00', 'type' => 'note', 'title' => 'analyst note']];
        $caseEvents = [['at' => '2026-06-11 08:00:00', 'type' => 'case', 'title' => 'Case opened']];

        $tl = Manager::mergeTimeline($caseEvents, $alerts, $notes);
        $times = array_column($tl, 'at');
        $sorted = $times; sort($sorted);
        assertEquals($sorted, $times, 'timeline is chronologically sorted');
        assertEquals('Case opened', $tl[0]['title'], 'earliest item first');
        assertEquals(4, count($tl), 'all items merged');
    },

    'timeline_skips_items_without_timestamp' => function (): void {
        $tl = Manager::mergeTimeline(
            [['type' => 'note', 'title' => 'no timestamp']],
            [['at' => '2026-06-11 10:00:00', 'type' => 'alert', 'title' => 'has timestamp']]
        );
        assertEquals(1, count($tl), 'item without "at" is skipped');
        assertEquals('has timestamp', $tl[0]['title']);
    },

    'timeline_normalizes_fields' => function (): void {
        $tl = Manager::mergeTimeline([['at' => '2026-06-11 10:00:00']]);
        assertEquals('event', $tl[0]['type'], 'type defaults to event');
        assertEquals('', $tl[0]['title'], 'title defaults to empty');
        assertEquals('', $tl[0]['detail'], 'detail defaults to empty');
    },
];

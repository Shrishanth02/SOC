<?php
declare(strict_types=1);

namespace Spectranox\Modules\Cases;

use Spectranox\Core\{DB, Ulid, Audit, Auth};

final class Manager
{
    public const STATUSES = ['new','triaged','investigating','containing','eradicating','recovering','closed'];

    /** SLA matrix by severity → due in N hours. */
    public const SLA_HOURS = ['CRITICAL' => 2, 'HIGH' => 8, 'MEDIUM' => 24, 'LOW' => 72, 'INFO' => 168];

    public static function create(string $tenantId, array $data): array
    {
        $id = Ulid::generate();
        $num = (int)DB::value("SELECT COALESCE(MAX(number),0) + 1 FROM cases WHERE tenant_id = :t", ['t' => $tenantId]);
        $sev = strtoupper((string)($data['severity'] ?? 'MEDIUM'));
        $slaH = self::SLA_HOURS[$sev] ?? 24;
        $row = [
            'id'             => $id,
            'tenant_id'      => $tenantId,
            'number'         => $num,
            'title'          => substr((string)($data['title'] ?? 'Untitled case'), 0, 255),
            'description'    => $data['description'] ?? null,
            'severity'       => $sev,
            'status'         => 'new',
            'priority'       => (int)($data['priority'] ?? 3),
            'assignee_id'    => $data['assignee_id'] ?? null,
            'reporter_id'    => $data['reporter_id'] ?? (Auth::user()['id'] ?? null),
            'classification' => $data['classification'] ?? null,
            'tlp'            => $data['tlp'] ?? 'amber',
            'sla_due_at'     => date('Y-m-d H:i:s', time() + $slaH * 3600),
            'tags'           => json_encode($data['tags'] ?? []),
        ];
        DB::insert('cases', $row);
        if (!empty($data['alert_ids'])) {
            foreach ((array)$data['alert_ids'] as $aid) self::attachAlert($tenantId, $id, $aid);
        }
        Audit::log('case.created', 'case', $id, 'success', ['number' => $num, 'severity' => $sev]);
        return $row;
    }

    /** Incident grouping window: related alerts within this window roll into ONE case. */
    public const INCIDENT_WINDOW_SECONDS = 86400; // 24h

    /**
     * Open-or-attach an INCIDENT case for an alert (enterprise "1 incident = 1 case").
     * Reuses an existing OPEN case with the same title (≈ detection/technique) for the
     * tenant within the incident window, attaching the alert to it; otherwise creates
     * one. This replaces the previous behaviour of creating a fresh case per alert hit
     * (the cause of case flooding). Analysts can still create extra cases manually.
     */
    public static function openIncidentCase(string $tenantId, array $alert, array $opts = []): array
    {
        $title = substr((string)($opts['title'] ?? ('Auto: ' . ($alert['title'] ?? 'alert'))), 0, 255);
        $sev   = strtoupper((string)($opts['severity'] ?? ($alert['severity'] ?? 'MEDIUM')));
        $alertId = (string)($alert['id'] ?? '');

        $existing = DB::first(
            "SELECT * FROM cases
              WHERE tenant_id = :t AND title = :ti AND status <> 'closed'
                AND opened_at > (NOW() - INTERVAL :w SECOND)
              ORDER BY opened_at DESC LIMIT 1",
            ['t' => $tenantId, 'ti' => $title, 'w' => self::INCIDENT_WINDOW_SECONDS]
        );
        if ($existing) {
            if ($alertId !== '') self::attachAlert($tenantId, $existing['id'], $alertId);
            Audit::log('case.incident_grouped', 'case', $existing['id'], 'success', ['alert_id' => $alertId, 'title' => $title]);
            return $existing;
        }
        return self::create($tenantId, [
            'title'       => $title,
            'severity'    => $sev,
            'description' => $opts['description'] ?? ($alert['description'] ?? ''),
            'alert_ids'   => $alertId !== '' ? [$alertId] : [],
        ]);
    }

    public static function attachAlert(string $tenantId, string $caseId, string $alertId): bool
    {
        $owns = DB::first("SELECT id FROM cases WHERE id = :c AND tenant_id = :t", ['c' => $caseId, 't' => $tenantId]);
        $ownsA = DB::first("SELECT id FROM alerts WHERE id = :a AND tenant_id = :t", ['a' => $alertId, 't' => $tenantId]);
        if (!$owns || !$ownsA) return false;
        DB::run("INSERT IGNORE INTO case_alerts (case_id, alert_id) VALUES (:c, :a)", ['c' => $caseId, 'a' => $alertId]);
        DB::run("UPDATE alerts SET case_id = :c WHERE id = :a AND tenant_id = :t", ['c' => $caseId, 'a' => $alertId, 't' => $tenantId]);
        Audit::log('case.alert_attached', 'case', $caseId, 'success', ['alert_id' => $alertId]);
        return true;
    }

    public static function addNote(string $tenantId, string $caseId, string $userId, string $body, string $visibility = 'internal'): string
    {
        $exists = DB::value("SELECT id FROM cases WHERE id=:c AND tenant_id=:t", ['c' => $caseId, 't' => $tenantId]);
        if (!$exists) throw new \RuntimeException('case_not_found');
        $id = Ulid::generate();
        DB::insert('case_notes', [
            'id' => $id, 'case_id' => $caseId, 'user_id' => $userId,
            'body' => $body, 'visibility' => $visibility,
        ]);
        Audit::log('case.note_added', 'case', $caseId, 'success');
        return $id;
    }

    public static function addEvidence(string $tenantId, string $caseId, string $userId, array $file): string
    {
        $exists = DB::value("SELECT id FROM cases WHERE id=:c AND tenant_id=:t", ['c' => $caseId, 't' => $tenantId]);
        if (!$exists) throw new \RuntimeException('case_not_found');

        $tmp = $file['tmp_name'] ?? '';
        if (!$tmp || !is_uploaded_file($tmp)) throw new \RuntimeException('upload_failed');

        $maxSize = 100 * 1024 * 1024;
        if (($file['size'] ?? 0) > $maxSize) throw new \RuntimeException('file_too_large');

        $sha = hash_file('sha256', $tmp);
        $safeName = preg_replace('/[^A-Za-z0-9._\-]/', '_', basename($file['name']));
        $relDir = "evidence/$tenantId/$caseId";
        $dir = BASE_PATH . '/storage/' . $relDir;
        if (!is_dir($dir)) mkdir($dir, 0750, true);
        $storagePath = "$relDir/" . substr($sha, 0, 12) . "_$safeName";
        $absPath = BASE_PATH . '/storage/' . $storagePath;
        if (!move_uploaded_file($tmp, $absPath)) throw new \RuntimeException('move_failed');
        @chmod($absPath, 0640);

        $finfo = new \finfo(FILEINFO_MIME_TYPE);
        $mime = $finfo->file($absPath) ?: 'application/octet-stream';

        $id = Ulid::generate();
        DB::insert('case_evidence', [
            'id'           => $id,
            'case_id'      => $caseId,
            'uploaded_by'  => $userId,
            'filename'     => $safeName,
            'storage_path' => $storagePath,
            'mime_type'    => $mime,
            'size_bytes'   => filesize($absPath) ?: 0,
            'sha256'       => $sha,
            'description'  => $file['description'] ?? null,
        ]);
        Audit::log('case.evidence_added', 'case', $caseId, 'success', ['sha256' => $sha, 'size' => filesize($absPath)]);
        return $id;
    }

    public static function update(string $tenantId, string $caseId, array $changes): bool
    {
        $allowed = ['status','severity','priority','assignee_id','classification','tlp','title','description','tags'];
        $clean = array_intersect_key($changes, array_flip($allowed));
        if (isset($clean['tags']) && is_array($clean['tags'])) $clean['tags'] = json_encode($clean['tags']);
        if (isset($clean['status']) && $clean['status'] === 'closed') {
            $clean['closed_at'] = date('Y-m-d H:i:s');
            $clean['closed_reason'] = $changes['closed_reason'] ?? null;
        }
        if (!$clean) return false;
        $n = DB::update('cases', $clean, ['id' => $caseId, 'tenant_id' => $tenantId]);
        if ($n) Audit::log('case.updated', 'case', $caseId, 'success', $clean);
        return $n > 0;
    }

    public static function list(string $tenantId, array $filters = []): array
    {
        $w = ['tenant_id = :t']; $p = ['t' => $tenantId];
        if (!empty($filters['status'])) { $w[] = 'status = :s'; $p['s'] = $filters['status']; }
        if (!empty($filters['severity'])) { $w[] = 'severity = :sv'; $p['sv'] = $filters['severity']; }
        if (!empty($filters['assignee'])) { $w[] = 'assignee_id = :a'; $p['a'] = $filters['assignee']; }
        $limit  = max(1, min(500, (int)($filters['limit'] ?? 100)));
        return DB::all("SELECT * FROM cases WHERE " . implode(' AND ', $w) .
                       " ORDER BY opened_at DESC LIMIT $limit", $p);
    }

    public static function find(string $tenantId, string $id): ?array
    {
        $c = DB::first("SELECT * FROM cases WHERE id = :i AND tenant_id = :t", ['i' => $id, 't' => $tenantId]);
        if (!$c) return null;
        $c['notes']    = DB::all("SELECT n.*, u.email FROM case_notes n LEFT JOIN users u ON u.id = n.user_id WHERE case_id = :c ORDER BY n.created_at ASC", ['c' => $id]);
        $c['evidence'] = DB::all("SELECT * FROM case_evidence WHERE case_id = :c ORDER BY created_at DESC", ['c' => $id]);
        $c['alerts']   = DB::all("SELECT a.* FROM alerts a JOIN case_alerts ca ON ca.alert_id = a.id WHERE ca.case_id = :c", ['c' => $id]);
        return $c;
    }

    // ---------- Timeline reconstruction (Task 10) ----------

    /**
     * Merge heterogeneous case activity into one chronological timeline.
     * Pure: takes pre-fetched item lists, returns a single sorted array. Each
     * input item must have an 'at' (datetime string) and the fields below.
     * @return array<int,array{at:string,type:string,title:string,detail:string}>
     */
    public static function mergeTimeline(array ...$streams): array
    {
        $merged = [];
        foreach ($streams as $stream) foreach ($stream as $item) {
            if (empty($item['at'])) continue;
            $merged[] = [
                'at'     => (string)$item['at'],
                'type'   => (string)($item['type'] ?? 'event'),
                'title'  => (string)($item['title'] ?? ''),
                'detail' => (string)($item['detail'] ?? ''),
            ];
        }
        usort($merged, fn($a, $b) => strtotime($a['at']) <=> strtotime($b['at']));
        return $merged;
    }

    /** Reconstruct a case timeline from its alerts, events, notes, and evidence. */
    public static function timeline(string $tenantId, string $caseId): array
    {
        $case = DB::first("SELECT id, opened_at, closed_at, title FROM cases WHERE id=:c AND tenant_id=:t", ['c' => $caseId, 't' => $tenantId]);
        if (!$case) return [];

        $caseEvents = [['at' => $case['opened_at'], 'type' => 'case', 'title' => 'Case opened', 'detail' => $case['title']]];
        if ($case['closed_at']) $caseEvents[] = ['at' => $case['closed_at'], 'type' => 'case', 'title' => 'Case closed', 'detail' => ''];

        $alerts = DB::all(
            "SELECT a.id, a.title, a.severity, a.first_seen, a.event_ids, a.mitre_technique
               FROM alerts a JOIN case_alerts ca ON ca.alert_id=a.id WHERE ca.case_id=:c",
            ['c' => $caseId]
        );
        $alertItems = []; $eventIds = [];
        foreach ($alerts as $a) {
            $alertItems[] = ['at' => $a['first_seen'], 'type' => 'alert', 'title' => $a['title'],
                             'detail' => $a['severity'] . ($a['mitre_technique'] ? ' · ' . $a['mitre_technique'] : '')];
            foreach (json_decode((string)($a['event_ids'] ?? '[]'), true) ?: [] as $eid) if ($eid) $eventIds[] = $eid;
        }
        $eventItems = [];
        if ($eventIds) {
            $eventIds = array_slice(array_values(array_unique($eventIds)), 0, 200);
            $in = implode(',', array_fill(0, count($eventIds), '?'));
            foreach (DB::all("SELECT occurred_at, category, action, message, src_ip FROM events WHERE id IN ($in) ORDER BY occurred_at ASC", $eventIds) as $e) {
                $eventItems[] = ['at' => $e['occurred_at'], 'type' => 'event',
                                 'title' => trim(($e['category'] ?? '') . ' ' . ($e['action'] ?? '')),
                                 'detail' => $e['message'] ?? ($e['src_ip'] ?? '')];
            }
        }
        $notes = array_map(fn($n) => ['at' => $n['created_at'], 'type' => 'note', 'title' => 'Note by ' . ($n['email'] ?? 'analyst'), 'detail' => $n['body']],
            DB::all("SELECT n.created_at, n.body, u.email FROM case_notes n LEFT JOIN users u ON u.id=n.user_id WHERE n.case_id=:c", ['c' => $caseId]));
        $evidence = array_map(fn($e) => ['at' => $e['created_at'], 'type' => 'evidence', 'title' => 'Evidence: ' . $e['filename'], 'detail' => $e['sha256']],
            DB::all("SELECT created_at, filename, sha256 FROM case_evidence WHERE case_id=:c", ['c' => $caseId]));

        return self::mergeTimeline($caseEvents, $alertItems, $eventItems, $notes, $evidence);
    }

    /** Aggregate ATT&CK techniques/tactics from a case's attached alerts; persist. */
    public static function attackMapping(string $tenantId, string $caseId): array
    {
        $rows = DB::all(
            "SELECT a.mitre_tactic, a.mitre_technique, COUNT(*) c
               FROM alerts a JOIN case_alerts ca ON ca.alert_id=a.id
              WHERE ca.case_id=:c AND a.mitre_technique IS NOT NULL AND a.mitre_technique<>''
              GROUP BY a.mitre_tactic, a.mitre_technique ORDER BY c DESC",
            ['c' => $caseId]
        );
        $techniques = [];
        foreach ($rows as $r) {
            $techniques[] = ['tactic' => $r['mitre_tactic'], 'technique' => $r['mitre_technique'], 'count' => (int)$r['c']];
        }
        try {
            DB::run("UPDATE cases SET mitre_techniques=:m WHERE id=:c AND tenant_id=:t",
                    ['m' => json_encode($techniques), 'c' => $caseId, 't' => $tenantId]);
        } catch (\Throwable $e) { /* column absent on unmigrated installs */ }
        return $techniques;
    }

    // ---------- Case-to-case linking (Task 10) ----------

    public static function linkCase(string $tenantId, string $caseId, string $linkedCaseId, string $relation = 'related', ?string $note = null): bool
    {
        if ($caseId === $linkedCaseId) return false;
        $a = DB::value("SELECT id FROM cases WHERE id=:i AND tenant_id=:t", ['i' => $caseId, 't' => $tenantId]);
        $b = DB::value("SELECT id FROM cases WHERE id=:i AND tenant_id=:t", ['i' => $linkedCaseId, 't' => $tenantId]);
        if (!$a || !$b) return false;
        DB::run("INSERT IGNORE INTO case_links (case_id, linked_case_id, relation, note, created_by) VALUES (:c,:l,:r,:n,:u)",
                ['c' => $caseId, 'l' => $linkedCaseId, 'r' => $relation, 'n' => $note, 'u' => Auth::user()['id'] ?? null]);
        Audit::log('case.linked', 'case', $caseId, 'success', ['linked' => $linkedCaseId, 'relation' => $relation]);
        return true;
    }

    public static function unlinkCase(string $tenantId, string $caseId, string $linkedCaseId): bool
    {
        $owns = DB::value("SELECT id FROM cases WHERE id=:i AND tenant_id=:t", ['i' => $caseId, 't' => $tenantId]);
        if (!$owns) return false;
        $n = DB::run("DELETE FROM case_links WHERE case_id=:c AND linked_case_id=:l", ['c' => $caseId, 'l' => $linkedCaseId])->rowCount();
        return $n > 0;
    }

    /** Linked cases (both directions). */
    public static function links(string $tenantId, string $caseId): array
    {
        return DB::all(
            "SELECT cl.relation, cl.note, c.id, c.number, c.title, c.severity, c.status
               FROM case_links cl JOIN cases c ON c.id = cl.linked_case_id
              WHERE cl.case_id = :c AND c.tenant_id = :t
             UNION
             SELECT cl.relation, cl.note, c.id, c.number, c.title, c.severity, c.status
               FROM case_links cl JOIN cases c ON c.id = cl.case_id
              WHERE cl.linked_case_id = :c2 AND c.tenant_id = :t2",
            ['c' => $caseId, 't' => $tenantId, 'c2' => $caseId, 't2' => $tenantId]
        );
    }

    public static function metrics(string $tenantId): array
    {
        return [
            'open'        => (int)DB::value("SELECT COUNT(*) FROM cases WHERE tenant_id=:t AND status NOT IN ('closed')", ['t' => $tenantId]),
            'overdue'     => (int)DB::value("SELECT COUNT(*) FROM cases WHERE tenant_id=:t AND status NOT IN ('closed') AND sla_due_at < NOW()", ['t' => $tenantId]),
            'avg_mttr_h'  => (float)DB::value("SELECT AVG(TIMESTAMPDIFF(MINUTE, opened_at, closed_at)/60) FROM cases WHERE tenant_id=:t AND closed_at IS NOT NULL AND closed_at >= NOW() - INTERVAL 30 DAY", ['t' => $tenantId]),
            'closed_30d'  => (int)DB::value("SELECT COUNT(*) FROM cases WHERE tenant_id=:t AND closed_at >= NOW() - INTERVAL 30 DAY", ['t' => $tenantId]),
        ];
    }
}

<?php
declare(strict_types=1);

namespace Spectranox\Modules\Playbooks;

use Spectranox\Core\{DB, Ulid, Logger, Audit, Sigma, Tenant};

/**
 * Playbook engine.
 *
 * Playbook YAML/JSON shape:
 * {
 *   trigger: { type: 'alert', filter: { severity: ['HIGH','CRITICAL'] } },
 *   graph: [
 *     { id: 's1', action: 'enrich_ip', input: { ip: '${alert.entities.ips.0}' } },
 *     { id: 's2', action: 'ai_summarize', input: { alert_id: '${alert.id}' } },
 *     { id: 's3', action: 'block_ip', input: { ip: '${alert.entities.ips.0}', ttl_minutes: 60 } },
 *     { id: 's4', action: 'notify_slack', input: { message: '${steps.s2.output.text}' } }
 *   ]
 * }
 */
final class Engine
{
    public static function triggerForAlert(array $alert): void
    {
        $pbs = DB::all("SELECT * FROM playbooks WHERE enabled = 1 AND (tenant_id IS NULL OR tenant_id = :t)", ['t' => $alert['tenant_id']]);
        foreach ($pbs as $pb) {
            $trigger = json_decode((string)$pb['trigger_json'], true) ?: [];
            if (($trigger['type'] ?? '') !== 'alert') continue;
            if (!self::filterMatches($trigger['filter'] ?? [], $alert)) continue;

            self::enqueueRun($pb, ['alert' => $alert], 'alert');
        }
    }

    public static function enqueueRun(array $playbook, array $context, string $triggeredBy = 'manual', ?string $tenantId = null): string
    {
        // Resolve the owning tenant. A GLOBAL/shared playbook (tenant_id IS NULL)
        // run manually has no alert context, so fall back to the explicit
        // $tenantId (request scope) and finally the ambient Tenant::current().
        // playbook_runs.tenant_id is NOT NULL — never insert null.
        $tenant = $playbook['tenant_id']
            ?? ($context['alert']['tenant_id'] ?? null)
            ?? $tenantId
            ?? Tenant::current();
        if ($tenant === null) {
            throw new \RuntimeException('Cannot enqueue playbook run: no tenant context resolved.');
        }

        $id = Ulid::generate();
        DB::insert('playbook_runs', [
            'id'           => $id,
            'playbook_id'  => $playbook['id'],
            'tenant_id'    => $tenant,
            'alert_id'     => $context['alert']['id'] ?? null,
            'case_id'      => $context['case']['id']  ?? null,
            'triggered_by' => $triggeredBy,
            'status'       => 'queued',
            'context'      => json_encode($context),
            'steps_state'  => json_encode([]),
        ]);
        Audit::log('playbook.queued', 'playbook', $playbook['id'], 'success', ['run_id' => $id]);
        return $id;
    }

    public static function runQueued(int $max = 25): int
    {
        $runs = DB::all("SELECT pr.*, pb.graph_json, pb.name AS pb_name FROM playbook_runs pr JOIN playbooks pb ON pb.id = pr.playbook_id WHERE pr.status = 'queued' LIMIT $max");
        $count = 0;
        foreach ($runs as $run) {
            self::execute($run);
            $count++;
        }
        return $count;
    }

    private static function execute(array $run): void
    {
        DB::update('playbook_runs', ['status' => 'running', 'started_at' => date('Y-m-d H:i:s')], ['id' => $run['id']]);

        $graph = json_decode((string)$run['graph_json'], true) ?: [];
        $ctx   = json_decode((string)$run['context'], true) ?: [];
        $state = ['steps' => []];

        try {
            foreach ($graph as $step) {
                $sid = $step['id'] ?? 's' . count($state['steps']);
                $action = $step['action'] ?? '';
                $input  = self::resolveInputs($step['input'] ?? [], $ctx, $state);
                $output = Actions::run($action, $input, $ctx);
                $state['steps'][$sid] = ['action' => $action, 'output' => $output, 'at' => date('c')];
                if (!empty($step['stop_on_failure']) && isset($output['error'])) {
                    throw new \RuntimeException("Step $sid failed: " . $output['error']);
                }
            }
            DB::update('playbook_runs', ['status' => 'succeeded', 'finished_at' => date('Y-m-d H:i:s'), 'steps_state' => json_encode($state)], ['id' => $run['id']]);
            Audit::log('playbook.succeeded', 'playbook', $run['playbook_id'], 'success', ['run_id' => $run['id']]);
        } catch (\Throwable $e) {
            DB::update('playbook_runs', ['status' => 'failed', 'finished_at' => date('Y-m-d H:i:s'), 'error_message' => $e->getMessage(), 'steps_state' => json_encode($state)], ['id' => $run['id']]);
            Audit::log('playbook.failed', 'playbook', $run['playbook_id'], 'failure', ['run_id' => $run['id'], 'err' => $e->getMessage()]);
            Logger::warn('playbook_failed', ['run' => $run['id'], 'err' => $e->getMessage()]);
        }
    }

    private static function resolveInputs(array $input, array $ctx, array $state): array
    {
        $resolve = function ($v) use (&$resolve, $ctx, $state) {
            if (is_array($v)) { foreach ($v as $k => $vv) $v[$k] = $resolve($vv); return $v; }
            if (!is_string($v)) return $v;
            return preg_replace_callback('/\$\{([^}]+)\}/', function ($m) use ($ctx, $state) {
                $parts = explode('.', $m[1]);
                $root = array_shift($parts);
                $cur = $root === 'steps' ? $state['steps'] : ($ctx[$root] ?? null);
                foreach ($parts as $p) {
                    if (is_array($cur) && array_key_exists($p, $cur)) $cur = $cur[$p];
                    elseif (is_array($cur) && ctype_digit($p))        $cur = $cur[(int)$p] ?? null;
                    else return $m[0];
                }
                return is_scalar($cur) ? (string)$cur : json_encode($cur);
            }, $v);
        };
        return $resolve($input);
    }

    private static function filterMatches(array $filter, array $alert): bool
    {
        foreach ($filter as $field => $allowed) {
            $val = $alert[$field] ?? null;
            $allowed = (array)$allowed;
            if (!in_array($val, $allowed, true)) return false;
        }
        return true;
    }
}

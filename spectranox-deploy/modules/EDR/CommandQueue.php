<?php
declare(strict_types=1);

namespace Spectranox\Modules\EDR;

use Spectranox\Core\{DB, Ulid, Audit, Auth};

/**
 * Outbound command queue for endpoint agents. Agents long-poll
 * GET /api/v1/agent/commands and POST back results.
 */
final class CommandQueue
{
    public const VALID = ['isolate','unisolate','kill_process','quarantine_file','delete_file','collect_artifact','run_yara','memory_dump','update_agent','shutdown','custom'];

    public static function queue(string $tenantId, string $assetId, string $command, array $args = [], int $ttlMinutes = 60): string
    {
        if (!in_array($command, self::VALID, true)) throw new \InvalidArgumentException('invalid_command');
        $id = Ulid::generate();
        DB::insert('agent_commands', [
            'id'         => $id,
            'tenant_id'  => $tenantId,
            'asset_id'   => $assetId,
            'issued_by'  => Auth::user()['id'] ?? null,
            'command'    => $command,
            'args'       => json_encode($args),
            'status'     => 'pending',
            'expires_at' => date('Y-m-d H:i:s', time() + $ttlMinutes * 60),
        ]);

        if ($command === 'isolate') {
            DB::update('assets', ['agent_status' => 'isolated'], ['id' => $assetId, 'tenant_id' => $tenantId]);
        }
        if ($command === 'unisolate') {
            DB::update('assets', ['agent_status' => 'online'], ['id' => $assetId, 'tenant_id' => $tenantId]);
        }

        Audit::log('edr.command_queued', 'asset', $assetId, 'success', ['command' => $command, 'args' => $args, 'cmd_id' => $id]);
        return $id;
    }

    public static function poll(string $tenantId, string $assetId): array
    {
        $rows = DB::all(
            "SELECT id, command, args, issued_at FROM agent_commands
              WHERE tenant_id=:t AND asset_id=:a AND status='pending' AND expires_at > NOW()
              ORDER BY issued_at ASC LIMIT 20",
            ['t' => $tenantId, 'a' => $assetId]
        );
        if ($rows) {
            $ids = array_column($rows, 'id');
            $in = implode(',', array_fill(0, count($ids), '?'));
            $st = DB::pdo()->prepare(
                "UPDATE agent_commands SET status='sent', delivered_at=NOW()
                  WHERE tenant_id = ? AND status='pending' AND id IN ($in)"
            );
            $st->execute(array_merge([$tenantId], $ids));
        }
        return $rows;
    }

    public static function ack(string $tenantId, string $cmdId, array $result, bool $success): bool
    {
        $n = DB::update('agent_commands', [
            'status'       => $success ? 'succeeded' : 'failed',
            'result'       => json_encode($result),
            'completed_at' => date('Y-m-d H:i:s'),
        ], ['id' => $cmdId, 'tenant_id' => $tenantId]);
        if ($n) Audit::log('edr.command_completed', 'command', $cmdId, $success ? 'success' : 'failure', $result);
        return $n > 0;
    }

    public static function expireOld(): int
    {
        return DB::run("UPDATE agent_commands SET status='expired' WHERE status IN ('pending','sent') AND expires_at < NOW()")->rowCount();
    }
}

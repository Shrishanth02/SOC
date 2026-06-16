<?php
use Spectranox\Core\Auth;
Auth::requireAuth();
$pageTitle = 'Blocklist';
$role = Auth::user()['role'] ?? '';
$canUnblock = in_array($role, ['responder', 'engineer', 'tenant_admin', 'super_admin'], true);
$isSuper = $role === 'super_admin';
ob_start();
?>
<div x-data="blocklist(<?= $canUnblock ? 'true' : 'false' ?>, <?= $isSuper ? 'true' : 'false' ?>)" x-init="load()" class="space-y-4">

  <div class="flex items-center justify-between">
    <div>
      <h2 class="text-lg font-bold text-white">Blocklist</h2>
      <p class="text-sm text-slate-500">Active IP blocks enforced at the client sensors. Blocks expire automatically; remove early with Unblock.</p>
    </div>
    <button @click="load()" class="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs rounded-lg">Refresh</button>
  </div>

  <div class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
    <table class="w-full text-sm">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500"><tr>
        <th class="text-left px-4 py-3">Blocked IP</th>
        <?php if ($isSuper): ?><th class="text-left">Client</th><?php endif; ?>
        <th class="text-left">Reason</th><th class="text-left">Blocked</th><th class="text-left">Expires</th><th class="text-right pr-4">Action</th>
      </tr></thead>
      <tbody class="divide-y divide-slate-800">
        <template x-for="b in blocks" :key="b.tenant_id + '|' + b.ip_address">
          <tr class="hover:bg-slate-800/30">
            <td class="px-4 py-3 font-mono text-cyan-300" x-text="b.ip_address"></td>
            <?php if ($isSuper): ?><td class="text-[11px] font-semibold text-fuchsia-300" x-text="b.client || '—'"></td><?php endif; ?>
            <td class="text-slate-400 text-xs" x-text="b.reason || '—'"></td>
            <td class="font-mono text-[11px] text-slate-500" x-text="(b.blocked_at||'').substring(0,16)"></td>
            <td class="font-mono text-[11px]" :class="b.expires_at ? 'text-amber-400' : 'text-slate-500'" x-text="b.expires_at ? b.expires_at.substring(0,16) : 'never'"></td>
            <td class="text-right pr-4">
              <?php if ($canUnblock): ?>
                <button @click="unblock(b)" class="text-[10px] px-2 py-1 bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-300 border border-emerald-500/30 rounded">Unblock</button>
              <?php else: ?>
                <span class="text-[10px] text-slate-600">—</span>
              <?php endif; ?>
            </td>
          </tr>
        </template>
        <tr x-show="blocks.length === 0"><td colspan="<?= $isSuper ? 6 : 5 ?>" class="text-center py-12 text-slate-500">No active IP blocks.</td></tr>
      </tbody>
    </table>
  </div>
</div>

<script>
function blocklist(canUnblock, isSuper) {
  return {
    blocks: [], canUnblock, isSuper,
    async load() {
      try { const r = await fetch('/api/v1/blocklist/list', {credentials:'same-origin'}); const j = r.ok ? await r.json() : {}; this.blocks = j.blocks || []; } catch(e) {}
    },
    async unblock(b) {
      if (!confirm('Unblock ' + b.ip_address + '?\n\nThis removes the block immediately; the IP can reach the site again.')) return;
      const r = await fetch('/api/v1/blocklist/unblock', { method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({ ip: b.ip_address, tenant_id: b.tenant_id }) });
      const j = r.ok ? await r.json().catch(()=>({})) : {};
      if (r.ok && j.ok) this.load(); else alert('Failed: ' + (j.error || r.status));
    },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

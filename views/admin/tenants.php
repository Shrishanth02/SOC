<?php
use Spectranox\Core\{Auth, DB, Tenant}; Auth::requireAuth(); Auth::require('admin.tenants');
$pageTitle = 'Clients';
$selfTid = Tenant::current();
// The operator's own (platform) tenant is infrastructure, not a client — hide it
// from the Clients list. Use the logged-in user's HOME tenant so it stays hidden
// even when a super_admin switches into a client's context.
$homeTid = Auth::user()['tenant_id'] ?? $selfTid;
$tenants = DB::all("SELECT id, slug, name, tier, status, created_at FROM tenants WHERE id <> :h ORDER BY created_at DESC", ['h' => (string)$homeTid]);
foreach ($tenants as &$t) {
    $t['key_count']   = (int)DB::value("SELECT COUNT(*) FROM api_keys WHERE tenant_id = :t", ['t' => $t['id']]);
    $t['open_alerts'] = (int)DB::value("SELECT COUNT(*) FROM alerts   WHERE tenant_id = :t AND status = 'open'", ['t' => $t['id']]);
}
unset($t);
ob_start();
?>
<div x-data="clientsAdmin()" class="space-y-4">

  <div class="flex items-center justify-between">
    <div>
      <h2 class="text-lg font-bold text-white">Clients</h2>
      <p class="text-sm text-slate-500">Each client is an isolated tenant with its own data, alerts, and sensor key.</p>
    </div>
    <button @click="open = true" class="px-4 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-sm font-bold rounded-lg flex items-center gap-2">
      <svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24"><path d="M12 5v14M5 12h14"/></svg>
      New Client
    </button>
  </div>

  <div class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
    <table class="w-full text-sm">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500"><tr>
        <th class="text-left px-4 py-3">Client</th><th class="text-left">Slug</th><th class="text-left">Tier</th>
        <th class="text-center">Keys</th><th class="text-center">Open alerts</th><th class="text-left">Status</th><th class="text-right">Created</th><th class="text-right pr-4">Actions</th>
      </tr></thead>
      <tbody class="divide-y divide-slate-800">
        <?php foreach ($tenants as $t): $isSelf = ($t['id'] === $selfTid); ?>
          <tr class="hover:bg-slate-800/30">
            <td class="px-4 py-3 font-semibold text-white"><?= htmlspecialchars((string)$t['name']) ?><?php if ($isSelf): ?> <span class="text-[9px] px-1.5 py-0.5 rounded bg-slate-700 text-slate-300 uppercase">you</span><?php endif; ?></td>
            <td class="font-mono text-cyan-400 text-[11px]"><?= htmlspecialchars((string)$t['slug']) ?></td>
            <td class="uppercase text-[11px] text-slate-400"><?= htmlspecialchars((string)$t['tier']) ?></td>
            <td class="text-center font-mono text-slate-300"><?= (int)$t['key_count'] ?></td>
            <td class="text-center font-mono <?= (int)$t['open_alerts'] > 0 ? 'text-amber-400' : 'text-slate-500' ?>"><?= (int)$t['open_alerts'] ?></td>
            <td><span class="px-2 py-0.5 rounded text-[10px] font-bold uppercase <?= $t['status']==='active'?'bg-emerald-500/20 text-emerald-300':'bg-slate-700 text-slate-400' ?>"><?= htmlspecialchars((string)$t['status']) ?></span></td>
            <td class="text-right font-mono text-[11px] text-slate-500"><?= htmlspecialchars(substr((string)$t['created_at'],0,10)) ?></td>
            <td class="text-right pr-4">
              <?php if ($isSelf): ?>
                <span class="text-[10px] text-slate-600">—</span>
              <?php else: ?>
                <button @click="del('<?= htmlspecialchars((string)$t['id']) ?>', '<?= htmlspecialchars(addslashes((string)$t['name'])) ?>')" class="text-[10px] px-2 py-1 bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 border border-rose-500/30 rounded">Delete</button>
              <?php endif; ?>
            </td>
          </tr>
        <?php endforeach; ?>
      </tbody>
    </table>
  </div>

  <!-- New Client modal -->
  <div x-show="open" x-cloak class="fixed inset-0 z-50 grid place-items-center bg-black/60 p-4" @click.self="open=false">
    <div class="bg-slate-900 border border-slate-700 rounded-xl w-full max-w-lg p-6 space-y-4">
      <template x-if="!created">
        <div class="space-y-4">
          <div class="text-lg font-bold text-white">Onboard a new client</div>
          <label class="block"><div class="text-[10px] uppercase tracking-widest text-slate-500 mb-1">Client name</div>
            <input x-model="name" type="text" placeholder="Acme Corp" class="w-full bg-slate-800 border border-slate-700 rounded px-3 py-2 text-sm focus:outline-none focus:border-cyan-500"></label>
          <label class="block"><div class="text-[10px] uppercase tracking-widest text-slate-500 mb-1">Tier</div>
            <select x-model="tier" class="w-full bg-slate-800 border border-slate-700 rounded px-3 py-2 text-sm">
              <option value="enterprise">Enterprise</option><option value="pro">Pro</option><option value="free">Free</option>
            </select></label>
          <div class="flex justify-end gap-2 pt-2">
            <button @click="open=false" class="px-3 py-2 text-xs bg-slate-800 hover:bg-slate-700 text-slate-300 rounded">Cancel</button>
            <button @click="create()" :disabled="busy || !name.trim()" class="px-4 py-2 text-xs font-bold bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 rounded" x-text="busy?'Creating…':'Create client'"></button>
          </div>
        </div>
      </template>
      <template x-if="created">
        <div class="space-y-3">
          <div class="text-lg font-bold text-emerald-300">Client created</div>
          <div class="text-sm text-slate-300"><span class="font-bold" x-text="created.name"></span> is ready. <span class="text-amber-300">Copy this sensor key now — it's shown only once.</span></div>
          <div class="bg-slate-950 border border-slate-700 rounded p-3 font-mono text-xs text-cyan-300 break-all" x-text="created.api_key"></div>
          <div class="text-[11px] text-slate-500">Paste into that client's <span class="font-mono">spectranox_sensor.php</span>:</div>
          <div class="bg-slate-950 border border-slate-700 rounded p-3 font-mono text-xs text-slate-200 break-all" x-text="created.snippet"></div>
          <div class="flex justify-end gap-2 pt-1">
            <button @click="copyKey()" class="px-3 py-2 text-xs bg-slate-800 hover:bg-slate-700 text-slate-200 rounded">Copy key</button>
            <button @click="location.reload()" class="px-4 py-2 text-xs font-bold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded">Done</button>
          </div>
        </div>
      </template>
    </div>
  </div>
</div>

<style>[x-cloak]{display:none!important}</style>
<script>
function clientsAdmin() {
  return {
    open: false, busy: false, created: null, name: '', tier: 'enterprise',
    async create() {
      this.busy = true;
      try {
        const r = await fetch('/api/v1/clients.php?action=create', { method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({ name: this.name.trim(), tier: this.tier }) });
        const j = await r.json();
        if (r.ok && j.api_key) this.created = j; else alert('Failed: ' + (j.error || r.status));
      } catch (e) { alert('Request failed: ' + e.message); }
      this.busy = false;
    },
    copyKey() { navigator.clipboard.writeText(this.created.api_key); },
    async del(id, name) {
      if (!confirm('Delete client "' + name + '"?\n\nThis permanently removes ALL their data (events, alerts, cases, keys). This cannot be undone.')) return;
      const r = await fetch('/api/v1/clients.php?action=delete&id=' + encodeURIComponent(id), { method:'POST', headers:{'x-csrf-token':window.CSRF}, credentials:'same-origin' });
      const j = r.ok ? await r.json().catch(()=>({})) : {};
      if (r.ok && j.deleted) location.reload(); else alert('Delete failed: ' + (j.reason || j.error || r.status));
    },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

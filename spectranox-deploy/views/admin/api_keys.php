<?php
use Spectranox\Core\Auth; Auth::requireAuth(); Auth::require('admin.api_keys');
$pageTitle = 'API Keys';
ob_start();
?>
<div x-data="keys()" x-init="load()" class="space-y-4">
  <div class="flex justify-between items-center">
    <div class="text-sm text-slate-400">API keys for ingestion and agents. Only prefix is stored; secret is shown once on creation.</div>
    <button @click="create()" class="bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold px-3 py-1.5 rounded text-xs">+ Issue key</button>
  </div>
  <div class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
    <table class="w-full text-sm">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500"><tr>
        <th class="text-left px-4 py-3">Name</th><th class="text-left">Prefix</th><th class="text-left">Scopes</th><th class="text-left">Last used</th><th class="text-left">Status</th>
      </tr></thead>
      <tbody class="divide-y divide-slate-800">
        <template x-for="k in items" :key="k.id">
          <tr>
            <td class="px-4 py-3 text-white" x-text="k.name"></td>
            <td class="font-mono text-cyan-400 text-xs" x-text="k.prefix + '.****'"></td>
            <td class="text-xs text-slate-400" x-text="k.scopes"></td>
            <td class="text-[11px] font-mono text-slate-500" x-text="k.last_used_at || '—'"></td>
            <td><span :class="k.revoked_at ? 'text-rose-400' : 'text-emerald-400'" x-text="k.revoked_at ? 'revoked' : 'active'"></span></td>
          </tr>
        </template>
      </tbody>
    </table>
  </div>
</div>
<script>
function keys() {
  return {
    items: [],
    async load() { this.items = (await (await fetch('/api/v1/admin/api-keys',{credentials:'same-origin'})).json()).data || []; },
    async create() {
      const name = prompt('Name (e.g. "Production sensor")?'); if (!name) return;
      const r = await fetch('/api/v1/admin/api-keys', {method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({name, scopes:['events:write','agent:report']})});
      const j = await r.json();
      prompt('Save this key now. It will not be shown again:', j.api_key);
      this.load();
    },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

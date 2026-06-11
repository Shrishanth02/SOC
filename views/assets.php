<?php
use Spectranox\Core\Auth; Auth::requireAuth();
$pageTitle = 'Assets';
ob_start();
?>
<div x-data="assets()" x-init="load()" @spx-refresh.window="load()" class="space-y-4">
  <div class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
    <table class="w-full text-sm">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500"><tr>
        <th class="text-left px-4 py-3">Host</th><th class="text-left">IP</th><th class="text-left">OS</th><th class="text-left">Agent</th><th class="text-left">Status</th><th class="text-right">Last seen</th><th></th>
      </tr></thead>
      <tbody class="divide-y divide-slate-800">
        <template x-for="a in items" :key="a.id">
          <tr>
            <td class="px-4 py-3 font-semibold text-white" x-text="a.hostname"></td>
            <td class="font-mono text-xs text-slate-400" x-text="a.ip_primary"></td>
            <td x-text="(a.os_name || '') + ' ' + (a.os_version || '')"></td>
            <td class="font-mono text-xs" x-text="a.agent_version || '—'"></td>
            <td><span :class="statusClass(a.agent_status)" class="px-2 py-0.5 rounded text-[10px] uppercase font-bold" x-text="a.agent_status"></span></td>
            <td class="text-right text-[11px] font-mono text-slate-500" x-text="a.last_seen"></td>
            <td class="text-right pr-4">
              <button @click="isolate(a.id)" x-show="a.agent_status!=='isolated'" class="text-xs bg-rose-500/20 text-rose-300 hover:bg-rose-500/30 px-2 py-1 rounded border border-rose-500/20">Isolate</button>
              <button @click="unisolate(a.id)" x-show="a.agent_status==='isolated'" class="text-xs bg-emerald-500/20 text-emerald-300 hover:bg-emerald-500/30 px-2 py-1 rounded border border-emerald-500/20">Release</button>
            </td>
          </tr>
        </template>
      </tbody>
    </table>
  </div>
</div>
<script>
function assets() {
  return {
    items: [],
    async load() { this.items = (await (await fetch('/api/v1/assets',{credentials:'same-origin'})).json()).data || []; },
    async isolate(id)   { await fetch('/api/v1/assets/'+id+'/command', {method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({command:'isolate'})}); this.load(); },
    async unisolate(id) { await fetch('/api/v1/assets/'+id+'/command', {method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({command:'unisolate'})}); this.load(); },
    statusClass(s) { return {online:'bg-emerald-500/20 text-emerald-300',offline:'bg-slate-700 text-slate-400',isolated:'bg-rose-500/20 text-rose-300',stale:'bg-amber-500/20 text-amber-300',never:'bg-slate-700 text-slate-500'}[s] || 'bg-slate-700 text-slate-300'; },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

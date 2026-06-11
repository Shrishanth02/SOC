<?php
use Spectranox\Core\Auth;
Auth::requireAuth();
$pageTitle = 'Endpoints';
ob_start();
?>
<div x-data="endpoints()" x-init="load()" @spx-refresh.window="load()" class="space-y-4">

  <div class="bg-slate-900/40 border border-slate-800 rounded-xl px-4 py-2.5 text-[11px] text-slate-400">
    Endpoints are servers/workstations running the Spectranox <b>EDR agent</b> (separate from the web sensor). Install the agent on a host to manage it here — isolate it, collect forensic artifacts, run commands.
  </div>

  <div class="grid grid-cols-2 md:grid-cols-5 gap-3">
    <div class="bg-emerald-500/10 border border-emerald-500/20 rounded-xl p-4"><div class="text-[10px] uppercase tracking-widest text-slate-500">Online</div><div class="text-3xl font-extrabold text-emerald-300 mt-1" x-text="counts.online ?? 0"></div></div>
    <div class="bg-amber-500/10 border border-amber-500/20 rounded-xl p-4"><div class="text-[10px] uppercase tracking-widest text-slate-500">Stale</div><div class="text-3xl font-extrabold text-amber-300 mt-1" x-text="counts.stale ?? 0"></div></div>
    <div class="bg-rose-500/10 border border-rose-500/20 rounded-xl p-4"><div class="text-[10px] uppercase tracking-widest text-slate-500">Isolated</div><div class="text-3xl font-extrabold text-rose-300 mt-1" x-text="counts.isolated ?? 0"></div></div>
    <div class="bg-slate-700/30 border border-slate-700 rounded-xl p-4"><div class="text-[10px] uppercase tracking-widest text-slate-500">Offline</div><div class="text-3xl font-extrabold text-slate-300 mt-1" x-text="counts.offline ?? 0"></div></div>
    <div class="bg-cyan-500/10 border border-cyan-500/20 rounded-xl p-4"><div class="text-[10px] uppercase tracking-widest text-slate-500">Total agents</div><div class="text-3xl font-extrabold text-cyan-300 mt-1" x-text="items.length"></div></div>
  </div>

  <div class="flex flex-wrap items-center gap-2 bg-slate-900/60 border border-slate-800 rounded-xl p-3">
    <input x-model="q" @input="filter()" type="text" placeholder="Search hostname or IP…" class="bg-slate-800 border border-slate-700 rounded px-3 py-1.5 text-xs flex-1 min-w-[200px]">
    <select x-model="filterOs" @change="filter()" class="bg-slate-800 border border-slate-700 rounded px-2 py-1.5 text-xs"><option value="">All OS</option><option>Windows</option><option>Linux</option><option>macOS</option></select>
    <select x-model="filterStatus" @change="filter()" class="bg-slate-800 border border-slate-700 rounded px-2 py-1.5 text-xs"><option value="">All statuses</option><option>online</option><option>stale</option><option>isolated</option><option>offline</option></select>
    <div class="flex-1"></div>
    <button @click="bulkIsolate()" :disabled="selected.size === 0" :class="selected.size === 0 ? 'opacity-40' : ''" class="text-xs bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 border border-rose-500/30 rounded px-3 py-1.5 font-bold">Isolate selected (<span x-text="selected.size"></span>)</button>
    <button @click="exportCsv()" class="text-xs bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 rounded px-3 py-1.5">Export CSV</button>
    <button @click="installerLink()" class="text-xs bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 border border-cyan-500/30 rounded px-3 py-1.5">+ Add endpoint</button>
  </div>

  <div class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
    <table class="w-full text-sm">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500"><tr>
        <th class="px-3 py-2 w-8"><input type="checkbox" @change="toggleAll($event)" class="rounded"></th>
        <th class="text-left">Hostname</th><th class="text-left">IP</th><th class="text-left">OS</th><th class="text-left">Agent</th><th class="text-left">Status</th><th class="text-right">Last seen</th><th class="text-right pr-4">Actions</th>
      </tr></thead>
      <tbody class="divide-y divide-slate-800">
        <template x-for="a in filtered" :key="a.id">
          <tr class="hover:bg-slate-800/30">
            <td class="px-3 py-2.5"><input type="checkbox" :checked="selected.has(a.id)" @change="toggleOne(a.id)" class="rounded"></td>
            <td class="font-semibold text-white" x-text="a.hostname || '—'"></td>
            <td class="font-mono text-xs text-slate-400" x-text="a.ip_primary || '—'"></td>
            <td><span class="inline-flex items-center gap-1.5"><span class="w-1.5 h-1.5 rounded-full" :class="osColor(a.os_name)"></span><span x-text="(a.os_name || '?') + ' ' + (a.os_version || '')"></span></span></td>
            <td class="font-mono text-xs" x-text="a.agent_version || '—'"></td>
            <td><span :class="statusClass(a.agent_status)" class="px-2 py-0.5 rounded text-[10px] uppercase font-bold" x-text="a.agent_status || 'never'"></span></td>
            <td class="text-right text-[11px] font-mono text-slate-500" x-text="formatTime(a.last_seen)"></td>
            <td class="text-right pr-4 space-x-1">
              <button @click="cmd(a.id, 'collect_artifact', 'Artifact collection')" title="Collect forensic artifacts from this host" class="text-[10px] px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700">Collect</button>
              <button @click="isolate(a.id)" x-show="a.agent_status !== 'isolated'" class="text-[10px] px-2 py-1 rounded bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 border border-rose-500/30">Isolate</button>
              <button @click="unisolate(a.id)" x-show="a.agent_status === 'isolated'" class="text-[10px] px-2 py-1 rounded bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-300 border border-emerald-500/30">Release</button>
            </td>
          </tr>
        </template>
        <tr x-show="filtered.length === 0"><td colspan="8" class="px-5 py-12 text-center text-slate-500 text-sm">
          <svg viewBox="0 0 24 24" class="w-10 h-10 mx-auto mb-3 text-slate-600" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="12" rx="1"/><path d="M8 20h8M12 16v4"/></svg>
          <div>No endpoints yet. Endpoints appear here once the EDR agent is installed on a host.</div>
          <button @click="installerLink()" class="mt-3 text-cyan-400 hover:underline text-xs">How to add an endpoint →</button>
        </td></tr>
      </tbody>
    </table>
  </div>
</div>

<script>
function endpoints() {
  return {
    items: [], filtered: [], selected: new Set(), q: '', filterOs: '', filterStatus: '', counts: {},
    async load() {
      try { const r = await fetch('/api/v1/assets', { credentials: 'same-origin' }); const j = r.ok ? await r.json() : { data: [] }; this.items = (j.data || []).filter(x => x && (x.hostname || x.ip_primary)); } catch { this.items = []; }
      this.recountAndFilter();
    },
    recountAndFilter() { const c = { online:0, stale:0, isolated:0, offline:0 }; this.items.forEach(a => { if (c[a.agent_status] !== undefined) c[a.agent_status]++; }); this.counts = c; this.filter(); },
    filter() { const q=this.q.toLowerCase(); this.filtered = this.items.filter(a => { if (q && !((a.hostname||'').toLowerCase().includes(q) || (a.ip_primary||'').includes(q))) return false; if (this.filterOs && (a.os_name||'').toLowerCase() !== this.filterOs.toLowerCase()) return false; if (this.filterStatus && a.agent_status !== this.filterStatus) return false; return true; }); },
    toggleAll(e) { if (e.target.checked) this.filtered.forEach(a => this.selected.add(a.id)); else this.selected = new Set(); },
    toggleOne(id) { this.selected.has(id) ? this.selected.delete(id) : this.selected.add(id); this.selected = new Set(this.selected); },
    async cmd(id, command, label) {
      const r = await fetch(`/api/v1/assets/${id}/command`, { method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({ command }) });
      if (r.status === 403) { alert('You don\'t have permission for endpoint commands (requires responder / engineer / admin).'); return; }
      const j = r.ok ? await r.json().catch(()=>({})) : {};
      if (r.ok && j.queued) alert((label || command) + ' queued ✓\n\nThe endpoint agent will execute it on its next check-in. (No agent is installed on this host yet, so it will stay queued.)');
      else if (!r.ok) alert('Command failed: ' + r.status);
      this.load();
    },
    async isolate(id)   { if (confirm('Isolate this endpoint? Its network connections will be cut.')) this.cmd(id, 'isolate', 'Isolation'); },
    async unisolate(id) { this.cmd(id, 'unisolate', 'Release'); },
    async bulkIsolate() { if (this.selected.size === 0) return; if (!confirm(`Isolate ${this.selected.size} endpoint(s)?`)) return; for (const id of this.selected) await this.cmd(id, 'isolate', 'Isolation'); this.selected = new Set(); },
    exportCsv() { const cols=['hostname','ip_primary','os_name','os_version','agent_version','agent_status','last_seen']; const csv=[cols.join(',')].concat(this.filtered.map(a=>cols.map(c=>JSON.stringify(a[c]??'')).join(','))).join('\n'); const b=new Blob([csv],{type:'text/csv'}); const u=URL.createObjectURL(b); const x=document.createElement('a'); x.href=u; x.download='endpoints.csv'; x.click(); URL.revokeObjectURL(u); },
    installerLink() { alert('To manage an endpoint here, install the Spectranox EDR agent on that host:\n\n1. Admin → API Keys → create a key for the client.\n2. Deploy the endpoint agent with that key.\n3. It registers here and you can isolate / collect / command it.\n\n(The web sensor on jobifypl.pl is a WAF sensor — different from the endpoint agent.)'); },
    osColor(os) { const o=(os||'').toLowerCase(); if(o.includes('win'))return'bg-cyan-400'; if(o.includes('linux'))return'bg-amber-400'; if(o.includes('mac')||o.includes('darwin'))return'bg-fuchsia-400'; return'bg-slate-500'; },
    statusClass(s) { return {online:'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30',offline:'bg-slate-700 text-slate-400',isolated:'bg-rose-500/20 text-rose-300 border border-rose-500/30',stale:'bg-amber-500/20 text-amber-300 border border-amber-500/30',never:'bg-slate-700 text-slate-500'}[s] || 'bg-slate-700 text-slate-300'; },
    formatTime(t) { if(!t)return'—'; const d=new Date(t.includes('T')?t:t.replace(' ','T')+'Z'); const s=Math.floor((Date.now()-d.getTime())/1000); if(s<60)return s+'s ago'; if(s<3600)return Math.floor(s/60)+'m ago'; if(s<86400)return Math.floor(s/3600)+'h ago'; return Math.floor(s/86400)+'d ago'; },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

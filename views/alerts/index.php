<?php
use Spectranox\Core\Auth;
Auth::requireAuth();
$pageTitle = 'Alerts';
ob_start();
?>
<div x-data="alertsIndex()" x-init="init()" class="space-y-4">

  <!-- KPI strip -->
  <div class="grid grid-cols-2 md:grid-cols-5 gap-3">
    <div class="bg-rose-500/10 border border-rose-500/30 rounded-xl p-3">
      <div class="text-[10px] uppercase tracking-widest text-slate-500">Critical</div>
      <div class="text-2xl font-extrabold text-rose-300 mt-1" x-text="counts.critical ?? 0"></div>
    </div>
    <div class="bg-amber-500/10 border border-amber-500/30 rounded-xl p-3">
      <div class="text-[10px] uppercase tracking-widest text-slate-500">High</div>
      <div class="text-2xl font-extrabold text-amber-300 mt-1" x-text="counts.high ?? 0"></div>
    </div>
    <div class="bg-yellow-500/10 border border-yellow-500/30 rounded-xl p-3">
      <div class="text-[10px] uppercase tracking-widest text-slate-500">Medium</div>
      <div class="text-2xl font-extrabold text-yellow-300 mt-1" x-text="counts.medium ?? 0"></div>
    </div>
    <div class="bg-sky-500/10 border border-sky-500/30 rounded-xl p-3">
      <div class="text-[10px] uppercase tracking-widest text-slate-500">Low</div>
      <div class="text-2xl font-extrabold text-sky-300 mt-1" x-text="counts.low ?? 0"></div>
    </div>
    <div class="bg-slate-700/30 border border-slate-700 rounded-xl p-3">
      <div class="text-[10px] uppercase tracking-widest text-slate-500">Total open</div>
      <div class="text-2xl font-extrabold text-white mt-1" x-text="items.length"></div>
    </div>
  </div>

  <!-- Toolbar -->
  <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-3 flex flex-wrap items-center gap-2">
    <!-- Client filter — only for super_admin (MSSP cross-client view) -->
    <select x-show="tenants.length > 0" x-model="filterTenant" @change="reload()" class="bg-slate-800 border border-cyan-700/50 rounded px-2 py-1.5 text-xs text-cyan-200">
      <option value="">All clients</option>
      <template x-for="t in tenants" :key="t.id"><option :value="t.id" x-text="t.name"></option></template>
    </select>
    <input x-model="q" @input.debounce.300ms="reload()" type="text" placeholder="Search title, MITRE…"
           class="bg-slate-800 border border-slate-700 rounded px-3 py-1.5 text-xs flex-1 min-w-[200px] focus:outline-none focus:border-cyan-500">
    <select x-model="filterSev" @change="reload()" class="bg-slate-800 border border-slate-700 rounded px-2 py-1.5 text-xs">
      <option value="">All severities</option>
      <option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option><option>INFO</option>
    </select>
    <select x-model="filterStatus" @change="reload()" class="bg-slate-800 border border-slate-700 rounded px-2 py-1.5 text-xs">
      <option value="open">Open</option>
      <option value="">All states</option>
      <option value="triaged">Acknowledged</option>
      <option value="in_progress">In progress</option>
      <option value="suppressed">Suppressed</option>
      <option value="closed">Closed</option>
      <option value="false_positive">False positive</option>
    </select>
    <div class="flex-1"></div>
    <button @click="bulkAck()" :disabled="selected.size === 0" :class="selected.size === 0 ? 'opacity-40' : ''"
            class="text-xs px-3 py-1.5 bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 border border-cyan-500/30 rounded font-bold">
      Ack (<span x-text="selected.size"></span>)
    </button>
    <button @click="exportCsv()" class="text-xs px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 rounded">Export</button>
  </div>

  <!-- Alerts table -->
  <div class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
    <table class="w-full text-sm">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500">
        <tr>
          <th class="px-3 py-2 w-8"><input type="checkbox" @change="toggleAll($event)" class="rounded"></th>
          <th class="text-left" x-show="tenants.length > 0">Client</th>
          <th class="text-left">Sev</th>
          <th class="text-left">Title</th>
          <th class="text-left">Source IP</th>
          <th class="text-left">MITRE</th>
          <th class="text-center">Hits</th>
          <th class="text-center">Risk</th>
          <th class="text-left">When</th>
          <th class="text-right">Status</th>
          <th class="text-right pr-4">Actions</th>
        </tr>
      </thead>
      <tbody class="divide-y divide-slate-800">
        <template x-for="a in items" :key="a.id">
          <tr class="hover:bg-slate-800/30 cursor-pointer" @click="window.location = '/alerts/' + a.id">
            <td class="px-3 py-2.5" @click.stop><input type="checkbox" :checked="selected.has(a.id)" @change="toggleOne(a.id)" class="rounded"></td>
            <td x-show="tenants.length > 0"><span class="px-2 py-0.5 rounded text-[10px] font-bold bg-cyan-500/15 text-cyan-300 border border-cyan-500/25" x-text="a.client || '—'"></span></td>
            <td><span :class="sevClass(a.severity)" class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" x-text="a.severity"></span></td>
            <td class="text-white font-semibold max-w-md truncate" x-text="a.title"></td>
            <td class="font-mono text-[11px] text-slate-400 truncate" x-text="(a.src_ip || '—')"></td>
            <td class="font-mono text-[10px] text-cyan-400 truncate" x-text="a.mitre_technique || ''"></td>
            <td class="text-center font-mono text-[11px] text-slate-300" x-text="a.hit_count ?? 1"></td>
            <td class="text-center font-mono font-bold" :class="(a.risk_score >= 70 ? 'text-rose-400' : a.risk_score >= 40 ? 'text-amber-400' : 'text-emerald-400')" x-text="Math.round(a.risk_score ?? 0)"></td>
            <td class="text-[11px] font-mono text-slate-500" x-text="fmtTime(a.first_seen || a.created_at)"></td>
            <td class="text-right"><span :class="statusClass(a.status)" class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" x-text="a.status || 'open'"></span></td>
            <td class="text-right pr-4 space-x-1" @click.stop>
              <button @click="ack(a.id)" x-show="a.status !== 'closed'" title="Acknowledge" class="p-1 text-slate-400 hover:text-cyan-400 hover:bg-cyan-500/10 rounded"><svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M5 13l4 4L19 7"/></svg></button>
              <button @click="blockIp(a)" x-show="a.src_ip" title="Block IP (sensor 403)" class="p-1 text-slate-400 hover:text-rose-400 hover:bg-rose-500/10 rounded"><svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M18.36 6.64a9 9 0 11-12.73 0M12 2v10"/></svg></button>
              <button @click="openCase(a.id)" title="Open case" class="p-1 text-slate-400 hover:text-amber-400 hover:bg-amber-500/10 rounded"><svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M9 4h6a2 2 0 012 2v2h4v12a2 2 0 01-2 2H5a2 2 0 01-2-2V8h4V6a2 2 0 012-2z"/></svg></button>
            </td>
          </tr>
        </template>
        <tr x-show="!loading && items.length === 0">
          <td colspan="11" class="px-5 py-16 text-center text-slate-500 text-sm">
            <svg viewBox="0 0 24 24" class="w-10 h-10 mx-auto mb-3 text-slate-600" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M9 12l2 2 4-4"/></svg>
            No alerts. Either all is quiet, or your filters are too tight.
          </td>
        </tr>
      </tbody>
    </table>
  </div>
</div>

<script>
function alertsIndex() {
  return {
    items: [], selected: new Set(), counts: {}, tenants: [], scope: 'tenant',
    q: '', filterSev: '', filterStatus: 'open', filterTenant: '',
    loading: true,
    async init() { await this.reload(); setInterval(() => this.reload(true), 10000); },
    async reload(silent=false) {
      if (!silent) this.loading = true;
      try {
        const params = new URLSearchParams({ q:this.q, severity:this.filterSev, status:this.filterStatus, tenant:this.filterTenant, limit:200 });
        const r = await fetch('/api/v1/alerts?' + params, { credentials: 'same-origin' });
        const j = r.ok ? await r.json() : { data: [], counts: {} };
        this.items = j.data || [];
        this.counts = j.counts || {};
        if (j.tenants) this.tenants = j.tenants;
        this.scope = j.scope || 'tenant';
      } catch {}
      this.loading = false;
    },
    toggleAll(e) { if (e.target.checked) this.items.forEach(a => this.selected.add(a.id)); else this.selected = new Set(); },
    toggleOne(id) { this.selected.has(id) ? this.selected.delete(id) : this.selected.add(id); this.selected = new Set(this.selected); },
    async ack(id) { await fetch('/api/v1/alerts/'+id+'/ack', { method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin' }); this.reload(); },
    async bulkAck() { if (!confirm('Ack '+this.selected.size+'?')) return; for (const id of this.selected) await this.ack(id); this.selected = new Set(); },
    async blockIp(a) {
      const ip = a && a.src_ip ? a.src_ip : a;
      if (!ip || !confirm('Block ' + ip + ' for this client (24h)?\n\nThe client sensor will return HTTP 403 to this IP.')) return;
      const r = await fetch('/api/v1/blocklist/block', {method:'POST',headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF},credentials:'same-origin',body:JSON.stringify({alert_id: (a && a.id) ? a.id : null, ip})});
      const j = r.ok ? await r.json().catch(()=>({})) : {};
      if (r.ok && j.ok) alert('Blocked ' + ip + ' (active ~' + Math.round((j.expires_in_minutes||1440)/60) + 'h).'); else alert('Block failed: ' + (j.error || j.reason || r.status));
    },
    async openCase(alertId) { const r=await fetch('/api/v1/cases',{method:'POST',headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF},credentials:'same-origin',body:JSON.stringify({from_alert:alertId})}); if(r.ok){const j=await r.json(); window.location='/cases/'+j.id;} },
    exportCsv() { const cols=['id','client','severity','title','src_ip','mitre_technique','hit_count','risk_score','status','first_seen']; const csv=[cols.join(',')].concat(this.items.map(a=>cols.map(c=>JSON.stringify(a[c]??'')).join(','))).join('\n'); const b=new Blob([csv],{type:'text/csv'}); const a=document.createElement('a'); a.href=URL.createObjectURL(b); a.download='alerts-'+Date.now()+'.csv'; a.click(); },
    sevClass(s) { return {CRITICAL:'bg-rose-500/20 text-rose-300 border border-rose-500/40',HIGH:'bg-amber-500/20 text-amber-300 border border-amber-500/40',MEDIUM:'bg-yellow-500/20 text-yellow-300 border border-yellow-500/40',LOW:'bg-sky-500/20 text-sky-300 border border-sky-500/40',INFO:'bg-slate-500/20 text-slate-300 border border-slate-500/40'}[s]||'bg-slate-500/20 text-slate-300'; },
    statusClass(s) { return {open:'bg-rose-500/15 text-rose-300',triaged:'bg-cyan-500/15 text-cyan-300',in_progress:'bg-amber-500/15 text-amber-300',suppressed:'bg-slate-700 text-slate-400',closed:'bg-emerald-500/15 text-emerald-300',false_positive:'bg-slate-700 text-slate-400'}[s]||'bg-rose-500/15 text-rose-300'; },
    fmtTime(t) { if(!t)return'—'; const d=new Date(t.includes('T')?t:t.replace(' ','T')+'Z'); const s=Math.floor((Date.now()-d.getTime())/1000); if(s<60)return s+'s'; if(s<3600)return Math.floor(s/60)+'m'; if(s<86400)return Math.floor(s/3600)+'h'; return Math.floor(s/86400)+'d'; },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

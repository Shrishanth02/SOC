<?php
use Spectranox\Core\Auth; Auth::requireAuth();
$pageTitle = 'Alerts';
ob_start();
?>
<div x-data="alertsList()" x-init="load()" class="space-y-4">
  <div class="flex flex-wrap items-center gap-3">
    <div class="flex bg-slate-900 border border-slate-800 rounded-lg overflow-hidden">
      <template x-for="s in ['all','open','triaged','in_progress','closed','false_positive']">
        <button @click="filters.status = s==='all'?null:s; load()"
                :class="(filters.status||'all')===s ? 'bg-cyan-500/20 text-cyan-300':'text-slate-400 hover:text-white'"
                class="px-3 py-1.5 text-xs uppercase font-semibold" x-text="s"></button>
      </template>
    </div>
    <select x-model="filters.severity" @change="load()" class="bg-slate-900 border border-slate-800 rounded-lg px-3 py-1.5 text-xs">
      <option value="">All severities</option>
      <option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option><option>INFO</option>
    </select>
    <input x-model="filters.q" @input.debounce.500="load()" placeholder="Search title/desc…"
           class="bg-slate-900 border border-slate-800 rounded-lg px-3 py-1.5 text-xs flex-1 max-w-xs">
    <div class="ml-auto text-xs text-slate-400">
      <span x-text="counts.open||0"></span> open · <span class="text-rose-400" x-text="counts.critical||0"></span> critical
    </div>
  </div>

  <div class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
    <table class="w-full text-sm">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500">
        <tr>
          <th class="px-4 py-3 text-left">Sev</th>
          <th class="px-4 py-3 text-left">Title</th>
          <th class="px-4 py-3 text-left">Entities</th>
          <th class="px-4 py-3 text-left">ATT&amp;CK</th>
          <th class="px-4 py-3 text-right">Risk</th>
          <th class="px-4 py-3 text-right">Count</th>
          <th class="px-4 py-3 text-right">Last seen</th>
        </tr>
      </thead>
      <tbody class="divide-y divide-slate-800">
        <template x-for="a in alerts" :key="a.id">
          <tr class="hover:bg-slate-800/40 cursor-pointer" @click="window.location=`/alerts/${a.id}`">
            <td class="px-4 py-3"><span :class="sevClass(a.severity)" class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" x-text="a.severity"></span></td>
            <td class="px-4 py-3">
              <div class="font-semibold text-white truncate max-w-md" x-text="a.title"></div>
              <div class="text-[11px] text-slate-500" x-text="a.status"></div>
            </td>
            <td class="px-4 py-3 text-xs text-slate-400 font-mono" x-text="primaryEntity(a)"></td>
            <td class="px-4 py-3"><span class="text-xs px-2 py-0.5 rounded bg-fuchsia-500/10 text-fuchsia-300 border border-fuchsia-500/20 font-mono" x-text="a.mitre_technique || '-'"></span></td>
            <td class="px-4 py-3 text-right font-mono text-amber-400" x-text="Math.round(a.risk_score)"></td>
            <td class="px-4 py-3 text-right font-mono text-slate-300" x-text="a.hit_count"></td>
            <td class="px-4 py-3 text-right text-[11px] text-slate-500 font-mono" x-text="a.last_seen"></td>
          </tr>
        </template>
        <tr x-show="alerts.length === 0"><td colspan="7" class="px-4 py-12 text-center text-slate-600">No alerts match this filter.</td></tr>
      </tbody>
    </table>
  </div>
</div>

<script>
function alertsList() {
  return {
    alerts: [], counts: {},
    filters: {status: null, severity: '', q: ''},
    async load() {
      const qs = new URLSearchParams();
      if (this.filters.status)   qs.set('status', this.filters.status);
      if (this.filters.severity) qs.set('severity', this.filters.severity);
      if (this.filters.q)        qs.set('q', this.filters.q);
      const r = await fetch('/api/v1/alerts?' + qs, {credentials:'same-origin'});
      const j = await r.json();
      this.alerts = j.data || [];
      this.counts = j.counts || {};
    },
    primaryEntity(a) {
      try { const e = typeof a.entities === 'string' ? JSON.parse(a.entities) : a.entities;
        return (e.ips||[])[0] || (e.users||[])[0] || (e.hosts||[])[0] || (e.hashes||[])[0] || '';
      } catch { return ''; }
    },
    sevClass(s) { return {CRITICAL:'bg-rose-500/20 text-rose-300 border border-rose-500/30',HIGH:'bg-amber-500/20 text-amber-300 border border-amber-500/30',MEDIUM:'bg-yellow-500/20 text-yellow-300 border border-yellow-500/30',LOW:'bg-sky-500/20 text-sky-300 border border-sky-500/30',INFO:'bg-slate-500/20 text-slate-300 border border-slate-500/30'}[s] || 'bg-slate-500/20 text-slate-300'; },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

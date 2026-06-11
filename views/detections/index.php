<?php
use Spectranox\Core\Auth;
Auth::requireAuth();
$pageTitle = 'Detections';
ob_start();
?>
<div x-data="detectionsIndex()" x-init="load()" class="space-y-4">
  <div class="grid grid-cols-2 md:grid-cols-5 gap-3">
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Total rules</div><div class="text-2xl font-extrabold text-white mt-1" x-text="items.length"></div></div>
    <div class="bg-emerald-500/10 border border-emerald-500/30 rounded-xl p-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Production</div><div class="text-2xl font-extrabold text-emerald-300 mt-1" x-text="counts.production ?? 0"></div></div>
    <div class="bg-amber-500/10 border border-amber-500/30 rounded-xl p-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Testing</div><div class="text-2xl font-extrabold text-amber-300 mt-1" x-text="counts.testing ?? 0"></div></div>
    <div class="bg-slate-700/30 border border-slate-700 rounded-xl p-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Disabled</div><div class="text-2xl font-extrabold text-slate-300 mt-1" x-text="counts.disabled ?? 0"></div></div>
    <div class="bg-cyan-500/10 border border-cyan-500/30 rounded-xl p-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Hits 24h</div><div class="text-2xl font-extrabold text-cyan-300 mt-1" x-text="counts.hits_24h ?? 0"></div></div>
  </div>

  <div class="flex flex-wrap items-center gap-2 bg-slate-900/60 border border-slate-800 rounded-xl p-3">
    <input x-model="q" @input.debounce.300ms="filter()" type="text" placeholder="Search rule, technique, tag…" class="bg-slate-800 border border-slate-700 rounded px-3 py-1.5 text-xs flex-1 min-w-[200px]">
    <select x-model="filterStatus" @change="filter()" class="bg-slate-800 border border-slate-700 rounded px-2 py-1.5 text-xs">
      <option value="">All statuses</option><option value="production">Production</option><option value="testing">Testing</option><option value="disabled">Disabled</option>
    </select>
    <select x-model="filterTactic" @change="filter()" class="bg-slate-800 border border-slate-700 rounded px-2 py-1.5 text-xs">
      <option value="">All tactics</option><option>Initial Access</option><option>Execution</option><option>Persistence</option><option>Privilege Escalation</option><option>Defense Evasion</option><option>Credential Access</option><option>Discovery</option><option>Lateral Movement</option><option>Exfiltration</option><option>Impact</option>
    </select>
    <div class="flex-1"></div>
    <a href="/detections/coverage" class="text-xs px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 rounded">ATT&CK Coverage</a>
    <a href="/detections/new" class="text-xs px-3 py-1.5 bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 border border-cyan-500/30 rounded font-bold">+ New rule</a>
  </div>

  <div class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
    <table class="w-full text-sm">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500"><tr><th class="text-left px-4 py-2.5">Rule</th><th>Tactic / Technique</th><th>Severity</th><th class="text-center">Hits 24h</th><th class="text-center">Hits 7d</th><th>Status</th><th class="text-right pr-4">Last triggered</th></tr></thead>
      <tbody class="divide-y divide-slate-800">
        <template x-for="r in filtered" :key="r.id">
          <tr class="hover:bg-slate-800/30 cursor-pointer" @click="window.location = '/detections/' + r.id">
            <td class="px-4 py-3">
              <div class="font-semibold text-white truncate" x-text="r.title || r.name"></div>
              <div class="text-[10px] text-slate-500 truncate max-w-md" x-text="r.description || ''"></div>
            </td>
            <td><div class="text-[11px] text-cyan-400" x-text="r.mitre_tactics || r.mitre_tactic || '—'"></div><div class="font-mono text-[10px] text-slate-500" x-text="r.mitre_techniques || r.mitre_technique || ''"></div></td>
            <td><span :class="sevClass(r.severity)" class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" x-text="r.severity || 'MEDIUM'"></span></td>
            <td class="text-center"><span class="font-mono text-[11px]" :class="(r.hits_24h ?? 0) > 0 ? 'text-amber-400 font-bold' : 'text-slate-500'" x-text="r.hits_24h ?? 0"></span></td>
            <td class="text-center font-mono text-[11px] text-slate-400" x-text="r.hits_7d ?? 0"></td>
            <td><span :class="statusClass(r.status)" class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" x-text="r.status || 'production'"></span></td>
            <td class="text-right pr-4 text-[11px] font-mono text-slate-500" x-text="fmtTime(r.last_triggered_at)"></td>
          </tr>
        </template>
        <tr x-show="filtered.length === 0"><td colspan="7" class="text-center py-12 text-slate-500"><svg viewBox="0 0 24 24" class="w-10 h-10 mx-auto mb-2 text-slate-600" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M21 21l-4.3-4.3M17 11A6 6 0 1 1 5 11a6 6 0 0 1 12 0z"/></svg>No rules match.<br><a href="/detections/new" class="text-cyan-400 hover:underline text-xs">Create your first rule →</a></td></tr>
      </tbody>
    </table>
  </div>
</div>

<script>
function detectionsIndex() {
  return {
    items: [], filtered: [], counts: {}, q: '', filterStatus: '', filterTactic: '',
    async load() {
      try { const r = await fetch('/api/v1/detections',{credentials:'same-origin'}); const j = r.ok?await r.json():{data:[]}; this.items = j.data||j; } catch { this.items = []; }
      this.recount(); this.filter();
    },
    recount() { this.counts = { production: this.items.filter(r=>r.status==='production').length, testing: this.items.filter(r=>r.status==='testing').length, disabled: this.items.filter(r=>r.status==='disabled').length, hits_24h: this.items.reduce((s,r)=>s+(r.hits_24h||0),0) }; },
    filter() {
      const q = this.q.toLowerCase();
      this.filtered = this.items.filter(r => {
        if (q && !((r.title||r.name||'').toLowerCase().includes(q) || (r.mitre_techniques||r.mitre_technique||'').toLowerCase().includes(q))) return false;
        if (this.filterStatus && r.status !== this.filterStatus) return false;
        if (this.filterTactic && (r.mitre_tactics||r.mitre_tactic) !== this.filterTactic) return false;
        return true;
      });
    },
    sevClass(s) { return {CRITICAL:'bg-rose-500/20 text-rose-300 border border-rose-500/40',HIGH:'bg-amber-500/20 text-amber-300 border border-amber-500/40',MEDIUM:'bg-yellow-500/20 text-yellow-300 border border-yellow-500/40',LOW:'bg-sky-500/20 text-sky-300 border border-sky-500/40'}[s]||'bg-yellow-500/20 text-yellow-300'; },
    statusClass(s) { return {production:'bg-emerald-500/15 text-emerald-300',testing:'bg-amber-500/15 text-amber-300',disabled:'bg-slate-700 text-slate-400'}[s]||'bg-emerald-500/15 text-emerald-300'; },
    fmtTime(t) { if(!t)return'never'; const d=new Date(t.includes('T')?t:t.replace(' ','T')+'Z'); const s=Math.floor((Date.now()-d.getTime())/1000); if(s<60)return s+'s'; if(s<3600)return Math.floor(s/60)+'m'; if(s<86400)return Math.floor(s/3600)+'h'; return Math.floor(s/86400)+'d'; },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';
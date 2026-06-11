<?php
use Spectranox\Core\Auth;
Auth::requireAuth();
$pageTitle = 'Cases';
ob_start();
?>
<div x-data="casesIndex()" x-init="load()" class="space-y-4">

  <div class="grid grid-cols-2 md:grid-cols-5 gap-3">
    <template x-for="s in stateColumns" :key="s.key">
      <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-3 cursor-pointer hover:border-slate-700"
           :class="filterState === s.key ? 'border-cyan-500/40 bg-cyan-500/5' : ''" @click="filterState = s.key === filterState ? '' : s.key; filter()">
        <div class="flex items-center justify-between">
          <div class="text-[10px] uppercase tracking-widest" :class="s.textClass" x-text="s.label"></div>
          <div class="text-xl font-extrabold text-white" x-text="counts[s.key] ?? 0"></div>
        </div>
        <div class="text-[10px] text-slate-500 mt-1" x-text="s.subtitle"></div>
      </div>
    </template>
  </div>

  <div class="flex flex-wrap items-center gap-2 bg-slate-900/60 border border-slate-800 rounded-xl p-3">
    <input x-model="q" @input.debounce.300ms="filter()" type="text" placeholder="Search title, assignee, ID…" class="bg-slate-800 border border-slate-700 rounded px-3 py-1.5 text-xs flex-1 min-w-[220px]">
    <select x-model="filterPriority" @change="filter()" class="bg-slate-800 border border-slate-700 rounded px-2 py-1.5 text-xs">
      <option value="">All priorities</option><option>P0</option><option>P1</option><option>P2</option><option>P3</option><option>P4</option>
    </select>
    <select x-model="filterAssignee" @change="filter()" class="bg-slate-800 border border-slate-700 rounded px-2 py-1.5 text-xs">
      <option value="">All assignees</option><option value="me">Mine</option><option value="unassigned">Unassigned</option>
    </select>
    <div class="flex-1"></div>
    <button @click="createCase()" class="text-xs px-3 py-1.5 bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 border border-cyan-500/30 rounded font-bold">+ New case</button>
  </div>

  <div class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
    <table class="w-full text-sm">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500">
        <tr><th class="text-left px-4 py-2.5">Case</th><th>Priority</th><th>State</th><th>Assignee</th><th class="text-center">Alerts</th><th class="text-center">Notes</th><th>SLA</th><th class="text-right pr-4">Updated</th></tr>
      </thead>
      <tbody class="divide-y divide-slate-800">
        <template x-for="c in filtered" :key="c.id">
          <tr class="hover:bg-slate-800/30 cursor-pointer" @click="window.location = '/cases/' + c.id">
            <td class="px-4 py-3">
              <div class="font-semibold text-white truncate max-w-md" x-text="c.title"></div>
              <div class="text-[10px] text-slate-500 font-mono" x-text="'#' + (c.id||'').substring(0,12)"></div>
            </td>
            <td><span :class="prioClass(c.priority)" class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" x-text="c.priority || 'P3'"></span></td>
            <td><span :class="stateClass(c.state)" class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" x-text="c.state || 'open'"></span></td>
            <td class="text-slate-300 text-[11px]" x-text="c.assignee_name || '—'"></td>
            <td class="text-center font-mono text-cyan-400 text-[11px]" x-text="c.alert_count ?? 0"></td>
            <td class="text-center font-mono text-slate-400 text-[11px]" x-text="c.note_count ?? 0"></td>
            <td><div class="flex items-center gap-2"><div class="w-16 h-1 bg-slate-800 rounded-full overflow-hidden"><div :class="slaColor(c)" class="h-full" :style="`width:${slaPct(c)}%`"></div></div><span class="text-[10px] font-mono" :class="(c.sla_breached?'text-rose-400':'text-slate-500')" x-text="slaLabel(c)"></span></div></td>
            <td class="text-right pr-4 text-[11px] font-mono text-slate-500" x-text="fmtTime(c.updated_at)"></td>
          </tr>
        </template>
        <tr x-show="filtered.length === 0"><td colspan="8" class="text-center py-12 text-slate-500"><svg viewBox="0 0 24 24" class="w-10 h-10 mx-auto mb-2 text-slate-600" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="4" width="14" height="17" rx="2"/><path d="M9 4V3h6v1M9 10h6M9 14h4"/></svg>No cases yet. <button @click="createCase()" class="text-cyan-400 hover:underline text-xs">Create one →</button></td></tr>
      </tbody>
    </table>
  </div>
</div>

<script>
function casesIndex() {
  return {
    items: [], filtered: [], counts: {}, q: '', filterState: '', filterPriority: '', filterAssignee: '',
    stateColumns: [
      { key:'open',        label:'Open',          subtitle:'Awaiting triage',       textClass:'text-rose-400' },
      { key:'in_progress', label:'In progress',   subtitle:'Being investigated',    textClass:'text-amber-400' },
      { key:'awaiting',    label:'Awaiting info', subtitle:'Blocked on external',   textClass:'text-cyan-400' },
      { key:'resolved',    label:'Resolved',      subtitle:'Pending close',         textClass:'text-emerald-400' },
      { key:'closed',      label:'Closed',        subtitle:'Completed',             textClass:'text-slate-400' },
    ],
    async load() {
      try { const r = await fetch('/api/v1/cases',{credentials:'same-origin'}); const j = r.ok?await r.json():{data:[]}; this.items = j.data||j; } catch { this.items = []; }
      this.recount(); this.filter();
    },
    recount() { const c={}; for(const x of this.stateColumns) c[x.key]=0; for(const it of this.items) if(c[it.state]!==undefined) c[it.state]++; this.counts=c; },
    filter() {
      const q = this.q.toLowerCase();
      this.filtered = this.items.filter(c => {
        if (q && !((c.title||'').toLowerCase().includes(q) || (c.assignee_name||'').toLowerCase().includes(q))) return false;
        if (this.filterState && c.state !== this.filterState) return false;
        if (this.filterPriority && c.priority !== this.filterPriority) return false;
        if (this.filterAssignee === 'unassigned' && c.assignee_id) return false;
        return true;
      });
    },
    async createCase() { const t=prompt('Case title?'); if(!t)return; const r=await fetch('/api/v1/cases',{method:'POST',headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF},credentials:'same-origin',body:JSON.stringify({title:t,priority:'P3'})}); if(r.ok){const j=await r.json(); window.location='/cases/'+j.id;} },
    prioClass(p) { return {P0:'bg-rose-500/20 text-rose-300 border border-rose-500/40',P1:'bg-amber-500/20 text-amber-300 border border-amber-500/40',P2:'bg-yellow-500/20 text-yellow-300 border border-yellow-500/40',P3:'bg-sky-500/20 text-sky-300 border border-sky-500/40',P4:'bg-slate-500/20 text-slate-300 border border-slate-500/40'}[p]||'bg-sky-500/20 text-sky-300'; },
    stateClass(s) { return {open:'bg-rose-500/15 text-rose-300',in_progress:'bg-amber-500/15 text-amber-300',awaiting:'bg-cyan-500/15 text-cyan-300',resolved:'bg-emerald-500/15 text-emerald-300',closed:'bg-slate-700 text-slate-400'}[s]||'bg-rose-500/15 text-rose-300'; },
    slaPct(c) { if(!c.sla_due_at||!c.created_at)return 0; const t=new Date(c.sla_due_at)-new Date(c.created_at); const u=Date.now()-new Date(c.created_at).getTime(); return Math.min(100,Math.round((u/t)*100)); },
    slaColor(c) { const p=this.slaPct(c); if(c.sla_breached)return'bg-rose-500'; if(p>80)return'bg-amber-500'; if(p>50)return'bg-yellow-500'; return'bg-emerald-500'; },
    slaLabel(c) { if(!c.sla_due_at)return'—'; if(c.sla_breached)return'breached'; const s=(new Date(c.sla_due_at)-Date.now())/1000; if(s<3600)return Math.floor(s/60)+'m'; if(s<86400)return Math.floor(s/3600)+'h'; return Math.floor(s/86400)+'d'; },
    fmtTime(t) { if(!t)return'—'; const d=new Date(t.includes('T')?t:t.replace(' ','T')+'Z'); const s=Math.floor((Date.now()-d.getTime())/1000); if(s<60)return s+'s'; if(s<3600)return Math.floor(s/60)+'m'; if(s<86400)return Math.floor(s/3600)+'h'; return Math.floor(s/86400)+'d'; },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

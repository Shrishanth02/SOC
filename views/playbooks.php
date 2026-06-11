<?php
use Spectranox\Core\Auth;
Auth::requireAuth();
$pageTitle = 'Automation';
ob_start();
?>
<div x-data="pb()" x-init="load()" class="space-y-4">
  <div class="grid grid-cols-2 md:grid-cols-4 gap-3">
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Playbooks</div><div class="text-2xl font-extrabold text-white mt-1" x-text="items.length"></div></div>
    <div class="bg-cyan-500/10 border border-cyan-500/30 rounded-xl p-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Running</div><div class="text-2xl font-extrabold text-cyan-300 mt-1" x-text="counts.running ?? 0"></div></div>
    <div class="bg-emerald-500/10 border border-emerald-500/30 rounded-xl p-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Completed 24h</div><div class="text-2xl font-extrabold text-emerald-300 mt-1" x-text="counts.completed ?? 0"></div></div>
    <div class="bg-rose-500/10 border border-rose-500/30 rounded-xl p-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Failed 24h</div><div class="text-2xl font-extrabold text-rose-300 mt-1" x-text="counts.failed ?? 0"></div></div>
  </div>

  <div class="bg-slate-900/60 border border-slate-800 rounded-xl">
    <div class="border-b border-slate-800 flex items-center">
      <button @click="tab='catalog'" :class="tab==='catalog' ? 'text-cyan-400 border-b-2 border-cyan-400' : 'text-slate-400 hover:text-white border-b-2 border-transparent'" class="px-5 py-3 text-sm font-semibold">Catalog</button>
      <button @click="tab='runs'" :class="tab==='runs' ? 'text-cyan-400 border-b-2 border-cyan-400' : 'text-slate-400 hover:text-white border-b-2 border-transparent'" class="px-5 py-3 text-sm font-semibold">Run history</button>
      <div class="flex-1"></div>
      <button @click="createPb()" class="mr-3 text-xs px-3 py-1.5 bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 border border-cyan-500/30 rounded font-bold">+ New playbook</button>
    </div>

    <div x-show="tab === 'catalog'" class="p-4 grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
      <template x-for="p in items" :key="p.id">
        <div class="bg-slate-900/80 border border-slate-800 rounded-lg p-4 hover:border-slate-700">
          <div class="flex items-start justify-between mb-2">
            <div class="font-bold text-white" x-text="p.name"></div>
            <span :class="p.enabled ? 'bg-emerald-500/20 text-emerald-300' : 'bg-slate-700 text-slate-400'" class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" x-text="p.enabled ? 'ON' : 'OFF'"></span>
          </div>
          <div class="text-[11px] text-slate-400 mb-3 min-h-[40px]" x-text="p.description"></div>
          <div class="flex items-center justify-between text-[10px] text-slate-500">
            <span><span class="text-cyan-400" x-text="p.step_count || 0"></span> steps · <span class="text-cyan-400" x-text="p.run_count || 0"></span> runs</span>
            <span x-text="p.trigger_type || 'manual'"></span>
          </div>
          <div class="flex gap-2 mt-3">
            <button @click="runPb(p.id)" class="flex-1 inline-flex items-center justify-center gap-1.5 text-[10px] px-2 py-1.5 bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 border border-cyan-500/30 rounded font-bold"><svg viewBox="0 0 24 24" class="w-3 h-3" fill="currentColor"><path d="M8 5v14l11-7z"/></svg>Run</button>
            <button @click="editPb(p.id)" class="flex-1 text-[10px] px-2 py-1.5 bg-slate-700 hover:bg-slate-600 text-slate-200 border border-slate-600 rounded">Edit</button>
          </div>
        </div>
      </template>
      <div x-show="items.length === 0" class="col-span-full text-center py-12 text-slate-500"><svg viewBox="0 0 24 24" class="w-10 h-10 mx-auto mb-2 text-slate-600" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M13 10V3L4 14h7v7l9-11h-7z"/></svg>No playbooks yet. <button @click="createPb()" class="text-cyan-400 hover:underline text-xs">Create one →</button></div>
    </div>

    <div x-show="tab === 'runs'" class="p-4">
      <table class="w-full text-sm">
        <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500"><tr><th class="text-left px-3 py-2">Playbook</th><th>Status</th><th class="text-center">Progress</th><th>Triggered by</th><th class="text-right pr-3">Started</th></tr></thead>
        <tbody class="divide-y divide-slate-800">
          <template x-for="r in runs" :key="r.id">
            <tr class="hover:bg-slate-800/30">
              <td class="px-3 py-2 font-semibold text-white" x-text="r.playbook_name || '—'"></td>
              <td><span :class="statusClass(r.status)" class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" x-text="r.status"></span></td>
              <td class="text-center"><div class="inline-flex items-center gap-2"><div class="w-20 h-1 bg-slate-800 rounded-full overflow-hidden"><div class="h-full bg-gradient-to-r from-cyan-400 to-fuchsia-500" :style="`width:${(r.step/r.total)*100}%`"></div></div><span class="font-mono text-[10px]" x-text="r.step+'/'+r.total"></span></div></td>
              <td class="text-[11px] text-slate-400" x-text="r.triggered_by || 'system'"></td>
              <td class="text-right pr-3 text-[11px] font-mono text-slate-500" x-text="r.started_at"></td>
            </tr>
          </template>
          <tr x-show="runs.length === 0"><td colspan="5" class="text-center py-8 text-slate-500">No runs yet.</td></tr>
        </tbody>
      </table>
    </div>
  </div>
</div>

<script>
function pb() {
  return {
    tab: 'catalog', items: [], runs: [], counts: {},
    async load() {
      try { const r = await fetch('/api/v1/playbooks',{credentials:'same-origin'}); const j=r.ok?await r.json():{data:[]}; this.items = j.data||j; this.runs = j.runs||[]; this.counts = j.counts||{}; } catch {}
    },
    async runPb(id) { if(!confirm('Run this playbook?'))return; await fetch('/api/v1/playbooks/'+id+'/run',{method:'POST',headers:{'x-csrf-token':window.CSRF},credentials:'same-origin'}); alert('Queued.'); this.load(); },
    editPb(id) { window.location = '/playbooks?edit=' + id; },
    createPb() { const n=prompt('Playbook name?'); if(!n)return; fetch('/api/v1/playbooks',{method:'POST',headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF},credentials:'same-origin',body:JSON.stringify({name:n})}).then(()=>this.load()); },
    statusClass(s) { return {running:'bg-cyan-500/20 text-cyan-300',completed:'bg-emerald-500/20 text-emerald-300',succeeded:'bg-emerald-500/20 text-emerald-300',failed:'bg-rose-500/20 text-rose-300',pending:'bg-amber-500/20 text-amber-300'}[s]||'bg-slate-700 text-slate-300'; },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';
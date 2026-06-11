<?php
use Spectranox\Core\Auth;
Auth::requireAuth();
Auth::require('alert.read');
$pageTitle = 'Correlation';
ob_start();
?>
<div x-data="correlation()" x-init="init()" class="space-y-4">

  <div class="flex items-center gap-2 bg-slate-900/60 border border-slate-800 rounded-xl p-3">
    <div class="flex gap-1">
      <button @click="tab='chains'" :class="tab==='chains'?'bg-cyan-500/20 text-cyan-300 border-cyan-500/30':'text-slate-400 border-transparent'" class="text-xs px-3 py-1.5 border rounded font-bold">Attack Stories</button>
      <button @click="tab='campaigns'" :class="tab==='campaigns'?'bg-cyan-500/20 text-cyan-300 border-cyan-500/30':'text-slate-400 border-transparent'" class="text-xs px-3 py-1.5 border rounded font-bold">Campaigns</button>
      <button @click="tab='actors'" :class="tab==='actors'?'bg-cyan-500/20 text-cyan-300 border-cyan-500/30':'text-slate-400 border-transparent'" class="text-xs px-3 py-1.5 border rounded font-bold">Threat Actors</button>
      <button @click="tab='graph'" :class="tab==='graph'?'bg-cyan-500/20 text-cyan-300 border-cyan-500/30':'text-slate-400 border-transparent'" class="text-xs px-3 py-1.5 border rounded font-bold">Entity Graph</button>
    </div>
    <div class="flex-1"></div>
    <button @click="recompute()" :disabled="busy" class="text-xs px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 rounded disabled:opacity-40">Recompute</button>
  </div>

  <!-- Attack stories -->
  <div x-show="tab==='chains'" class="space-y-3">
    <template x-for="c in chains" :key="c.id">
      <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-4">
        <div class="flex items-center gap-2">
          <span class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" :class="sev(c.severity)" x-text="c.severity"></span>
          <span class="font-semibold text-white" x-text="c.name"></span>
          <span class="text-[11px] text-slate-500 font-mono" x-text="c.pivot_type + ':' + c.pivot_value"></span>
          <div class="flex-1"></div>
          <span class="text-[10px] text-slate-500" x-text="(c.last_seen||'').substring(0,16)"></span>
        </div>
        <div class="flex items-center gap-1 mt-2 flex-wrap">
          <template x-for="(t,i) in parseArr(c.tactics)" :key="i">
            <span class="flex items-center gap-1">
              <span class="px-1.5 py-0.5 rounded text-[10px] bg-slate-800 text-cyan-200" x-text="t"></span>
              <span x-show="i < parseArr(c.tactics).length-1" class="text-slate-600">→</span>
            </span>
          </template>
        </div>
        <button @click="openChain(c.id)" class="text-[11px] text-cyan-400 hover:underline mt-2">View attack story →</button>
        <pre x-show="story[c.id]" x-text="story[c.id]" class="mt-2 text-[11px] text-slate-300 bg-slate-950 border border-slate-800 rounded p-3 whitespace-pre-wrap"></pre>
      </div>
    </template>
    <div x-show="chains.length===0" class="text-center py-12 text-slate-500 bg-slate-900/60 border border-slate-800 rounded-xl">No attack chains correlated yet.</div>
  </div>

  <!-- Campaigns -->
  <div x-show="tab==='campaigns'" class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
    <table class="w-full text-sm">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500"><tr><th class="text-left px-4 py-2.5">Campaign</th><th class="text-left">Severity</th><th class="text-center">Alerts</th><th class="text-center">Indicators</th><th>Last seen</th></tr></thead>
      <tbody class="divide-y divide-slate-800">
        <template x-for="c in campaigns" :key="c.id">
          <tr class="hover:bg-slate-800/30">
            <td class="px-4 py-2.5"><div class="font-semibold text-white" x-text="c.name"></div><div class="text-[10px] text-slate-500" x-text="c.description"></div></td>
            <td><span class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" :class="sev(c.severity)" x-text="c.severity"></span></td>
            <td class="text-center text-slate-300" x-text="c.alert_count"></td>
            <td class="text-center text-slate-300" x-text="c.entity_count"></td>
            <td class="text-[11px] font-mono text-slate-500" x-text="(c.last_seen||'').substring(0,16)"></td>
          </tr>
        </template>
        <tr x-show="campaigns.length===0"><td colspan="5" class="text-center py-12 text-slate-500">No campaigns detected.</td></tr>
      </tbody>
    </table>
  </div>

  <!-- Actors -->
  <div x-show="tab==='actors'" class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
    <table class="w-full text-sm">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500"><tr><th class="text-left px-4 py-2.5">Actor</th><th class="text-left">Motivation</th><th class="text-left">Techniques</th><th class="text-left">Indicators</th></tr></thead>
      <tbody class="divide-y divide-slate-800">
        <template x-for="a in actors" :key="a.id">
          <tr class="hover:bg-slate-800/30">
            <td class="px-4 py-2.5 font-semibold text-white" x-text="a.name"></td>
            <td class="text-slate-400 text-[12px]" x-text="a.motivation || '—'"></td>
            <td class="text-[10px] font-mono text-cyan-300" x-text="parseArr(a.techniques).join(', ') || '—'"></td>
            <td class="text-[10px] font-mono text-slate-400" x-text="parseArr(a.indicators).length + ' IOC(s)'"></td>
          </tr>
        </template>
        <tr x-show="actors.length===0"><td colspan="4" class="text-center py-12 text-slate-500">No threat actors defined. Create them via the API or threat-intel sync.</td></tr>
      </tbody>
    </table>
  </div>

  <!-- Entity graph -->
  <div x-show="tab==='graph'" class="bg-slate-900/60 border border-slate-800 rounded-xl p-4 space-y-3">
    <div class="flex gap-2">
      <select x-model="gType" class="bg-slate-800 border border-slate-700 rounded px-2 py-1.5 text-xs"><option value="ip">IP</option><option value="host">Host</option><option value="user">User</option><option value="domain">Domain</option><option value="hash">Hash</option></select>
      <input x-model="gValue" @keydown.enter="loadGraph()" placeholder="entity value…" class="bg-slate-800 border border-slate-700 rounded px-3 py-1.5 text-xs flex-1">
      <button @click="loadGraph()" class="text-xs px-3 py-1.5 bg-cyan-500/20 text-cyan-300 border border-cyan-500/30 rounded font-bold">Pivot</button>
    </div>
    <div x-show="graph.nodes && graph.nodes.length" class="space-y-1">
      <div class="text-[11px] text-slate-400">Neighbours of <span class="font-mono text-cyan-300" x-text="gType+':'+gValue"></span>:</div>
      <template x-for="(e,i) in (graph.edges||[])" :key="i">
        <div class="flex items-center gap-2 text-[12px] px-3 py-1.5 bg-slate-800/50 rounded">
          <span class="font-mono text-cyan-200" x-text="e.to"></span>
          <span class="text-slate-500 text-[10px]" x-text="e.relation"></span>
          <div class="flex-1"></div>
          <span class="text-[10px] px-1.5 rounded bg-slate-700 text-slate-300" x-text="'weight '+e.weight"></span>
        </div>
      </template>
    </div>
    <div x-show="graphLoaded && (!graph.edges || graph.edges.length===0)" class="text-center py-8 text-slate-500">No relationships found for that entity.</div>
  </div>

  <div x-show="toast" x-transition class="fixed bottom-4 right-4 bg-slate-800 border border-slate-700 text-slate-200 px-4 py-2 rounded shadow text-xs" x-text="toast"></div>
</div>

<script>
function correlation() {
  return {
    tab:'chains', chains:[], campaigns:[], actors:[], story:{}, graph:{}, graphLoaded:false,
    gType:'ip', gValue:'', toast:'', busy:false,
    init(){ this.loadChains(); this.loadCampaigns(); this.loadActors(); },
    sev(s){ return ({CRITICAL:'bg-rose-500/20 text-rose-300',HIGH:'bg-amber-500/20 text-amber-300',MEDIUM:'bg-yellow-500/20 text-yellow-300',LOW:'bg-sky-500/20 text-sky-300'})[s]||'bg-slate-700 text-slate-300'; },
    parseArr(v){ try{ const o=typeof v==='string'?JSON.parse(v):v; return Array.isArray(o)?o:[]; }catch{ return []; } },
    flash(m){ this.toast=m; clearTimeout(this._t); this._t=setTimeout(()=>this.toast='',2500); },
    async loadChains(){ const r=await fetch('/api/v1/correlation/chains',{credentials:'same-origin'}); if(r.ok)this.chains=(await r.json()).data||[]; },
    async loadCampaigns(){ const r=await fetch('/api/v1/correlation/campaigns',{credentials:'same-origin'}); if(r.ok)this.campaigns=(await r.json()).data||[]; },
    async loadActors(){ const r=await fetch('/api/v1/correlation/actors',{credentials:'same-origin'}); if(r.ok)this.actors=(await r.json()).data||[]; },
    async openChain(id){ const r=await fetch('/api/v1/correlation/chains/'+encodeURIComponent(id),{credentials:'same-origin'}); if(r.ok){ const j=await r.json(); this.story={...this.story,[id]:j.story}; } },
    async loadGraph(){ if(!this.gValue)return; const r=await fetch('/api/v1/correlation/graph?type='+encodeURIComponent(this.gType)+'&value='+encodeURIComponent(this.gValue),{credentials:'same-origin'}); this.graph = r.ok?await r.json():{nodes:[],edges:[]}; this.graphLoaded=true; },
    async recompute(){ this.busy=true; const r=await fetch('/api/v1/correlation/recompute',{method:'POST',headers:{'x-csrf-token':window.CSRF},credentials:'same-origin'}); const j=r.ok?await r.json():{}; this.flash('Chains '+(j.chains??0)+' · Campaigns '+(j.campaigns??0)); this.init(); this.busy=false; },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

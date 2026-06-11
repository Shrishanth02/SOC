<?php
use Spectranox\Core\Auth;
Auth::requireAuth();
Auth::require('alert.read');
$pageTitle = 'UEBA Risk';
ob_start();
?>
<div x-data="ueba()" x-init="init()" class="space-y-4">

  <div class="flex items-center gap-2 bg-slate-900/60 border border-slate-800 rounded-xl p-3">
    <div class="flex gap-1">
      <button @click="tab='entities'" :class="tab==='entities'?'bg-cyan-500/20 text-cyan-300 border-cyan-500/30':'text-slate-400 border-transparent'" class="text-xs px-3 py-1.5 border rounded font-bold">Risk Leaderboard</button>
      <button @click="tab='peers'" :class="tab==='peers'?'bg-cyan-500/20 text-cyan-300 border-cyan-500/30':'text-slate-400 border-transparent'" class="text-xs px-3 py-1.5 border rounded font-bold">Peer Groups</button>
    </div>
    <span class="text-[10px] text-slate-500">— Isolation Forest behavioral scoring · DBSCAN peer outliers · ATO &amp; insider detection</span>
    <div class="flex-1"></div>
    <button @click="recompute()" :disabled="busy" class="text-xs px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 rounded disabled:opacity-40">Recompute</button>
  </div>

  <!-- Risk leaderboard -->
  <div x-show="tab==='entities'" class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
    <table class="w-full text-sm">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500"><tr>
        <th class="text-left px-4 py-2.5">Entity</th><th class="text-left">Class</th>
        <th class="text-center">Risk</th><th class="text-center">Behavior</th><th class="text-center">ATO</th>
        <th class="text-center">Insider</th><th class="text-center">Peer outlier</th><th>Updated</th>
      </tr></thead>
      <tbody class="divide-y divide-slate-800">
        <template x-for="e in entities" :key="e.entity_key">
          <tr class="hover:bg-slate-800/30">
            <td class="px-4 py-2.5 font-semibold text-white" x-text="e.entity_key"></td>
            <td><span class="px-2 py-0.5 rounded text-[10px] bg-slate-800 text-slate-300" x-text="e.entity_class || e.entity_type"></span></td>
            <td class="text-center"><span class="px-2 py-0.5 rounded text-[11px] font-bold" :class="riskClass(e.risk_score)" x-text="Number(e.risk_score).toFixed(0)"></span></td>
            <td class="text-center text-slate-300" x-text="Number(e.behavior_score).toFixed(0)"></td>
            <td class="text-center" :class="Number(e.ato_score)>=50?'text-rose-300 font-bold':'text-slate-400'" x-text="Number(e.ato_score).toFixed(0)"></td>
            <td class="text-center" :class="Number(e.insider_score)>=50?'text-amber-300 font-bold':'text-slate-400'" x-text="Number(e.insider_score).toFixed(0)"></td>
            <td class="text-center" x-text="Number(e.peer_outlier)?'⚠':'—'"></td>
            <td class="text-[11px] font-mono text-slate-500" x-text="(e.updated_at||'').substring(0,16)"></td>
          </tr>
        </template>
        <tr x-show="entities.length===0"><td colspan="8" class="text-center py-12 text-slate-500">No entity scores yet. Scoring runs hourly, or click Recompute.</td></tr>
      </tbody>
    </table>
  </div>

  <!-- Peer groups -->
  <div x-show="tab==='peers'" class="space-y-3">
    <template x-for="g in peers" :key="g.group_key">
      <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-4">
        <div class="flex items-center gap-2">
          <span class="font-semibold text-white" x-text="g.group_key"></span>
          <span class="text-[11px] text-slate-500" x-text="g.member_count + ' members'"></span>
          <div class="flex-1"></div>
          <span x-show="parseArr(g.outliers).length" class="text-[11px] text-rose-300" x-text="parseArr(g.outliers).length + ' outlier(s)'"></span>
        </div>
        <div x-show="parseArr(g.outliers).length" class="mt-2 flex gap-1 flex-wrap">
          <template x-for="o in parseArr(g.outliers)" :key="o"><span class="text-[10px] px-1.5 py-0.5 rounded bg-rose-500/15 text-rose-300 font-mono" x-text="o"></span></template>
        </div>
      </div>
    </template>
    <div x-show="peers.length===0" class="text-center py-12 text-slate-500 bg-slate-900/60 border border-slate-800 rounded-xl">No peer groups computed yet.</div>
  </div>

  <div x-show="toast" x-transition class="fixed bottom-4 right-4 bg-slate-800 border border-slate-700 text-slate-200 px-4 py-2 rounded shadow text-xs" x-text="toast"></div>
</div>

<script>
function ueba() {
  return {
    tab:'entities', entities:[], peers:[], toast:'', busy:false,
    init(){ this.loadEntities(); this.loadPeers(); },
    riskClass(s){ s=Number(s); return s>=70?'bg-rose-500/20 text-rose-300':s>=40?'bg-amber-500/20 text-amber-300':'bg-slate-700 text-slate-300'; },
    parseArr(v){ try{ const o=typeof v==='string'?JSON.parse(v):v; return Array.isArray(o)?o:[]; }catch{ return []; } },
    flash(m){ this.toast=m; clearTimeout(this._t); this._t=setTimeout(()=>this.toast='',2500); },
    async loadEntities(){ const r=await fetch('/api/v1/ueba/entities',{credentials:'same-origin'}); if(r.ok)this.entities=(await r.json()).data||[]; },
    async loadPeers(){ const r=await fetch('/api/v1/ueba/peer-groups',{credentials:'same-origin'}); if(r.ok)this.peers=(await r.json()).data||[]; },
    async recompute(){ this.busy=true; const r=await fetch('/api/v1/ueba/recompute',{method:'POST',headers:{'x-csrf-token':window.CSRF},credentials:'same-origin'}); const j=r.ok?await r.json():{}; this.flash('Scored '+(j.scored??0)+' entities'); this.init(); this.busy=false; },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

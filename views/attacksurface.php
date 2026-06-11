<?php
use Spectranox\Core\Auth;
Auth::requireAuth();
$pageTitle = 'Attack Surface';
ob_start();
?>
<div x-data="asm()" x-init="load()" class="space-y-4">

  <div class="flex items-center gap-2 bg-slate-900/60 border border-slate-800 rounded-xl p-3">
    <div class="text-sm font-semibold text-white">External Attack Surface</div>
    <span class="text-[10px] text-slate-500">— internet-reachable assets, open ports, and known vulnerabilities</span>
    <div class="flex-1"></div>
    <button @click="recompute()" :disabled="busy" class="text-xs px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 rounded disabled:opacity-40">Recompute exposure</button>
  </div>

  <div class="grid grid-cols-2 md:grid-cols-6 gap-3">
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">External assets</div><div class="text-xl font-bold text-white" x-text="g.summary ? g.summary.external_assets : 0"></div></div>
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Top exposure</div><div class="text-xl font-bold text-amber-300" x-text="g.summary ? Number(g.summary.top_exposure).toFixed(0) : 0"></div></div>
    <template x-for="sev in ['CRITICAL','HIGH','MEDIUM','LOW']" :key="sev">
      <div class="bg-slate-900/60 border border-slate-800 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500" x-text="sev+' vulns'"></div><div class="text-xl font-bold" :class="vsevClass(sev)" x-text="g.summary && g.summary.vuln_summary ? (g.summary.vuln_summary[sev]||0) : 0"></div></div>
    </template>
  </div>

  <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-4">
    <div class="text-xs uppercase tracking-widest text-slate-500 mb-3">Surface map</div>
    <div class="space-y-3">
      <template x-for="a in assetNodes()" :key="a.id">
        <div class="border border-slate-800 rounded-lg p-3">
          <div class="flex items-center gap-2">
            <span class="w-2 h-2 rounded-full bg-cyan-400"></span>
            <span class="font-semibold text-white" x-text="a.label"></span>
            <span class="px-2 py-0.5 rounded text-[10px] font-bold" :class="expClass(a.exposure)" x-text="'exposure '+Number(a.exposure).toFixed(0)"></span>
          </div>
          <div class="flex gap-1 flex-wrap mt-2 pl-4">
            <template x-for="p in portsFor(a.id)" :key="p.id"><span class="text-[10px] px-1.5 py-0.5 rounded bg-slate-800 text-slate-300 font-mono" x-text="'port '+p.label"></span></template>
            <template x-for="v in vulnsFor(a.id)" :key="v.id"><span class="text-[10px] px-1.5 py-0.5 rounded" :class="vsevBg(v.severity)" x-text="v.label"></span></template>
          </div>
        </div>
      </template>
      <div x-show="assetNodes().length===0" class="text-center py-10 text-slate-500">No external-facing assets yet. Import an Nmap scan or run Shodan/Censys enrichment, then mark assets external-facing.</div>
    </div>
  </div>
</div>

<script>
function asm() {
  return {
    g: { nodes:[], edges:[], summary:{} }, busy:false,
    async load(){ const r=await fetch('/api/v1/assets/attack-surface',{credentials:'same-origin'}); if(r.ok)this.g=await r.json(); },
    assetNodes(){ return (this.g.nodes||[]).filter(n=>n.kind==='asset'); },
    childrenOf(id, kind){ const ids=(this.g.edges||[]).filter(e=>e.from===id).map(e=>e.to); return (this.g.nodes||[]).filter(n=>ids.includes(n.id)&&n.kind===kind); },
    portsFor(id){ return this.childrenOf(id,'port'); },
    vulnsFor(id){ return this.childrenOf(id,'vuln'); },
    expClass(s){ s=Number(s); return s>=70?'bg-rose-500/20 text-rose-300':s>=40?'bg-amber-500/20 text-amber-300':'bg-slate-700 text-slate-300'; },
    vsevClass(s){ return ({CRITICAL:'text-rose-300',HIGH:'text-amber-300',MEDIUM:'text-yellow-300',LOW:'text-sky-300'})[s]||'text-slate-300'; },
    vsevBg(s){ return ({CRITICAL:'bg-rose-500/20 text-rose-300',HIGH:'bg-amber-500/20 text-amber-300',MEDIUM:'bg-yellow-500/20 text-yellow-300',LOW:'bg-sky-500/20 text-sky-300'})[s]||'bg-slate-700 text-slate-300'; },
    async recompute(){ this.busy=true; await fetch('/api/v1/assets/exposure',{method:'POST',headers:{'x-csrf-token':window.CSRF},credentials:'same-origin'}); await this.load(); this.busy=false; },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

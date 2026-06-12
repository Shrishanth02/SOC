<?php
use Spectranox\Core\Auth;
Auth::requireAuth();
Auth::require('alert.read');
$pageTitle = 'Security Data Lake';
ob_start();
?>
<div x-data="datalake()" x-init="init()" class="space-y-4 max-w-5xl">

  <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-4 flex items-center gap-3">
    <div>
      <div class="text-sm font-semibold text-white">Search backend</div>
      <div class="text-[11px] text-slate-500">Events / logs / telemetry store</div>
    </div>
    <span class="px-2 py-0.5 rounded text-[11px] font-bold uppercase"
          :class="status.opensearch ? 'bg-emerald-500/15 text-emerald-300' : 'bg-slate-700 text-slate-300'"
          x-text="status.driver || '…'"></span>
    <span class="text-[11px] text-slate-400" x-text="status.note || ''"></span>
    <div class="flex-1"></div>
    <code class="text-[10px] text-slate-500 font-mono" x-text="status.events_index || ''"></code>
  </div>

  <div class="flex flex-wrap items-center gap-2 bg-slate-900/60 border border-slate-800 rounded-xl p-3">
    <input x-model="q" @keydown.enter="run()" type="text" placeholder="Search events (free text or query_string)…" class="bg-slate-800 border border-slate-700 rounded px-3 py-1.5 text-xs flex-1 min-w-[220px]">
    <select x-model="severity" class="bg-slate-800 border border-slate-700 rounded px-2 py-1.5 text-xs"><option value="">Any severity</option><option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option><option>INFO</option></select>
    <select x-model="category" class="bg-slate-800 border border-slate-700 rounded px-2 py-1.5 text-xs"><option value="">Any category</option><option>authentication</option><option>network</option><option>process</option><option>web</option><option>file</option></select>
    <button @click="run()" class="text-xs px-3 py-1.5 bg-cyan-500/20 text-cyan-300 border border-cyan-500/30 rounded font-bold">Search</button>
  </div>

  <div class="text-[11px] text-slate-500" x-show="searched"><span x-text="result.total"></span> matches · backend <span x-text="result.driver"></span></div>

  <div class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
    <table class="w-full text-sm">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500"><tr>
        <th class="text-left px-4 py-2.5">Time</th><th class="text-left">Severity</th><th class="text-left">Category</th>
        <th class="text-left">Source IP</th><th class="text-left">User</th><th class="text-left">Message</th>
      </tr></thead>
      <tbody class="divide-y divide-slate-800">
        <template x-for="(h,i) in (result.hits||[])" :key="i">
          <tr class="hover:bg-slate-800/30">
            <td class="px-4 py-2 text-[11px] font-mono text-slate-500" x-text="(h.occurred_at||'').toString().substring(0,19)"></td>
            <td><span class="px-2 py-0.5 rounded text-[10px] font-bold" :class="sev(h.severity)" x-text="h.severity"></span></td>
            <td class="text-[12px] text-slate-300" x-text="h.category"></td>
            <td class="text-[11px] font-mono text-slate-400" x-text="h.src_ip || '—'"></td>
            <td class="text-[12px] text-slate-300" x-text="h.user_name || '—'"></td>
            <td class="text-[11px] text-slate-400 truncate max-w-md" x-text="h.message || h.http_url || h.command_line || ''"></td>
          </tr>
        </template>
        <tr x-show="!searched"><td colspan="6" class="text-center py-12 text-slate-500">
          <svg viewBox="0 0 24 24" class="w-10 h-10 mx-auto mb-3 text-slate-600" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.7 4 3 9 3s9-1.3 9-3V5M3 12c0 1.7 4 3 9 3s9-1.3 9-3"/></svg>
          <div class="text-sm">Search the security data lake</div>
          <div class="text-[11px] mt-1">Enter free text or a <code class="text-slate-400">field:value</code> query (e.g. <code class="text-slate-400">action:sqli*</code>), pick a severity/category, then Search.</div>
          <div class="text-[11px] mt-2 text-slate-600" x-show="status.driver && !status.opensearch">Backend: <b x-text="status.driver"></b> — on shared hosting the lake falls back to the MySQL <code>events</code> store. This is expected; OpenSearch is a VPS upgrade for faster full-text search at scale.</div>
        </td></tr>
        <tr x-show="searched && (!result.hits || result.hits.length===0)"><td colspan="6" class="text-center py-12 text-slate-500">
          <div class="text-sm">No matching events.</div>
          <div class="text-[11px] mt-1">Try broadening the time/severity filters or clearing the query. If the platform is freshly deployed, events appear here once the web sensor or EDR agent starts ingesting.</div>
        </td></tr>
      </tbody>
    </table>
  </div>
</div>

<script>
function datalake() {
  return {
    status:{}, q:'', severity:'', category:'', result:{total:0,hits:[],driver:''}, searched:false,
    sev(s){ return ({CRITICAL:'bg-rose-500/20 text-rose-300',HIGH:'bg-amber-500/20 text-amber-300',MEDIUM:'bg-yellow-500/20 text-yellow-300',LOW:'bg-sky-500/20 text-sky-300'})[s]||'bg-slate-700 text-slate-300'; },
    async init(){ const r=await fetch('/api/v1/search/status',{credentials:'same-origin'}); if(r.ok)this.status=await r.json(); },
    async run(){
      const r=await fetch('/api/v1/search',{method:'POST',headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF},credentials:'same-origin',body:JSON.stringify({q:this.q,severity:this.severity,category:this.category,size:200})});
      this.result = r.ok?await r.json():{total:0,hits:[],driver:'error'}; this.searched=true;
    },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

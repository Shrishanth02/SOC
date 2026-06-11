<?php
use Spectranox\Core\Auth;
Auth::requireAuth();
$pageTitle = 'Threat Intelligence';
ob_start();
?>
<div x-data="intel()" x-init="load()" @spx-refresh.window="load()" class="space-y-4">

  <div class="bg-slate-900/60 border border-slate-800 rounded-xl">
    <div class="border-b border-slate-800 flex items-center">
      <template x-for="t in tabs" :key="t.key">
        <button @click="tab = t.key" :class="tab === t.key ? 'text-cyan-400 border-b-2 border-cyan-400' : 'text-slate-400 hover:text-white border-b-2 border-transparent'" class="px-5 py-3 text-sm font-semibold transition" x-text="t.label"></button>
      </template>
      <div class="flex-1"></div>
      <div class="px-4 text-[11px] text-slate-500" x-text="iocs.length + ' IOCs in DB'"></div>
    </div>

    <div x-show="tab === 'lookup'" class="p-5 space-y-4">
      <div class="flex gap-2">
        <input x-model="lookupValue" @keydown.enter="doLookup()" type="text" placeholder="IP, domain, hash, or URL…" class="flex-1 bg-slate-800 border border-slate-700 rounded px-3 py-2 text-sm font-mono focus:outline-none focus:border-cyan-500">
        <button @click="doLookup()" :disabled="!lookupValue || running" class="px-4 py-2 bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-sm font-bold rounded disabled:opacity-40"><span x-show="!running">Lookup</span><span x-show="running">…</span></button>
      </div>
      <div x-show="lookupResult" class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
        <template x-for="src in (lookupResult?.sources || [])" :key="src.name">
          <div class="bg-slate-900/80 border border-slate-800 rounded-lg p-3">
            <div class="flex items-center justify-between mb-2">
              <div class="text-xs font-bold text-white" x-text="src.name"></div>
              <span :class="src.malicious ? 'bg-rose-500/20 text-rose-300' : 'bg-emerald-500/20 text-emerald-300'" class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" x-text="src.malicious ? 'MAL' : 'OK'"></span>
            </div>
            <div class="text-[11px] text-slate-300 space-y-1">
              <template x-for="(v, k) in src.details" :key="k">
                <div class="flex justify-between gap-2"><span class="text-slate-500 uppercase text-[9px] tracking-widest" x-text="k"></span><span class="font-mono truncate text-right" x-text="v"></span></div>
              </template>
            </div>
          </div>
        </template>
      </div>
      <div x-show="lookupResult" class="bg-slate-800/40 border border-slate-700 rounded-lg p-3 flex items-center justify-between">
        <div class="text-xs text-slate-300">Verdict: <span :class="lookupResult?.verdict === 'malicious' ? 'text-rose-300 font-bold' : 'text-emerald-300 font-bold'" x-text="(lookupResult?.verdict || '—').toUpperCase()"></span><span class="text-slate-500 ml-2" x-text="'confidence ' + (lookupResult?.confidence || 0) + '%'"></span></div>
        <div class="flex gap-2">
          <button @click="addIoc('allow')" class="text-[10px] px-2 py-1 bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-300 border border-emerald-500/30 rounded font-bold">Allowlist</button>
          <button @click="addIoc('block')" class="text-[10px] px-2 py-1 bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 border border-rose-500/30 rounded font-bold">Block</button>
        </div>
      </div>
    </div>

    <div x-show="tab === 'iocs'" class="p-5 space-y-3">
      <div class="flex gap-2">
        <input x-model="iocSearch" @input.debounce.300ms="filterIocs()" type="text" placeholder="Search IOCs…" class="flex-1 bg-slate-800 border border-slate-700 rounded px-3 py-1.5 text-xs">
        <select x-model="iocKind" @change="filterIocs()" class="bg-slate-800 border border-slate-700 rounded px-2 py-1.5 text-xs"><option value="">All</option><option>ip</option><option>domain</option><option>url</option><option>hash</option></select>
        <button @click="addIocPrompt()" class="text-xs px-3 py-1.5 bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 border border-cyan-500/30 rounded">+ Add</button>
      </div>
      <table class="w-full text-sm">
        <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500"><tr><th class="text-left px-3 py-2">Value</th><th>Kind</th><th>Action</th><th>Source</th><th class="text-center">Hits</th><th class="text-right pr-3">Added</th></tr></thead>
        <tbody class="divide-y divide-slate-800">
          <template x-for="i in iocsFiltered" :key="i.id">
            <tr class="hover:bg-slate-800/30">
              <td class="px-3 py-2 font-mono text-[11px] text-slate-300" x-text="i.value"></td>
              <td class="text-[10px] uppercase font-bold text-cyan-400" x-text="i.kind"></td>
              <td><span :class="i.action === 'block' ? 'bg-rose-500/20 text-rose-300' : 'bg-emerald-500/20 text-emerald-300'" class="px-1.5 py-0.5 rounded text-[9px] font-bold uppercase" x-text="i.action"></span></td>
              <td class="text-[11px] text-slate-400" x-text="i.source || '—'"></td>
              <td class="text-center font-mono text-[11px] text-slate-400" x-text="i.hits || 0"></td>
              <td class="text-right pr-3 text-[10px] font-mono text-slate-500" x-text="i.created_at"></td>
            </tr>
          </template>
          <tr x-show="iocsFiltered.length === 0"><td colspan="6" class="text-center py-8 text-slate-500">No IOCs yet.</td></tr>
        </tbody>
      </table>
    </div>

    <div x-show="tab === 'feeds'" class="p-5">
      <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
        <template x-for="f in feeds" :key="f.name">
          <div class="bg-slate-900/80 border border-slate-800 rounded-lg p-4">
            <div class="flex items-center justify-between mb-2">
              <div class="font-bold text-white" x-text="f.name"></div>
              <span :class="f.enabled ? 'bg-emerald-500/20 text-emerald-300' : 'bg-slate-700 text-slate-400'" class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" x-text="f.enabled ? 'ENABLED' : 'DISABLED'"></span>
            </div>
            <div class="text-[11px] text-slate-400 mb-3" x-text="f.description"></div>
            <div class="grid grid-cols-3 gap-2 text-[10px]">
              <div><div class="text-slate-500 uppercase">Indicators</div><div class="font-bold text-cyan-400" x-text="(f.count||0).toLocaleString()"></div></div>
              <div><div class="text-slate-500 uppercase">Refresh</div><div class="text-slate-300" x-text="f.interval"></div></div>
              <div><div class="text-slate-500 uppercase">Last run</div><div class="text-slate-300" x-text="f.last_run || 'never'"></div></div>
            </div>
            <button @click="runFeed(f.id)" class="mt-3 text-[10px] px-3 py-1 bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 border border-cyan-500/30 rounded font-bold">Run now</button>
          </div>
        </template>
      </div>
    </div>
  </div>
</div>

<script>
function intel() {
  return {
    tab: 'lookup',
    tabs: [{key:'lookup',label:'IOC Lookup'},{key:'iocs',label:'IOC Database'},{key:'feeds',label:'Feeds'}],
    lookupValue: '', lookupResult: null, running: false,
    iocs: [], iocsFiltered: [], iocSearch: '', iocKind: '',
    feeds: [
      { id:'abuseipdb', name:'AbuseIPDB',    description:'Crowdsourced abusive IP database',     enabled:true,  count:0, interval:'1h' },
      { id:'virustotal',name:'VirusTotal',   description:'Multi-engine file + URL reputation',   enabled:true,  count:0, interval:'on-demand' },
      { id:'otx',       name:'AlienVault OTX',description:'Open Threat Exchange community feeds', enabled:true,  count:0, interval:'6h' },
      { id:'emerging',  name:'Emerging Threats',description:'Suricata rule set',                  enabled:false, count:0, interval:'24h' },
    ],
    async load() {
      try { const r = await fetch('/api/v1/iocs',{credentials:'same-origin'}); const j = r.ok?await r.json():{data:[]}; this.iocs = j.data||j; this.filterIocs(); } catch { this.iocs = []; }
    },
    filterIocs() { const q=this.iocSearch.toLowerCase(); this.iocsFiltered = this.iocs.filter(i => (!q||(i.value||'').toLowerCase().includes(q)) && (!this.iocKind||i.kind===this.iocKind)); },
    async doLookup() { if(!this.lookupValue)return; this.running=true; try{ const r=await fetch('/api/v1/intel/lookup?value='+encodeURIComponent(this.lookupValue),{credentials:'same-origin'}); this.lookupResult = r.ok?await r.json():{verdict:'unknown',confidence:0,sources:[]}; } catch { this.lookupResult={verdict:'error',confidence:0,sources:[]}; } this.running=false; },
    async addIoc(action) { await fetch('/api/v1/iocs',{method:'POST',headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF},credentials:'same-origin',body:JSON.stringify({value:this.lookupValue,kind:this.detectKind(this.lookupValue),action,source:'manual'})}); alert('IOC saved.'); this.load(); },
    async addIocPrompt() { const v=prompt('IOC value:'); if(!v)return; const a=confirm('Block (OK) or Allowlist (Cancel)?')?'block':'allow'; await fetch('/api/v1/iocs',{method:'POST',headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF},credentials:'same-origin',body:JSON.stringify({value:v,kind:this.detectKind(v),action:a,source:'manual'})}); this.load(); },
    async runFeed(id) { await fetch('/api/v1/intel/feeds/'+id+'/run',{method:'POST',headers:{'x-csrf-token':window.CSRF},credentials:'same-origin'}); alert('Refresh queued.'); },
    detectKind(v) { if(/^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$/i.test(v))return'hash'; if(/^\d+\.\d+\.\d+\.\d+/.test(v))return'ip'; if(/^https?:\/\//.test(v))return'url'; return'domain'; },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

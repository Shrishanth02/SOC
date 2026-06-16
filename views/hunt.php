<?php
use Spectranox\Core\Auth;
Auth::requireAuth();
$pageTitle = 'Threat Hunting';
ob_start();
?>
<div x-data="hunt()" x-init="init()" class="space-y-4">

  <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-4 space-y-3">
    <div class="flex items-center gap-2 flex-wrap">
      <h2 class="text-sm font-semibold text-white">Threat Hunting</h2>
      <div class="flex gap-1">
        <template x-for="m in modes" :key="m.id">
          <button @click="mode=m.id; results=[]; entitySummary=null; searched=false"
                  :class="mode===m.id ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/30' : 'text-slate-400 border-transparent hover:text-white'"
                  class="text-[11px] px-2.5 py-1 border rounded-full font-semibold" x-text="m.label"></button>
        </template>
      </div>
      <span x-show="['timeline','entity'].includes(mode)" class="flex items-center gap-1">
        <select x-model="entityType" class="text-[11px] bg-slate-800 border border-slate-700 rounded px-2 py-1 text-slate-300"><option value="ip">IP</option><option value="user">User</option><option value="host">Host</option></select>
      </span>
    </div>

    <textarea x-show="mode==='sigma'" x-model="sigmaRule" spellcheck="false" rows="6"
              placeholder="Paste a Sigma rule (YAML)…&#10;title: My Hunt&#10;logsource:&#10;  category: process&#10;detection:&#10;  sel:&#10;    process_name|contains: powershell&#10;  condition: sel"
              class="w-full bg-slate-950 border border-slate-700 rounded-lg p-3 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"></textarea>

    <!-- One aligned row: input + time range + Run + Ask AI (all h-11) -->
    <div class="flex items-center gap-2">
      <div class="relative flex-1">
        <svg class="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-slate-500 pointer-events-none" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M4 17l6-6-6-6M12 19h8"/></svg>
        <input x-model="query" @keydown.enter.prevent="search()" type="text" spellcheck="false" autocomplete="off" autocapitalize="off" x-show="mode!=='sigma'"
               :placeholder="placeholder()"
               class="w-full h-11 bg-slate-950 border border-slate-700 rounded-lg pl-9 pr-3 text-sm font-mono text-slate-200 focus:outline-none focus:border-cyan-500">
      </div>
      <select x-model="timeRange" @change="timeRange!=='custom' && search()" class="h-11 bg-slate-800 border border-slate-700 rounded-lg px-3 text-xs text-slate-300 shrink-0">
        <option value="1">Last 1h</option><option value="6">Last 6h</option><option value="12">Last 12h</option><option value="24">Last 24h</option><option value="168">Last 7d</option><option value="720">Last 30d</option><option value="1440">Last 60d</option><option value="2160">Last 90d</option><option value="4320">Last 180d</option><option value="custom">Custom Range…</option>
      </select>
      <template x-if="timeRange==='custom'">
        <div class="flex items-center gap-1 shrink-0">
          <input type="datetime-local" x-model="customFrom" @change="search()" class="h-11 bg-slate-800 border border-slate-700 rounded-lg px-2 text-xs text-slate-300">
          <span class="text-slate-500 text-xs">→</span>
          <input type="datetime-local" x-model="customTo" @change="search()" class="h-11 bg-slate-800 border border-slate-700 rounded-lg px-2 text-xs text-slate-300">
        </div>
      </template>
      <button @click="search()" :disabled="running" class="h-11 px-5 bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 text-sm font-bold rounded-lg inline-flex items-center gap-2 shrink-0">
        <svg x-show="!running" class="w-4 h-4" fill="currentColor" viewBox="0 0 24 24"><path d="M8 5v14l11-7z"/></svg>
        <svg x-show="running" class="w-4 h-4 animate-spin" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M12 3a9 9 0 100 18 9 9 0 000-18" opacity=".3"/><path d="M12 3a9 9 0 019 9"/></svg>
        <span x-text="running ? 'Running' : 'Run'"></span>
      </button>
      <button @click="askAI()" title="Describe in plain English; AI writes the query" class="h-11 px-4 bg-fuchsia-500/15 hover:bg-fuchsia-500/25 text-fuchsia-300 text-sm font-semibold rounded-lg border border-fuchsia-500/30 inline-flex items-center gap-1.5 shrink-0">
        <svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M12 3v3m0 12v3m9-9h-3M6 12H3m13.5-6.5l-2 2m-7 7l-2 2m11 0l-2-2m-7-7l-2-2"/></svg>
        Ask AI
      </button>
    </div>

    <div class="flex flex-wrap items-center gap-2">
      <span class="text-[10px] uppercase tracking-widest text-slate-600">Quick filters:</span>
      <template x-for="ex in examples" :key="ex.q">
        <button @click="query = ex.q; search()" class="text-[11px] px-2.5 py-1 bg-slate-800 hover:bg-cyan-500/15 hover:text-cyan-300 border border-slate-700 hover:border-cyan-500/30 rounded-full text-slate-400 transition" x-text="ex.label"></button>
      </template>
    </div>

    <div class="flex flex-wrap items-center gap-2" x-show="(packs||[]).length">
      <span class="text-[10px] uppercase tracking-widest text-slate-600">Hunt packs:</span>
      <template x-for="p in (packs||[])" :key="p.id">
        <button @click="runPack(p)" :title="p.description"
                class="text-[11px] px-2.5 py-1 bg-fuchsia-500/10 hover:bg-fuchsia-500/20 text-fuchsia-300 border border-fuchsia-500/30 rounded-full transition inline-flex items-center gap-1">
          <svg class="w-3 h-3" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M4 17l6-6-6-6M12 19h8"/></svg>
          <span x-text="p.name"></span>
        </button>
      </template>
    </div>
  </div>

  <!-- Entity hunt summary -->
  <div x-show="entitySummary" class="bg-slate-900/60 border border-cyan-500/20 rounded-xl p-4">
    <div class="text-sm font-semibold text-white mb-2">Entity profile · <span class="font-mono text-cyan-300" x-text="entitySummary && entitySummary.entity"></span></div>
    <div class="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
      <div><div class="text-[10px] uppercase tracking-widest text-slate-500">Events</div><div class="text-lg font-bold text-white" x-text="entitySummary && entitySummary.summary ? entitySummary.summary.c : 0"></div></div>
      <div><div class="text-[10px] uppercase tracking-widest text-slate-500">High/Crit</div><div class="text-lg font-bold text-amber-300" x-text="entitySummary && entitySummary.summary ? (entitySummary.summary.high_sev||0) : 0"></div></div>
      <div><div class="text-[10px] uppercase tracking-widest text-slate-500">First seen</div><div class="text-[11px] font-mono text-slate-300" x-text="entitySummary && entitySummary.summary ? (entitySummary.summary.first_seen||'').substring(0,16) : ''"></div></div>
      <div><div class="text-[10px] uppercase tracking-widest text-slate-500">IOC match</div><div class="text-[11px]" x-text="entitySummary && entitySummary.ioc ? (entitySummary.ioc.kind+' ('+entitySummary.ioc.severity+')') : 'none'"></div></div>
    </div>
    <div class="mt-2 flex gap-1 flex-wrap" x-show="entitySummary && entitySummary.related_entities && entitySummary.related_entities.length">
      <span class="text-[10px] text-slate-500">Related:</span>
      <template x-for="re in (entitySummary ? entitySummary.related_entities : [])" :key="re"><span class="text-[10px] px-1.5 py-0.5 rounded bg-slate-800 text-cyan-200 font-mono" x-text="re"></span></template>
    </div>
  </div>

  <div class="grid grid-cols-1 xl:grid-cols-4 gap-4">
    <div class="xl:col-span-3 bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
      <div class="px-4 py-2.5 border-b border-slate-800 flex items-center justify-between">
        <div class="text-xs uppercase tracking-widest text-slate-500">Results · <span class="text-cyan-400 font-bold" x-text="results.length"></span> events</div>
        <button @click="exportCsv()" x-show="results.length > 0" class="text-[11px] text-slate-400 hover:text-white">Export CSV</button>
      </div>
      <div class="max-h-[600px] overflow-y-auto">
        <table class="w-full text-xs">
          <thead class="bg-slate-900/80 sticky top-0 text-[9px] uppercase tracking-widest text-slate-500"><tr><th class="text-left px-3 py-2">Time</th><th class="text-left">Sev</th><th class="text-left">Category</th><th class="text-left">Source</th><th class="text-left">Action / message</th><th class="text-right pr-3">MITRE</th></tr></thead>
          <tbody class="divide-y divide-slate-800/60 font-mono">
            <template x-for="(e, idx) in results" :key="idx">
              <tr class="hover:bg-slate-800/40 cursor-pointer" @click="selected = e">
                <td class="px-3 py-1.5 text-slate-500 whitespace-nowrap" x-text="(e.occurred_at || '').substring(0,19)"></td>
                <td><span :class="sevClass(e.severity)" class="px-1.5 rounded text-[8px] font-bold uppercase" x-text="e.severity"></span></td>
                <td class="text-cyan-400 truncate" x-text="e.category"></td>
                <td class="text-slate-400 truncate max-w-[160px]" x-text="e.src_ip || e.host_name || '—'"></td>
                <td class="text-slate-300 truncate max-w-md" x-text="e.action || e.message"></td>
                <td class="text-right pr-3 text-[10px] text-slate-500" x-text="e.mitre_technique || ''"></td>
              </tr>
            </template>
            <tr x-show="!running && results.length === 0"><td colspan="6" class="px-4 py-16 text-center text-slate-500"><svg viewBox="0 0 24 24" class="w-10 h-10 mx-auto mb-2 text-slate-600" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M21 21l-4.3-4.3M17 11A6 6 0 1 1 5 11a6 6 0 0 1 12 0z"/></svg><span x-show="searched">No events match this query.</span><span x-show="!searched">Run a query (or click a quick filter) to start hunting.</span></td></tr>
          </tbody>
        </table>
      </div>
    </div>

    <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-4">
      <div class="text-xs uppercase tracking-widest text-slate-500 mb-3">Event detail</div>
      <template x-if="selected">
        <div class="space-y-2 text-xs max-h-[600px] overflow-y-auto">
          <template x-for="(v, k) in selected" :key="k">
            <div x-show="v"><div class="text-[10px] uppercase tracking-widest text-slate-600" x-text="k"></div><div class="text-slate-300 break-all font-mono text-[11px]" x-text="(typeof v === 'object') ? JSON.stringify(v) : v"></div></div>
          </template>
        </div>
      </template>
      <template x-if="!selected"><div class="text-xs text-slate-500">Click an event to inspect its full detail.</div></template>
    </div>
  </div>
</div>

<script>
function hunt() {
  return {
    query: '', timeRange: '720', customFrom: '', customTo: '', results: [], running: false, searched: false, selected: null,
    mode: 'kql', sigmaRule: '', entityType: 'ip', entitySummary: null,
    modes: [
      { id:'kql', label:'KQL' }, { id:'sigma', label:'Sigma' }, { id:'ioc', label:'IOC' },
      { id:'timeline', label:'Timeline' }, { id:'attack', label:'ATT&CK' }, { id:'entity', label:'Entity' },
    ],
    placeholder() {
      return ({
        kql:'category:web   action:sqli*   severity:CRITICAL   src_ip:106.222.*',
        ioc:'1.2.3.4  or paste a value; empty = hunt your IOC database',
        timeline:'entity value (e.g. 10.0.0.5 / alice / WEB01)',
        attack:'T1059  or  T1059.001  or a tactic name (Execution)',
        entity:'entity value (e.g. 10.0.0.5 / alice / WEB01)',
      })[this.mode] || '';
    },
    examples: [
      { label:'All web attacks', q:'category:web' },
      { label:'SQL injection',   q:'action:sqli*' },
      { label:'XSS',             q:'action:xss*' },
      { label:'Command/RCE',     q:'action:cmd*' },
      { label:'Path traversal',  q:'action:path*' },
      { label:'Brute force',     q:'action:auth*' },
      { label:'Critical only',   q:'severity:CRITICAL' },
    ],
    packs: [],
    async init() {
      try { const r = await fetch('/api/v1/hunt/packs', { credentials:'same-origin' }); if (r.ok) { const j = await r.json(); this.packs = j.data || []; } } catch (e) {}
    },
    async runPack(p) {
      // Reflect the pack in the UI, then execute it server-side (records the run).
      this.mode = p.hunt_type; this.searched = true; this.entitySummary = null;
      const qj = (typeof p.query_json === 'string') ? (JSON.parse(p.query_json || '{}')) : (p.query_json || {});
      if (qj.q) this.query = qj.q; else if (qj.value) this.query = qj.value;
      this.running = true;
      try {
        const r = await fetch('/api/v1/hunt/' + p.id + '/run', { method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body:'{}' });
        const j = r.ok ? await r.json() : { data: [], error: 'http_' + r.status };
        if (this.mode === 'entity') { this.entitySummary = j; this.results = []; }
        else { this.results = j.data || []; }
      } catch (e) { this.results = []; }
      this.running = false;
    },
    async search() {
      this.running = true; this.searched = true; this.entitySummary = null;
      let hours, customFrom = null, customTo = null;
      if (this.timeRange === 'custom') {
        if (!this.customFrom) { this.running = false; return; }   // wait for a start date
        customFrom = this.customFrom; customTo = this.customTo || new Date().toISOString().slice(0,16);
        hours = Math.max(1, Math.ceil((Date.now() - new Date(customFrom).getTime()) / 3600000));
      } else {
        hours = parseInt(this.timeRange);
      }
      let payload = { mode:this.mode, hours, window:hours, limit:500 };
      if (customFrom) { payload.from = customFrom.replace('T',' ') + ':00'; payload.to = customTo.replace('T',' ') + ':00'; }
      if (this.mode === 'kql')         payload.q = this.query;
      else if (this.mode === 'sigma')  payload.rule = this.sigmaRule;
      else if (this.mode === 'ioc')    payload.values = this.query ? this.query.split(/[\s,]+/).filter(Boolean) : [];
      else if (this.mode === 'attack') payload.value = this.query;
      else { payload.type = this.entityType; payload.value = this.query; } // timeline / entity
      try {
        const r = await fetch('/api/v1/hunt', { method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body:JSON.stringify(payload) });
        const j = r.ok ? await r.json() : { data: [], error: 'http_' + r.status };
        if (this.mode === 'entity') { this.entitySummary = j; this.results = []; }
        else { this.results = j.data || []; }
        if (j.error) console.warn('Hunt error:', j.error, j.message || '');
      } catch (e) { this.results = []; console.warn('Hunt request failed', e); }
      this.running = false;
    },
    async askAI() { const nl=prompt('Describe what to hunt for in plain English:'); if(!nl)return; try{const r=await fetch('/api/v1/ai/hunt',{method:'POST',headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF},credentials:'same-origin',body:JSON.stringify({prompt:nl})}); if(r.ok){const j=await r.json(); this.query=j.query||j.q||''; if(this.query)this.search(); else alert('AI returned no query (is ANTHROPIC_API_KEY set?).');} else alert('AI unavailable — set ANTHROPIC_API_KEY in .env.');}catch{alert('AI request failed.');} },
    sevClass(s) { return {CRITICAL:'bg-rose-500/30 text-rose-300',HIGH:'bg-amber-500/30 text-amber-300',MEDIUM:'bg-yellow-500/30 text-yellow-300',LOW:'bg-sky-500/30 text-sky-300',INFO:'bg-slate-500/30 text-slate-300'}[s]||'bg-slate-500/30 text-slate-300'; },
    exportCsv() { if(!this.results.length)return; const k=Object.keys(this.results[0]); const csv=[k.join(',')].concat(this.results.map(r=>k.map(x=>JSON.stringify(r[x]??'')).join(','))).join('\n'); const b=new Blob([csv],{type:'text/csv'}); const a=document.createElement('a'); a.href=URL.createObjectURL(b); a.download='hunt-'+Date.now()+'.csv'; a.click(); },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

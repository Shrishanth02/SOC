<?php
use Spectranox\Core\Auth; Auth::requireAuth();
$pageTitle = 'Threat Intelligence';
ob_start();
?>
<div x-data="intel()" x-init="load()" class="space-y-5">
  <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-5">
    <div class="text-xs uppercase tracking-widest text-slate-500 mb-2">Lookup</div>
    <form @submit.prevent="lookup()" class="flex gap-2">
      <select x-model="kind" class="bg-slate-800 border border-slate-700 rounded px-3 py-2 text-sm">
        <option>ip</option><option>sha256</option><option>url</option><option>domain</option>
      </select>
      <input x-model="value" class="flex-1 bg-slate-800 border border-slate-700 rounded px-3 py-2 text-sm font-mono" placeholder="value">
      <button class="bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold px-4 rounded text-sm">Look up</button>
    </form>
    <pre x-show="result" class="mt-3 bg-slate-950 text-slate-300 text-xs p-3 rounded overflow-auto max-h-96" x-text="result"></pre>
  </div>

  <div class="bg-slate-900/60 border border-slate-800 rounded-xl">
    <div class="px-5 py-3 border-b border-slate-800 flex justify-between items-center">
      <div class="text-sm font-semibold">IOCs (<span x-text="iocs.length"></span>)</div>
      <button @click="add()" class="text-xs bg-slate-800 hover:bg-slate-700 px-3 py-1 rounded">+ Add IOC</button>
    </div>
    <table class="w-full text-sm">
      <thead class="bg-slate-900/40 text-[10px] uppercase tracking-widest text-slate-500"><tr>
        <th class="text-left px-4 py-2">Kind</th><th class="text-left">Value</th><th class="text-left">Source</th><th class="text-left">Sev</th><th class="text-right">Conf</th><th class="text-right">Hits</th>
      </tr></thead>
      <tbody class="divide-y divide-slate-800">
        <template x-for="i in iocs" :key="i.id">
          <tr>
            <td class="px-4 py-2 text-cyan-300 font-mono text-xs" x-text="i.kind"></td>
            <td class="font-mono text-xs text-slate-200" x-text="i.value"></td>
            <td class="text-xs text-slate-400" x-text="i.source"></td>
            <td><span :class="sevClass(i.severity)" class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" x-text="i.severity"></span></td>
            <td class="text-right font-mono" x-text="i.confidence"></td>
            <td class="text-right font-mono text-amber-400" x-text="i.hit_count"></td>
          </tr>
        </template>
      </tbody>
    </table>
  </div>
</div>

<script>
function intel() {
  return {
    kind: 'ip', value: '', result: '', iocs: [],
    async load() { const r = await fetch('/api/v1/iocs',{credentials:'same-origin'}); this.iocs = (await r.json()).data || []; },
    async lookup() {
      const r = await fetch('/api/v1/intel/lookup?type='+this.kind+'&value='+encodeURIComponent(this.value),{credentials:'same-origin'});
      this.result = JSON.stringify(await r.json(), null, 2);
    },
    async add() {
      const v = prompt('Value:'); if (!v) return;
      const k = prompt('Kind (ip/domain/sha256/url/email):','ip'); if (!k) return;
      await fetch('/api/v1/iocs', {method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({kind:k, value:v, severity:'HIGH', confidence:80, source:'manual'})});
      this.load();
    },
    sevClass(s){return {CRITICAL:'bg-rose-500/20 text-rose-300 border border-rose-500/30',HIGH:'bg-amber-500/20 text-amber-300 border border-amber-500/30',MEDIUM:'bg-yellow-500/20 text-yellow-300 border border-yellow-500/30',LOW:'bg-sky-500/20 text-sky-300 border border-sky-500/30',INFO:'bg-slate-500/20 text-slate-300 border border-slate-500/30'}[s] || 'bg-slate-500/20 text-slate-300';},
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

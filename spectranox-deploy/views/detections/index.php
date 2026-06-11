<?php
use Spectranox\Core\Auth; Auth::requireAuth();
$pageTitle = 'Detections';
ob_start();
?>
<div x-data="dets()" x-init="load()" class="space-y-4">
  <div class="flex justify-between items-center">
    <div class="text-sm text-slate-400">Sigma-format rules. <span class="font-mono text-cyan-400" x-text="items.length"></span> loaded.</div>
    <a href="/detections/new" class="bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold px-3 py-1.5 rounded text-xs">+ New rule</a>
  </div>
  <div class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
    <table class="w-full text-sm">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500"><tr>
        <th class="px-4 py-3 text-left">Title</th><th class="text-left">Status</th><th class="text-left">Sev</th><th class="text-left">ATT&amp;CK</th><th class="text-right">Hits</th><th class="text-right">FP%</th>
      </tr></thead>
      <tbody class="divide-y divide-slate-800">
        <template x-for="d in items" :key="d.id">
          <tr class="hover:bg-slate-800/40 cursor-pointer" @click="window.location='/detections/'+d.id">
            <td class="px-4 py-3 font-semibold text-white" x-text="d.title"></td>
            <td><span class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" :class="{production:'bg-emerald-500/20 text-emerald-300', shadow:'bg-yellow-500/20 text-yellow-300', draft:'bg-slate-700 text-slate-400', retired:'bg-slate-700 text-slate-500'}[d.status]" x-text="d.status"></span></td>
            <td><span :class="sevClass(d.severity)" class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" x-text="d.severity"></span></td>
            <td class="font-mono text-fuchsia-300 text-xs" x-text="mitre(d.mitre_techniques)"></td>
            <td class="text-right font-mono text-amber-400" x-text="d.hit_count"></td>
            <td class="text-right font-mono text-slate-400" x-text="((d.fp_rate||0)*100).toFixed(1)"></td>
          </tr>
        </template>
        <tr x-show="items.length===0"><td colspan="6" class="text-center py-10 text-slate-600">No detections.</td></tr>
      </tbody>
    </table>
  </div>
</div>
<script>
function dets() {
  return {
    items: [],
    async load() { const r = await fetch('/api/v1/detections',{credentials:'same-origin'}); this.items = (await r.json()).data || []; },
    mitre(j) { try { return (JSON.parse(j||'[]')||[]).join(', '); } catch { return ''; }},
    sevClass(s){return {CRITICAL:'bg-rose-500/20 text-rose-300 border border-rose-500/30',HIGH:'bg-amber-500/20 text-amber-300 border border-amber-500/30',MEDIUM:'bg-yellow-500/20 text-yellow-300 border border-yellow-500/30',LOW:'bg-sky-500/20 text-sky-300 border border-sky-500/30',INFO:'bg-slate-500/20 text-slate-300 border border-slate-500/30'}[s] || 'bg-slate-500/20 text-slate-300';},
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

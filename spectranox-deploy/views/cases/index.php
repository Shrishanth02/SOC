<?php
use Spectranox\Core\Auth; Auth::requireAuth();
$pageTitle = 'Cases';
ob_start();
?>
<div x-data="cases()" x-init="load()" class="space-y-4">
  <div class="grid grid-cols-2 md:grid-cols-4 gap-4">
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-4">
      <div class="text-[10px] uppercase tracking-widest text-slate-500">Open cases</div>
      <div class="text-2xl font-bold mt-1 text-white" x-text="metrics.open || 0"></div>
    </div>
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-4">
      <div class="text-[10px] uppercase tracking-widest text-slate-500">Overdue (SLA)</div>
      <div class="text-2xl font-bold mt-1 text-rose-400" x-text="metrics.overdue || 0"></div>
    </div>
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-4">
      <div class="text-[10px] uppercase tracking-widest text-slate-500">Avg MTTR (30d)</div>
      <div class="text-2xl font-bold mt-1 text-amber-400" x-text="(metrics.avg_mttr_h || 0).toFixed(1) + 'h'"></div>
    </div>
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-4">
      <div class="text-[10px] uppercase tracking-widest text-slate-500">Closed (30d)</div>
      <div class="text-2xl font-bold mt-1 text-emerald-400" x-text="metrics.closed_30d || 0"></div>
    </div>
  </div>

  <div class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
    <table class="w-full text-sm">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500">
        <tr><th class="px-4 py-3 text-left">#</th><th class="px-4 py-3 text-left">Title</th><th class="px-4 py-3 text-left">Sev</th><th class="px-4 py-3 text-left">Status</th><th class="px-4 py-3 text-left">SLA</th><th class="px-4 py-3 text-left">Opened</th></tr>
      </thead>
      <tbody class="divide-y divide-slate-800">
        <template x-for="c in items" :key="c.id">
          <tr class="cursor-pointer hover:bg-slate-800/40" @click="window.location='/cases/'+c.id">
            <td class="px-4 py-3 font-mono text-slate-400" x-text="'#'+c.number"></td>
            <td class="px-4 py-3 font-semibold text-white" x-text="c.title"></td>
            <td class="px-4 py-3"><span :class="sevClass(c.severity)" class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" x-text="c.severity"></span></td>
            <td class="px-4 py-3"><span class="px-2 py-0.5 rounded text-[10px] font-bold uppercase bg-slate-700 text-slate-300" x-text="c.status"></span></td>
            <td class="px-4 py-3 font-mono text-[11px]" :class="(new Date(c.sla_due_at) < new Date() && c.status !== 'closed') ? 'text-rose-400' : 'text-slate-400'" x-text="c.sla_due_at"></td>
            <td class="px-4 py-3 text-[11px] text-slate-500" x-text="c.opened_at"></td>
          </tr>
        </template>
        <tr x-show="items.length === 0"><td colspan="6" class="px-4 py-12 text-center text-slate-600">No cases yet.</td></tr>
      </tbody>
    </table>
  </div>
</div>
<script>
function cases() {
  return {
    items: [], metrics: {},
    async load() {
      const r = await fetch('/api/v1/cases', {credentials:'same-origin'});
      const j = await r.json();
      this.items = j.data || [];
      this.metrics = j.metrics || {};
    },
    sevClass(s) { return {CRITICAL:'bg-rose-500/20 text-rose-300 border border-rose-500/30',HIGH:'bg-amber-500/20 text-amber-300 border border-amber-500/30',MEDIUM:'bg-yellow-500/20 text-yellow-300 border border-yellow-500/30',LOW:'bg-sky-500/20 text-sky-300 border border-sky-500/30',INFO:'bg-slate-500/20 text-slate-300 border border-slate-500/30'}[s] || 'bg-slate-500/20 text-slate-300'; },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

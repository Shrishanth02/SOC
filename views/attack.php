<?php
use Spectranox\Core\{Auth};
Auth::requireAuth();
$pageTitle = 'ATT&CK Matrix';
ob_start();
?>
<div x-data="attackMatrix()" x-init="init()" class="space-y-5">

  <!-- Summary header -->
  <div class="flex flex-wrap items-center justify-between gap-4">
    <div>
      <h2 class="text-lg font-bold text-white">MITRE ATT&CK&reg; Coverage</h2>
      <p class="text-sm text-slate-500">Adversary techniques observed in the last <span x-text="windowDays"></span> days</p>
    </div>
    <div class="flex items-center gap-3">
      <div class="bg-slate-900/60 border border-slate-800 rounded-lg px-4 py-2 text-center">
        <div class="text-xl font-extrabold text-white" x-text="techniquesSeen"></div>
        <div class="text-[10px] uppercase tracking-widest text-slate-500">Techniques</div>
      </div>
      <div class="bg-slate-900/60 border border-slate-800 rounded-lg px-4 py-2 text-center">
        <div class="text-xl font-extrabold text-cyan-300" x-text="tacticsActive + '/' + columns.length"></div>
        <div class="text-[10px] uppercase tracking-widest text-slate-500">Tactics hit</div>
      </div>
      <button @click="showAll = !showAll"
              class="px-3 py-2 text-xs font-semibold rounded-lg border transition"
              :class="showAll ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30' : 'bg-slate-800 text-slate-300 border-slate-700 hover:bg-slate-700'"
              x-text="showAll ? 'Active only' : 'Show all tactics'"></button>
      <div class="hidden lg:flex items-center gap-2 text-[11px] text-slate-400">
        <span>Low</span>
        <span class="w-4 h-4 rounded bg-cyan-900/70 border border-slate-700"></span>
        <span class="w-4 h-4 rounded bg-cyan-600/80 border border-slate-700"></span>
        <span class="w-4 h-4 rounded bg-amber-500/80 border border-slate-700"></span>
        <span class="w-4 h-4 rounded bg-rose-600 border border-slate-700"></span>
        <span>High</span>
      </div>
    </div>
  </div>

  <!-- Matrix -->
  <div class="bg-slate-900/40 border border-slate-800 rounded-xl p-4 overflow-x-auto">
    <div class="flex gap-3 min-w-max">
      <template x-for="col in visibleColumns()" :key="col.tactic">
        <div class="w-44 flex-shrink-0 flex flex-col">
          <div class="flex items-center justify-between px-3 py-2 rounded-md mb-2 bg-slate-800 border-b-2 border-cyan-500/50">
            <span class="text-[11px] font-bold uppercase tracking-wide leading-tight text-slate-200" x-text="col.tactic"></span>
            <span class="ml-1 shrink-0 text-[9px] font-mono px-1.5 py-0.5 rounded bg-cyan-500/20 text-cyan-300" x-text="col.techniques.length"></span>
          </div>
          <div class="space-y-2">
            <template x-for="t in col.techniques" :key="t.technique">
              <div class="rounded-md px-3 py-2.5 border cursor-default transition hover:scale-[1.02]"
                   :class="cellClass(t.count)"
                   :title="t.technique + ' — ' + t.count + ' events · last ' + (t.last_seen||'').substring(0,16)">
                <div class="text-sm font-mono font-bold leading-none" x-text="t.technique"></div>
                <div class="text-[10px] opacity-80 mt-1.5" x-text="t.count + (t.count === 1 ? ' event' : ' events')"></div>
              </div>
            </template>
            <div x-show="col.techniques.length === 0" class="rounded-md border border-dashed border-slate-800/70 py-4 text-center text-[10px] text-slate-700">no activity</div>
          </div>
        </div>
      </template>
    </div>
  </div>

  <p x-show="!showAll && tacticsActive < columns.length" class="text-[11px] text-slate-600">
    Showing <span x-text="tacticsActive"></span> active tactic(s). <button @click="showAll = true" class="text-cyan-400 hover:underline">Show all <span x-text="columns.length"></span> ATT&CK tactics</button>.
  </p>

  <div x-show="loaded && techniquesSeen === 0" class="text-center text-slate-500 py-12">
    <svg viewBox="0 0 24 24" class="w-10 h-10 mx-auto mb-3 text-slate-600" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M3 3h18v18H3z M3 9h18 M9 3v18"/></svg>
    No ATT&CK techniques observed yet. Run some attacks and they'll map here.
  </div>
</div>

<script>
function attackMatrix() {
  return {
    columns: [], maxCount: 1, techniquesSeen: 0, tacticsActive: 0, windowDays: 30, loaded: false, showAll: false,
    async init() { await this.load(); setInterval(() => this.load(), 30000); },
    async load() {
      try {
        const r = await fetch('/api/v1/attack-matrix', { credentials: 'same-origin' });
        if (r.ok) {
          const d = await r.json();
          this.columns = d.columns || [];
          this.maxCount = d.max_count || 1;
          this.techniquesSeen = d.techniques_seen || 0;
          this.windowDays = d.window_days || 30;
          this.tacticsActive = this.columns.filter(c => c.techniques.length > 0).length;
        }
        this.loaded = true;
      } catch (e) { this.loaded = true; }
    },
    visibleColumns() {
      if (this.showAll || this.tacticsActive === 0) return this.columns;
      return this.columns.filter(c => c.techniques.length > 0);
    },
    cellClass(count) {
      const r = count / (this.maxCount || 1);
      if (r >= 0.75) return 'bg-rose-600 border-rose-500 text-white';
      if (r >= 0.45) return 'bg-amber-500/80 border-amber-400/60 text-white';
      if (r >= 0.2)  return 'bg-cyan-600/80 border-cyan-500/50 text-white';
      return 'bg-cyan-900/70 border-cyan-800/60 text-cyan-100';
    },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

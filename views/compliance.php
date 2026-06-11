<?php
use Spectranox\Core\Auth;
Auth::requireAuth();
$pageTitle = 'Compliance';
ob_start();
?>
<div x-data="compliance()" x-init="load()" class="space-y-6">

  <!-- Overall posture -->
  <div class="grid grid-cols-1 xl:grid-cols-3 gap-4">
    <div class="xl:col-span-2 bg-slate-900/60 border border-slate-800 rounded-xl p-5">
      <div class="flex items-center gap-4">
        <div class="relative w-28 h-28 shrink-0">
          <svg viewBox="0 0 100 100" class="w-full h-full -rotate-90">
            <circle cx="50" cy="50" r="42" stroke="#1e293b" stroke-width="8" fill="none"/>
            <circle cx="50" cy="50" r="42" :stroke="overall >= 90 ? '#10b981' : overall >= 70 ? '#f59e0b' : '#f43f5e'" stroke-width="8" fill="none" :stroke-dasharray="`${overall*2.64} 264`" stroke-linecap="round"/>
          </svg>
          <div class="absolute inset-0 grid place-items-center">
            <div>
              <div class="text-3xl font-extrabold text-white text-center" x-text="overall + '%'"></div>
              <div class="text-[10px] text-slate-500 uppercase tracking-widest text-center">overall</div>
            </div>
          </div>
        </div>
        <div class="flex-1">
          <div class="text-lg font-bold text-white">Compliance posture</div>
          <div class="text-sm text-slate-400 mt-1">Continuous evidence collection across 5 frameworks. Failed controls automatically open a case.</div>
          <div class="grid grid-cols-3 gap-3 mt-4">
            <div><div class="text-emerald-400 font-bold" x-text="passed"></div><div class="text-[10px] text-slate-500 uppercase">Passing</div></div>
            <div><div class="text-amber-400 font-bold" x-text="warning"></div><div class="text-[10px] text-slate-500 uppercase">Drift</div></div>
            <div><div class="text-rose-400 font-bold" x-text="failed"></div><div class="text-[10px] text-slate-500 uppercase">Failing</div></div>
          </div>
        </div>
      </div>
    </div>

    <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-5">
      <div class="text-sm font-semibold text-white mb-3">Quick exports</div>
      <div class="space-y-2">
        <template x-for="f in frameworks" :key="f.code">
          <div class="w-full flex items-center justify-between px-3 py-2 bg-slate-800/40 rounded text-xs text-slate-300">
            <span x-text="f.name"></span>
            <span class="flex gap-1">
              <button @click="exportFw(f.code,'pdf')"  class="px-2 py-0.5 bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 rounded font-mono text-[10px]">PDF</button>
              <button @click="exportFw(f.code,'csv')"  class="px-2 py-0.5 bg-slate-700 hover:bg-slate-600 text-slate-200 rounded font-mono text-[10px]">CSV</button>
            </span>
          </div>
        </template>
      </div>
    </div>
  </div>

  <!-- Per-framework scorecards -->
  <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-5 gap-3">
    <template x-for="f in frameworks" :key="f.code">
      <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-4 cursor-pointer hover:border-slate-700" @click="selected = f.code">
        <div class="flex items-center justify-between mb-2">
          <div class="font-bold text-white" x-text="f.code"></div>
          <span :class="f.score >= 90 ? 'text-emerald-300' : f.score >= 70 ? 'text-amber-300' : 'text-rose-300'" class="text-xl font-extrabold" x-text="f.score + '%'"></span>
        </div>
        <div class="text-[11px] text-slate-400 mb-2" x-text="f.name"></div>
        <div class="h-1.5 bg-slate-800 rounded-full overflow-hidden">
          <div :class="f.score >= 90 ? 'bg-emerald-500' : f.score >= 70 ? 'bg-amber-500' : 'bg-rose-500'" class="h-full" :style="`width:${f.score}%`"></div>
        </div>
        <div class="mt-2 text-[10px] text-slate-500 flex justify-between">
          <span x-text="f.passed + '/' + f.total"></span>
          <span x-text="'audited ' + f.last"></span>
        </div>
      </div>
    </template>
  </div>

  <!-- Drilldown: controls of the selected framework -->
  <div class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
    <div class="px-5 py-3 border-b border-slate-800 flex items-center justify-between">
      <div class="text-sm font-semibold text-white">
        Controls · <span x-text="selectedFramework().name"></span>
      </div>
      <div class="text-[11px] text-slate-500" x-text="selectedFramework().passed + ' / ' + selectedFramework().total + ' passing'"></div>
    </div>
    <table class="w-full text-sm">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500">
        <tr>
          <th class="text-left px-5 py-2 w-24">Ref</th>
          <th class="text-left">Control</th>
          <th class="text-left w-28">Owner</th>
          <th class="text-center w-24">Status</th>
          <th class="text-right px-5 w-32">Last evidence</th>
        </tr>
      </thead>
      <tbody class="divide-y divide-slate-800/60">
        <template x-for="c in controlsForSelected()" :key="c.ref">
          <tr class="hover:bg-slate-800/30">
            <td class="px-5 py-2.5 font-mono text-[11px] text-cyan-400" x-text="c.ref"></td>
            <td class="text-slate-200" x-text="c.title"></td>
            <td class="text-slate-400 text-[11px]" x-text="c.owner"></td>
            <td class="text-center">
              <span :class="statusClass(c.status)" class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" x-text="c.status"></span>
            </td>
            <td class="text-right px-5 text-[11px] font-mono text-slate-500" x-text="c.last"></td>
          </tr>
        </template>
      </tbody>
    </table>
  </div>
</div>

<script>
function compliance() {
  return {
    selected: 'ISO 27001',
    frameworks: [],   // loaded live from the compliance reporting engine (Task 18)
    controls: {},     // framework name -> control rows (loaded on demand)

    get overall() {
      if (!this.frameworks.length) return 0;
      return Math.round(this.frameworks.reduce((s,f)=>s+(f.score||0),0) / this.frameworks.length);
    },
    get passed()  { return this.allControls().filter(c => c.status === 'pass').length; },
    get warning() { return this.allControls().filter(c => c.status === 'drift').length; },
    get failed()  { return this.allControls().filter(c => c.status === 'fail').length; },

    allControls() { return Object.values(this.controls).flat(); },
    selectedFramework() { return this.frameworks.find(f => f.code === this.selected) || this.frameworks[0] || {name:'',passed:0,total:0}; },
    controlsForSelected() { return this.controls[this.selected] || []; },

    statusClass(s) {
      return {
        pass:  'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30',
        drift: 'bg-amber-500/20 text-amber-300 border border-amber-500/30',
        fail:  'bg-rose-500/20 text-rose-300 border border-rose-500/30',
      }[s] || 'bg-slate-700 text-slate-300';
    },
    mapStatus(s) { return ({met:'pass', partial:'drift', gap:'fail'})[s] || 'fail'; },

    async load() {
      // Live coverage per framework from the reporting engine.
      const r = await fetch('/api/v1/compliance/summary', {credentials:'same-origin'});
      const sum = r.ok ? (await r.json()).data || [] : [];
      this.frameworks = sum.map(f => ({ code:f.framework, name:f.framework, score:Math.round(f.coverage),
                                        total:f.controls, passed:Math.round(f.controls*f.coverage/100), last:new Date().toISOString().substring(0,10) }));
      if (this.frameworks.length && !this.frameworks.find(f=>f.code===this.selected)) this.selected = this.frameworks[0].code;
      for (const f of this.frameworks) await this.loadControls(f.code);
    },
    async loadControls(fw) {
      const r = await fetch('/api/v1/compliance/report?framework='+encodeURIComponent(fw), {credentials:'same-origin'});
      if (!r.ok) return;
      const rep = await r.json();
      this.controls[fw] = (rep.controls||[]).map(c => ({ ref:c.id, title:c.name, owner:c.detail, status:this.mapStatus(c.status), last:'live' }));
    },

    exportFw(code, format) {
      window.open(`/api/v1/reports?action=compliance&framework=${encodeURIComponent(code)}&format=${format || 'pdf'}&period=quarter`, '_blank');
    },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

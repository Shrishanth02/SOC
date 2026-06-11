<?php
use Spectranox\Core\Auth;
Auth::requireAuth();
Auth::require('detection.read');
$pageTitle = 'ATT&CK Coverage';
ob_start();
?>
<div x-data="attackCoverage()" x-init="load()" class="space-y-4">

  <div class="flex items-center gap-2 bg-slate-900/60 border border-slate-800 rounded-xl p-3">
    <div class="text-sm font-semibold text-white">MITRE ATT&CK Detection Coverage</div>
    <span class="text-[10px] text-slate-500">— techniques your production rules can detect</span>
    <div class="flex-1"></div>
    <label class="flex items-center gap-1.5 text-[11px] text-slate-400">
      <input type="checkbox" x-model="includeShadow" @change="load()" class="accent-cyan-500"> include shadow rules
    </label>
    <a href="/detections" class="text-xs px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 rounded">All rules</a>
    <a href="/attack" class="text-xs px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 rounded">Observed matrix</a>
  </div>

  <div class="grid grid-cols-2 md:grid-cols-4 gap-3">
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Rules</div><div class="text-xl font-bold text-white" x-text="summary.rules ?? 0"></div></div>
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Techniques covered</div><div class="text-xl font-bold text-cyan-300" x-text="summary.techniques_covered ?? 0"></div></div>
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Tactics covered</div><div class="text-xl font-bold text-white"><span x-text="summary.tactics_covered ?? 0"></span><span class="text-slate-500 text-sm">/<span x-text="summary.tactics_total ?? 14"></span></span></div></div>
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Tactic coverage</div><div class="text-xl font-bold text-emerald-300" x-text="pct() + '%'"></div></div>
  </div>

  <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-3 overflow-x-auto">
    <div class="flex gap-2 min-w-max">
      <template x-for="col in columns" :key="col.tactic">
        <div class="w-44 shrink-0">
          <div class="text-[10px] font-bold uppercase tracking-wide px-2 py-1.5 rounded-t bg-slate-800 text-slate-300 flex items-center justify-between">
            <span x-text="col.tactic"></span>
            <span class="px-1.5 rounded text-[9px]" :class="col.covered>0 ? 'bg-cyan-500/20 text-cyan-300' : 'bg-slate-700 text-slate-500'" x-text="col.covered"></span>
          </div>
          <div class="space-y-1 mt-1">
            <template x-for="t in col.techniques" :key="t.technique">
              <div class="px-2 py-1.5 rounded bg-slate-800/60 border border-slate-700/50 hover:border-cyan-500/40 cursor-default"
                   :title="t.rules.map(r=>r.title).join('\n')">
                <div class="flex items-center justify-between">
                  <span class="font-mono text-[11px] text-cyan-200" x-text="t.technique"></span>
                  <span class="text-[9px] px-1 rounded bg-slate-700 text-slate-300" x-text="t.rule_count"></span>
                </div>
                <div class="text-[9px] text-slate-500 truncate" x-text="t.rules[0] ? t.rules[0].title : ''"></div>
              </div>
            </template>
            <div x-show="col.techniques.length === 0" class="px-2 py-3 text-center text-[10px] text-rose-400/70 border border-dashed border-rose-500/20 rounded">no coverage</div>
          </div>
        </div>
      </template>
    </div>
  </div>
</div>

<script>
function attackCoverage() {
  return {
    columns: [], summary: {}, includeShadow: false,
    pct(){ const t=this.summary.tactics_total||14, c=this.summary.tactics_covered||0; return Math.round(c/t*100); },
    async load(){
      const r=await fetch('/api/v1/detections/coverage'+(this.includeShadow?'?include_shadow=1':''),{credentials:'same-origin'});
      if(r.ok){ const j=await r.json(); this.columns=j.columns||[]; this.summary=j.summary||{}; }
    },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

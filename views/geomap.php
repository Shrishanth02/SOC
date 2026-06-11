<?php
use Spectranox\Core\{Auth};
Auth::requireAuth();
$pageTitle = 'Threat Map';
ob_start();
?>
<div x-data="geomap()" x-init="init()" class="space-y-6">

  <div class="flex items-center justify-between">
    <div>
      <h2 class="text-lg font-bold text-white">Threat Geography</h2>
      <p class="text-sm text-slate-500">Attacker source locations · last 30 days · <span x-text="totalIps"></span> sources</p>
    </div>
    <span class="w-2.5 h-2.5 rounded-full bg-emerald-400 animate-pulse" title="Live"></span>
  </div>

  <div class="grid grid-cols-1 xl:grid-cols-3 gap-6">
    <div class="xl:col-span-2 bg-slate-900/60 border border-slate-800 rounded-xl p-4">
      <div class="text-xs uppercase tracking-widest text-slate-500 mb-2">Global attack origins</div>
      <div class="relative w-full rounded-lg overflow-hidden bg-slate-950 border border-slate-800" style="aspect-ratio: 2 / 1;">
        <svg viewBox="0 0 360 180" class="absolute inset-0 w-full h-full" preserveAspectRatio="none">
          <g stroke="#1b2536" stroke-width="0.5" fill="none">
            <rect x="0.5" y="0.5" width="359" height="179"/>
            <line x1="0" y1="90" x2="360" y2="90" stroke="#26344a"/>
            <line x1="180" y1="0" x2="180" y2="180" stroke="#26344a"/>
            <line x1="0" y1="45" x2="360" y2="45"/><line x1="0" y1="135" x2="360" y2="135"/>
            <line x1="60" y1="0" x2="60" y2="180"/><line x1="120" y1="0" x2="120" y2="180"/>
            <line x1="240" y1="0" x2="240" y2="180"/><line x1="300" y1="0" x2="300" y2="180"/>
          </g>
        </svg>
        <template x-for="p in points" :key="p.ip">
          <div class="absolute -translate-x-1/2 -translate-y-1/2 rounded-full" :style="dotStyle(p)" :title="p.ip + ' — ' + p.country + ' · ' + p.count + ' events'">
            <span class="absolute inset-0 rounded-full bg-rose-500 animate-ping opacity-60"></span>
            <span class="absolute inset-0 rounded-full bg-rose-400 ring-2 ring-rose-500/40"></span>
          </div>
        </template>
        <div x-show="loaded && points.length === 0" class="absolute inset-0 grid place-items-center text-slate-600 text-sm">No geo-located attackers yet.</div>
      </div>
      <div class="text-[10px] text-slate-600 mt-2">Equirectangular world projection · dot size = attack volume</div>
    </div>

    <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-4">
      <div class="text-xs uppercase tracking-widest text-slate-500 mb-3">Top source countries</div>
      <div class="space-y-2">
        <template x-for="c in countries" :key="c.country">
          <div>
            <div class="flex justify-between text-xs mb-0.5"><span class="text-slate-300" x-text="c.country"></span><span class="font-mono text-rose-400" x-text="c.count"></span></div>
            <div class="h-1.5 rounded-full bg-slate-800 overflow-hidden"><div class="h-full bg-rose-500/70" :style="`width:${pct(c.count)}%`"></div></div>
          </div>
        </template>
        <div x-show="countries.length === 0 && loaded" class="text-slate-600 text-center py-8 text-sm">No attacker geography yet.</div>
      </div>
    </div>
  </div>

  <div class="bg-slate-900/60 border border-slate-800 rounded-xl">
    <div class="px-5 py-3 border-b border-slate-800 text-sm font-semibold text-white">Attacker sources</div>
    <table class="w-full text-sm">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500"><tr><th class="text-left px-5 py-2">Source IP</th><th class="text-left">Country</th><th class="text-right pr-5">Events</th></tr></thead>
      <tbody class="divide-y divide-slate-800/60">
        <template x-for="p in points" :key="p.ip">
          <tr class="hover:bg-slate-800/30">
            <td class="px-5 py-2 font-mono text-[11px] text-slate-300" x-text="p.ip"></td>
            <td class="text-slate-400 text-[11px]" x-text="p.country + (p.cc ? ' (' + p.cc + ')' : '')"></td>
            <td class="text-right pr-5 font-mono text-amber-400" x-text="p.count"></td>
          </tr>
        </template>
        <tr x-show="points.length === 0 && loaded"><td colspan="3" class="text-center py-8 text-slate-600">No attacker sources in the last 30 days.</td></tr>
      </tbody>
    </table>
  </div>
</div>

<script>
function geomap() {
  return {
    points: [], countries: [], totalIps: 0, maxC: 1, loaded: false,
    async init() { await this.load(); setInterval(() => this.load(), 30000); },
    async load() {
      try {
        const r = await fetch('/api/v1/geo', { credentials: 'same-origin', timeout: 20000 });
        if (r.ok) {
          const d = await r.json();
          this.points = (d.points || []).filter(p => (p.lat && p.lat !== 0) || (p.lon && p.lon !== 0));
          this.countries = d.countries || [];
          this.totalIps = d.total_ips || 0;
          this.maxC = Math.max(1, ...this.countries.map(c => c.count));
        }
        this.loaded = true;
      } catch (e) { this.loaded = true; }
    },
    pct(c) { return Math.round((c / this.maxC) * 100); },
    dotStyle(p) {
      const x = ((p.lon + 180) / 360) * 100, y = ((90 - p.lat) / 180) * 100;
      const sz = Math.min(22, 8 + Math.sqrt(p.count) * 2);
      return `left:${x}%; top:${y}%; width:${sz}px; height:${sz}px;`;
    },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

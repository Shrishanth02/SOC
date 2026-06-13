<?php
use Spectranox\Core\{Auth};
Auth::requireAuth();
$pageTitle = 'Threat Map';
ob_start();
?>
<div x-data="geomap()" x-init="init()" class="space-y-6">

  <style>
    /* Self-contained — does not depend on the (purged) Tailwind build. */
    .spx-geo-ping{animation:spxGeoPing 1.8s cubic-bezier(0,0,.2,1) infinite;}
    @keyframes spxGeoPing{0%{transform:scale(1);opacity:.5;}80%,100%{transform:scale(2.6);opacity:0;}}
    @keyframes spxGeoLive{0%{box-shadow:0 0 0 0 rgba(16,185,129,.6);}70%{box-shadow:0 0 0 6px rgba(16,185,129,0);}100%{box-shadow:0 0 0 0 rgba(16,185,129,0);}}
  </style>

  <div class="flex items-center justify-between">
    <div>
      <h2 class="text-lg font-bold text-white">Threat Geography</h2>
      <p class="text-sm text-slate-500">Attacker source locations · last 30 days · <span x-text="totalIps"></span> sources<span x-show="internalCount() > 0" x-text="' · ' + internalCount() + ' internal/private'"></span></p>
    </div>
  </div>

  <div class="grid grid-cols-1 xl:grid-cols-3 gap-6">
    <div class="xl:col-span-2 bg-slate-900/60 border border-slate-800 rounded-xl p-4">
      <div class="text-xs uppercase tracking-widest text-slate-500 mb-2">Global attack origins</div>
      <div class="relative w-full rounded-lg overflow-hidden border border-slate-800" style="aspect-ratio: 2 / 1; background:#0a1322;"
           @wheel.prevent="onWheel($event)" title="Scroll or pinch to zoom · double-click to reset">
        <!-- Zoomable layer: world map, graticule and dots scale/pan together -->
        <div :style="mapInnerStyle()">
          <!-- Real equirectangular world map (continents) -->
          <img src="/public/assets/world-equirect.svg" alt="World map" draggable="false"
               style="position:absolute;inset:0;width:100%;height:100%;opacity:0.95;user-select:none;pointer-events:none;">
          <!-- Faint graticule -->
          <svg viewBox="0 0 360 180" class="absolute inset-0 w-full h-full" preserveAspectRatio="none" style="pointer-events:none;">
            <g stroke="#2a3a52" stroke-width="0.4" fill="none" opacity="0.5">
              <line x1="0" y1="90" x2="360" y2="90"/><line x1="180" y1="0" x2="180" y2="180"/>
              <line x1="0" y1="45" x2="360" y2="45"/><line x1="0" y1="135" x2="360" y2="135"/>
              <line x1="90" y1="0" x2="90" y2="180"/><line x1="270" y1="0" x2="270" y2="180"/>
            </g>
          </svg>
          <!-- Attacker markers: only validly-located, coincident points de-overlapped -->
          <template x-for="p in mapPoints()" :key="p.ip">
            <div class="cursor-pointer" :style="dotStyle(p)"
                 :title="p.ip + ' — ' + p.country + ' · ' + p.count + ' events · ' + p.lat.toFixed(2) + ',' + p.lon.toFixed(2)">
              <span class="spx-geo-ping" style="position:absolute;inset:0;border-radius:9999px;background:rgba(244,63,94,0.85);"></span>
              <span style="position:absolute;inset:0;border-radius:9999px;background:#f43f5e;box-shadow:0 0 6px 1px rgba(244,63,94,0.85), 0 0 0 1.5px rgba(255,255,255,0.3);"></span>
            </div>
          </template>
        </div>
        <!-- Zoom controls (overlay, not scaled) -->
        <div style="position:absolute;top:8px;right:8px;display:flex;gap:6px;z-index:5;">
          <button @click="fitToPoints()" class="text-[10px] px-2 py-1 bg-slate-800/90 hover:bg-slate-700 border border-slate-700 rounded text-slate-200" title="Zoom to attackers">Fit</button>
          <button @click="worldView()" class="text-[10px] px-2 py-1 bg-slate-800/90 hover:bg-slate-700 border border-slate-700 rounded text-slate-200" title="Show whole world">World</button>
          <button @click="zoomBy(1.4)"  class="px-2 py-1 bg-slate-800/90 hover:bg-slate-700 border border-slate-700 rounded text-slate-200" style="font-size:13px;line-height:1;" title="Zoom in">+</button>
          <button @click="zoomBy(0.71)" class="px-2 py-1 bg-slate-800/90 hover:bg-slate-700 border border-slate-700 rounded text-slate-200" style="font-size:13px;line-height:1;" title="Zoom out">−</button>
        </div>
        <div x-show="loaded && mapPoints().length === 0" class="absolute inset-0 grid place-items-center text-slate-600 text-sm text-center px-6">
          No geo-located attackers yet.<br><span class="text-[11px]">Internal/private sources have no public location.</span>
        </div>
      </div>
      <div class="text-[10px] text-slate-600 mt-2">Equirectangular world projection · dot size = attack volume · red = attacker source</div>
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
    mapZoom: 1, mapTx: 0, mapTy: 0,
    async init() { await this.load(); setInterval(() => this.load(), 30000); },
    async load() {
      try {
        const r = await fetch('/api/v1/geo', { credentials: 'same-origin' });
        if (r.ok) {
          const d = await r.json();
          this.points = d.points || [];                         // ALL sources (for the table)
          this.countries = d.countries || [];
          this.totalIps = d.total_ips || 0;
          this.maxC = Math.max(1, ...this.countries.map(c => c.count));
        }
        this.loaded = true;
      } catch (e) { this.loaded = true; }
    },
    // How many sources have no public location (private/internal/unknown).
    internalCount() { return this.points.filter(p => !this.isLocated(p)).length; },
    isLocated(p) { return ((p.lat && p.lat !== 0) || (p.lon && p.lon !== 0)); },
    // Map markers: only located points, with coincident coords fanned out so
    // multiple attackers at the same ISP centroid don't stack into one dot.
    mapPoints() {
      const located = this.points.filter(p => this.isLocated(p));
      const groups = {};
      located.forEach(p => { const k = p.lat.toFixed(2) + ',' + p.lon.toFixed(2); (groups[k] = groups[k] || []).push(p); });
      const out = [];
      Object.values(groups).forEach(g => {
        if (g.length === 1) { out.push({ ...g[0], dlat: g[0].lat, dlon: g[0].lon }); return; }
        const spread = 1.1;
        g.forEach((p, i) => { const a = (i / g.length) * Math.PI * 2; out.push({ ...p, dlat: p.lat + Math.sin(a) * spread, dlon: p.lon + Math.cos(a) * spread }); });
      });
      return out;
    },
    pct(c) { return Math.round((c / this.maxC) * 100); },
    dotStyle(p) {
      const lon = (p.dlon !== undefined ? p.dlon : p.lon), lat = (p.dlat !== undefined ? p.dlat : p.lat);
      const x = ((lon + 180) / 360) * 100, y = ((90 - lat) / 180) * 100;
      const sz = Math.min(22, 8 + Math.sqrt(p.count) * 2);
      const inv = (1 / (this.mapZoom || 1)).toFixed(3);   // keep dots constant size as the map zooms
      return `position:absolute;left:${x}%;top:${y}%;width:${sz}px;height:${sz}px;transform:translate(-50%,-50%) scale(${inv});`;
    },

    // ── Map zoom / pan (CSS transform over the equirectangular layer) ──
    mapInnerStyle() {
      return 'position:absolute;inset:0;transform-origin:0 0;transition:transform .16s ease-out;'
           + `transform:translate(${this.mapTx.toFixed(2)}%, ${this.mapTy.toFixed(2)}%) scale(${this.mapZoom.toFixed(3)});`;
    },
    clampPan() {
      const minT = 100 * (1 - this.mapZoom);
      this.mapTx = Math.min(0, Math.max(minT, this.mapTx));
      this.mapTy = Math.min(0, Math.max(minT, this.mapTy));
    },
    zoomAt(ux, uy, factor) {
      const lx = (ux - this.mapTx) / this.mapZoom, ly = (uy - this.mapTy) / this.mapZoom;
      const s = Math.max(1, Math.min(14, this.mapZoom * factor));
      this.mapZoom = s; this.mapTx = ux - s * lx; this.mapTy = uy - s * ly;
      this.clampPan();
    },
    onWheel(e) {
      const rect = e.currentTarget.getBoundingClientRect();
      const ux = ((e.clientX - rect.left) / rect.width) * 100;
      const uy = ((e.clientY - rect.top) / rect.height) * 100;
      const factor = e.ctrlKey ? Math.exp(-e.deltaY * 0.01) : (e.deltaY < 0 ? 1.12 : 1 / 1.12);
      this.zoomAt(ux, uy, factor);
    },
    fitToPoints() {
      const pts = this.mapPoints();
      if (!pts.length) { this.worldView(); return; }
      let minX = 100, maxX = 0, minY = 100, maxY = 0;
      pts.forEach(p => {
        const lon = (p.dlon !== undefined ? p.dlon : p.lon), lat = (p.dlat !== undefined ? p.dlat : p.lat);
        const x = ((lon + 180) / 360) * 100, y = ((90 - lat) / 180) * 100;
        minX = Math.min(minX, x); maxX = Math.max(maxX, x); minY = Math.min(minY, y); maxY = Math.max(maxY, y);
      });
      const padX = Math.max(6, (maxX - minX) * 0.7), padY = Math.max(6, (maxY - minY) * 0.7);
      minX -= padX; maxX += padX; minY -= padY; maxY += padY;
      const spanX = Math.max(2, maxX - minX), spanY = Math.max(2, maxY - minY);
      let s = Math.max(1, Math.min(8, Math.min(100 / spanX, 100 / spanY)));
      const cx = (minX + maxX) / 2, cy = (minY + maxY) / 2;
      this.mapZoom = s; this.mapTx = 50 - s * cx; this.mapTy = 50 - s * cy;
      this.clampPan();
    },
    worldView() { this.mapZoom = 1; this.mapTx = 0; this.mapTy = 0; },
    zoomBy(f) { this.zoomAt(50, 50, f); },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

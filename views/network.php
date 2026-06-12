<?php
use Spectranox\Core\Auth;
Auth::requireAuth();
$pageTitle = 'Network Graph';
ob_start();
?>
<div x-data="netgraph()" x-init="init()" class="space-y-4">

  <style>
    .spx-spin{animation:spxSpin .8s linear infinite;}
    @keyframes spxSpin{to{transform:rotate(360deg);}}
    .spx-map-ping{position:absolute;inset:0;border-radius:9999px;animation:spxPing 1.8s cubic-bezier(0,0,.2,1) infinite;}
    @keyframes spxPing{0%{transform:scale(1);opacity:.55;}80%,100%{transform:scale(2.4);opacity:0;}}
    @keyframes spxLivePulse{0%{box-shadow:0 0 0 0 rgba(16,185,129,.6);}70%{box-shadow:0 0 0 6px rgba(16,185,129,0);}100%{box-shadow:0 0 0 0 rgba(16,185,129,0);}}
  </style>

  <!-- Controls -->
  <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-4 flex flex-wrap items-center gap-3">
    <div class="text-sm text-slate-300 font-semibold">Network graph</div>

    <label class="text-[10px] text-slate-500" style="display:inline-flex;align-items:center;gap:6px;">Last
      <select x-model="window" @change="window!=='custom' && reload()" class="bg-slate-800 border border-slate-700 rounded px-1.5 py-0.5 text-[10px] text-slate-200">
        <option value="1">1h</option><option value="6">6h</option><option value="12">12h</option><option value="24" selected>24h</option><option value="168">7d</option><option value="720">30d</option><option value="1440">60d</option><option value="2160">90d</option><option value="4320">180d</option><option value="custom">Custom…</option>
      </select>
    </label>
    <template x-if="window==='custom'">
      <label class="text-[10px] text-slate-500" style="display:inline-flex;align-items:center;gap:4px;">
        <input type="datetime-local" x-model="customFrom" @change="reload()" class="bg-slate-800 border border-slate-700 rounded px-1.5 py-0.5 text-[10px] text-slate-200">
        <span>→</span>
        <input type="datetime-local" x-model="customTo" @change="reload()" class="bg-slate-800 border border-slate-700 rounded px-1.5 py-0.5 text-[10px] text-slate-200">
      </label>
    </template>

    <label class="text-[10px] text-slate-500" style="display:inline-flex;align-items:center;gap:6px;">Min connections
      <input type="number" x-model.number="minConn" @change="reload()" min="1" class="bg-slate-800 border border-slate-700 rounded px-1.5 py-0.5 text-[10px] text-slate-200" style="width:56px;">
    </label>

    <!-- View toggle -->
    <div class="rounded-lg border border-slate-700 overflow-hidden text-[11px]" style="display:inline-flex;align-items:center;">
      <button @click="setView('graph')" :class="view === 'graph' ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400 hover:bg-slate-800'" class="px-3 py-1 font-semibold">Graph</button>
      <button @click="setView('map')"  :class="view === 'map'  ? 'bg-cyan-500/20 text-cyan-300' : 'text-slate-400 hover:bg-slate-800'" class="px-3 py-1 font-semibold border-l border-slate-700">Map</button>
    </div>

    <div class="flex-1"></div>

    <!-- Legend = clickable filters -->
    <div class="flex items-center gap-2 text-[10px]">
      <template x-for="f in legend" :key="f.kind">
        <button @click="toggleFilter(f.kind)"
                :class="filters[f.kind] ? 'border-slate-600 text-slate-200' : 'border-slate-800 text-slate-500'"
                :style="filters[f.kind] ? 'display:inline-flex;align-items:center;gap:5px;' : 'display:inline-flex;align-items:center;gap:5px;opacity:0.45;'"
                class="px-2 py-1 rounded-full border transition"
                :title="filters[f.kind] ? 'Hide ' + f.label : 'Show ' + f.label">
          <span style="width:8px;height:8px;border-radius:9999px;flex:none;" :style="`width:8px;height:8px;border-radius:9999px;flex:none;background:${f.color}`"></span>
          <span x-text="f.label"></span>
        </button>
      </template>
    </div>

    <!-- Live auto-refresh toggle -->
    <button @click="toggleAuto()"
            :class="auto ? 'border-emerald-500/40 text-emerald-300 bg-emerald-500/10' : 'border-slate-700 text-slate-400 bg-slate-800'"
            class="text-[11px] px-2.5 py-1.5 rounded border"
            style="display:inline-flex;align-items:center;gap:6px;line-height:1;white-space:nowrap;"
            :title="auto ? ('Live — refreshing every ' + intervalSec + 's. Click to pause.') : 'Paused. Click to go live.'">
      <span :style="auto ? 'width:8px;height:8px;border-radius:9999px;flex:none;background:#10b981;box-shadow:0 0 0 0 rgba(16,185,129,.7);animation:spxLivePulse 1.5s infinite;' : 'width:8px;height:8px;border-radius:9999px;flex:none;background:#64748b;'"></span>
      <span x-text="auto ? 'Live' : 'Paused'"></span>
    </button>

    <span class="text-[10px] text-slate-600" x-show="lastUpdated" x-text="agoText()"></span>

    <button @click="reload()"
            class="text-xs px-3 py-1.5 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded text-slate-300"
            style="display:inline-flex;align-items:center;gap:6px;line-height:1;white-space:nowrap;">
      <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" :class="loading ? 'spx-spin' : ''"><path d="M21 12a9 9 0 11-2.64-6.36M21 3v6h-6"/></svg>
      <span>Refresh</span>
    </button>
  </div>

  <!-- Canvas/Map + side panel -->
  <div class="grid grid-cols-1 xl:grid-cols-4 gap-4">
    <div class="xl:col-span-3 bg-slate-900/60 border border-slate-800 rounded-xl p-2 relative overflow-hidden" style="height: 600px;">

      <!-- GRAPH view -->
      <canvas id="netCanvas" x-show="view === 'graph'" class="w-full h-full"></canvas>

      <!-- MAP view -->
      <div x-show="view === 'map'" class="w-full h-full flex flex-col">
        <div class="relative flex-1 rounded-lg overflow-hidden border border-slate-800" style="background:#0a1322;"
             @wheel.prevent="onWheel($event)" title="Scroll or pinch to zoom">

          <!-- Zoomable layer: world map + dots scale together (ALL styles in the bound
               string so Alpine's :style doesn't drop position/inset) -->
          <div :style="mapInnerStyle()">
            <img src="/public/assets/world-equirect.svg" alt="World map" draggable="false"
                 style="position:absolute;inset:0;width:100%;height:100%;opacity:0.95;user-select:none;pointer-events:none;">
            <svg viewBox="0 0 360 180" class="absolute inset-0 w-full h-full" preserveAspectRatio="none" style="pointer-events:none;">
              <g stroke="#2a3a52" stroke-width="0.4" fill="none" opacity="0.5">
                <line x1="0" y1="90" x2="360" y2="90"/><line x1="180" y1="0" x2="180" y2="180"/>
                <line x1="0" y1="45" x2="360" y2="45"/><line x1="0" y1="135" x2="360" y2="135"/>
                <line x1="90" y1="0" x2="90" y2="180"/><line x1="270" y1="0" x2="270" y2="180"/>
              </g>
            </svg>
            <template x-for="p in mapPoints()" :key="p.id">
              <div class="cursor-pointer" :style="dotStyle(p)" @click="selectNode(p.id)"
                   :title="p.label + ' — ' + (p.country || 'Unknown') + ' · ' + p.conn + ' connections · ' + (p.lat||0).toFixed(3) + ',' + (p.lon||0).toFixed(3)">
                <span class="spx-map-ping" :style="`background:${colorFor(p.kind,0.9)}`"></span>
                <span :style="`position:absolute;inset:0;border-radius:9999px;background:${colorFor(p.kind,1)};box-shadow:0 0 6px 1px ${colorFor(p.kind,0.85)}, 0 0 0 1.5px rgba(255,255,255,0.35);`"></span>
              </div>
            </template>
          </div>

          <!-- Zoom controls (overlay, not scaled) -->
          <div style="position:absolute;top:8px;right:8px;display:flex;gap:6px;z-index:5;">
            <button @click="fitToPoints()" class="text-[10px] px-2 py-1 bg-slate-800/90 hover:bg-slate-700 border border-slate-700 rounded text-slate-200" title="Zoom to connections">Fit</button>
            <button @click="worldView()" class="text-[10px] px-2 py-1 bg-slate-800/90 hover:bg-slate-700 border border-slate-700 rounded text-slate-200" title="Show whole world">World</button>
            <button @click="zoomBy(1.4)"  class="px-2 py-1 bg-slate-800/90 hover:bg-slate-700 border border-slate-700 rounded text-slate-200" style="font-size:13px;line-height:1;" title="Zoom in">+</button>
            <button @click="zoomBy(0.71)" class="px-2 py-1 bg-slate-800/90 hover:bg-slate-700 border border-slate-700 rounded text-slate-200" style="font-size:13px;line-height:1;" title="Zoom out">−</button>
          </div>

          <div x-show="geoLoaded && mapPoints().length === 0" class="absolute inset-0 grid place-items-center text-slate-600 text-sm text-center px-6">
            No locatable IPs in this window.<br><span class="text-[11px]">Internal/private addresses have no public geolocation.</span>
          </div>
          <div x-show="!geoLoaded" class="absolute inset-0 grid place-items-center text-slate-400 text-sm">Locating IPs…</div>
        </div>
        <div class="text-[10px] text-slate-600 mt-2 flex justify-between">
          <span>Equirectangular world projection · dot size = connection volume · color = node type</span>
          <span x-show="unlocatable() > 0" class="text-slate-500" x-text="unlocatable() + ' IP(s) not locatable'"></span>
        </div>
      </div>

      <div x-show="loading" class="absolute inset-0 grid place-items-center bg-slate-900/80">
        <div class="text-slate-400 text-sm">Loading graph…</div>
      </div>
      <div x-show="!loading && view === 'graph' && visibleNodes().length === 0" class="absolute inset-0 grid place-items-center">
        <div class="text-slate-500 text-sm text-center">
          <svg viewBox="0 0 24 24" class="w-10 h-10 mx-auto mb-2 text-slate-600" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.55a11 11 0 0114 0M8.5 16.05a6 6 0 017 0M2 8.82a15 15 0 0120 0M12 20h.01"/></svg>
          No network telemetry yet.<br>
          <span class="text-[11px]">Install an endpoint agent on a host to populate this view.</span>
        </div>
      </div>
    </div>

    <!-- Selection panel -->
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-4 space-y-3">
      <div class="text-xs uppercase tracking-widest text-slate-500">Selection</div>
      <template x-if="selected">
        <div class="space-y-2 text-xs">
          <div class="font-bold text-white text-sm" x-text="selected.label"></div>
          <div class="text-slate-400" x-text="selected.kind"></div>
          <div class="grid grid-cols-2 gap-2">
            <div class="bg-slate-800/60 rounded p-2">
              <div class="text-[10px] text-slate-500 uppercase">Connections</div>
              <div class="font-bold text-cyan-400" x-text="selected.conn"></div>
            </div>
            <div class="bg-slate-800/60 rounded p-2">
              <div class="text-[10px] text-slate-500 uppercase">Bytes</div>
              <div class="font-bold text-cyan-400" x-text="formatBytes(selected.bytes)"></div>
            </div>
          </div>
          <div x-show="selected.country" class="bg-slate-800/60 rounded p-2 space-y-1">
            <div class="text-[10px] text-slate-500 uppercase">Location</div>
            <div class="font-bold text-slate-200"><span x-text="selected.country"></span><span x-show="selected.cc" class="text-slate-500" x-text="' (' + selected.cc + ')'"></span></div>
            <div x-show="selected.lat || selected.lon" class="font-mono text-[11px] text-slate-300">
              <span class="text-slate-500">lat</span> <span x-text="(selected.lat||0).toFixed(5)"></span>,
              <span class="text-slate-500">lon</span> <span x-text="(selected.lon||0).toFixed(5)"></span>
            </div>
            <a x-show="selected.lat || selected.lon"
               :href="`https://www.google.com/maps/search/?api=1&query=${selected.lat},${selected.lon}`"
               target="_blank" rel="noopener"
               class="mt-1 px-3 py-1.5 bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/30 rounded text-xs font-bold"
               style="display:flex;align-items:center;justify-content:center;gap:6px;">
              Open in Google Maps
              <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M7 17L17 7M9 7h8v8"/></svg>
            </a>
          </div>
          <div x-show="selected.kind === 'external' || selected.kind === 'malicious'" class="pt-2 border-t border-slate-800">
            <button @click="blockIp(selected.label)" class="w-full px-3 py-1.5 bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 border border-rose-500/30 rounded text-xs font-bold">Block IP across tenants</button>
          </div>
          <div x-show="selected.kind === 'internal'" class="pt-2 border-t border-slate-800">
            <button @click="isolateHost(selected.id)" class="w-full px-3 py-1.5 bg-amber-500/20 hover:bg-amber-500/30 text-amber-300 border border-amber-500/30 rounded text-xs font-bold">Isolate host</button>
          </div>
        </div>
      </template>
      <template x-if="!selected">
        <div class="text-xs text-slate-500">Click a node to see details and response actions.</div>
      </template>

      <div class="pt-3 border-t border-slate-800">
        <div class="text-xs uppercase tracking-widest text-slate-500 mb-2">Top talkers</div>
        <div class="space-y-1.5 text-xs">
          <template x-for="t in topTalkers" :key="t.id">
            <div @click="selectNode(t.id)" class="flex items-center justify-between cursor-pointer hover:bg-slate-800/40 px-2 py-1 rounded">
              <span class="font-mono text-slate-300 truncate" x-text="t.label"></span>
              <span class="font-bold" :class="t.kind === 'external' ? 'text-fuchsia-400' : t.kind === 'malicious' ? 'text-rose-400' : 'text-cyan-400'" x-text="formatBytes(t.bytes)"></span>
            </div>
          </template>
        </div>
      </div>
    </div>
  </div>
</div>

<script>
function netgraph() {
  return {
    view: 'graph',
    window: '24',
    customFrom: '', customTo: '',
    minConn: 1,
    loading: true,
    nodes: [],
    edges: [],
    selected: null,
    topTalkers: [],
    geoLoaded: false,
    mapZoom: 1, mapTx: 0, mapTy: 0,
    auto: true, intervalSec: 5, lastUpdated: 0, _timer: null,
    filters: { self: true, internal: true, external: true, malicious: true },
    legend: [
      { kind: 'internal',  label: 'Internal',  color: 'rgb(34,211,238)'  },
      { kind: 'external',  label: 'External',  color: 'rgb(232,121,249)' },
      { kind: 'malicious', label: 'Malicious', color: 'rgb(244,63,94)'   },
      { kind: 'self',      label: 'You',       color: 'rgb(16,185,129)'  },
    ],

    async init() {
      await this.reload();
      this.startAuto();
      window.addEventListener('resize', () => { if (this.view === 'graph') this.draw(); });
    },

    // ── Real-time auto-refresh (polling) ──
    startAuto() {
      this.stopAuto();
      if (!this.auto) return;
      this._timer = setInterval(() => {
        if (this.auto && !document.hidden) this.silentReload();
      }, this.intervalSec * 1000);
    },
    stopAuto() { if (this._timer) { clearInterval(this._timer); this._timer = null; } },
    toggleAuto() { this.auto = !this.auto; this.startAuto(); if (this.auto) this.silentReload(); },
    agoText() {
      if (!this.lastUpdated) return '';
      const s = Math.max(0, Math.round((Date.now() - this.lastUpdated) / 1000));
      return s < 2 ? 'updated just now' : `updated ${s}s ago`;
    },
    repointSelected() {
      if (this.selected) { const s = this.nodes.find(n => n.id === this.selected.id); this.selected = s || null; }
    },
    // Task 3 — time-range query string: rolling hour window, or explicit custom from/to.
    timeQS() {
      if (this.window === 'custom') {
        if (!this.customFrom) return 'window=24';
        const to = this.customTo || new Date().toISOString().slice(0,16);
        return 'from=' + encodeURIComponent(this.customFrom.replace('T',' ')+':00') +
               '&to='  + encodeURIComponent(to.replace('T',' ')+':00');
      }
      return 'window=' + encodeURIComponent(this.window);
    },

    // Refresh data WITHOUT touching loading overlays, map zoom, or selection.
    async silentReload() {
      try {
        const geoParam = this.view === 'map' ? '&geo=1' : '';
        const url = `/api/v1/assets?graph=1${geoParam}&${this.timeQS()}&min_conn=${this.minConn}`;
        const r = await fetch(url, { credentials: 'same-origin' });
        if (!r.ok) return;                       // keep last-good data on a transient error
        const data = await r.json();
        this.nodes = data.nodes || [];
        this.edges = data.edges || [];
        this.topTalkers = [...this.nodes].sort((a,b) => (b.bytes||0) - (a.bytes||0)).slice(0, 8);
        this.repointSelected();
        this.lastUpdated = Date.now();
        if (this.view === 'graph') this.$nextTick(() => this.layoutAndDraw());
      } catch (e) { /* keep last-good data */ }
    },

    async reload() {
      this.loading = true;
      this.geoLoaded = false;
      try {
        const url = `/api/v1/assets?graph=1&${this.timeQS()}&min_conn=${this.minConn}`;
        const r = await fetch(url, { credentials: 'same-origin' });
        const data = r.ok ? await r.json() : { nodes: [], edges: [] };
        this.nodes = data.nodes || [];
        this.edges = data.edges || [];
        this.topTalkers = [...this.nodes].sort((a,b) => (b.bytes||0) - (a.bytes||0)).slice(0, 8);
        this.repointSelected();
        this.lastUpdated = Date.now();
        if (this.view === 'map') { await this.ensureGeo(); }
        this.$nextTick(() => this.layoutAndDraw());
      } catch (e) {
        [this.nodes, this.edges] = this.demoData();
        this.topTalkers = [...this.nodes].sort((a,b)=>(b.bytes||0)-(a.bytes||0)).slice(0,8);
        this.$nextTick(() => this.layoutAndDraw());
      } finally {
        this.loading = false;
      }
    },

    async ensureGeo() {
      if (this.geoLoaded) return;
      try {
        const url = `/api/v1/assets?graph=1&geo=1&${this.timeQS()}&min_conn=${this.minConn}`;
        const r = await fetch(url, { credentials: 'same-origin' });
        if (r.ok) {
          const d = await r.json();
          const gmap = Object.fromEntries((d.nodes || []).map(n => [n.id, n]));
          this.nodes.forEach(n => {
            const g = gmap[n.id];
            if (g) { n.lat = g.lat; n.lon = g.lon; n.country = g.country; n.cc = g.cc; }
          });
        }
      } catch (e) { /* leave nodes un-geolocated */ }
      this.geoLoaded = true;
    },

    async setView(v) {
      this.view = v;
      if (v === 'map') { await this.ensureGeo(); }   // default: whole-world view, fully visible
      else { this.$nextTick(() => this.layoutAndDraw()); }
    },

    // ── Map zoom/pan (CSS transform over the equirectangular layer) ──
    // The bound :style carries EVERY style (position/inset/origin/transition +
    // transform) so Alpine's string :style can't drop the positioning.
    mapInnerStyle() {
      return 'position:absolute;inset:0;transform-origin:0 0;transition:transform .16s ease-out;'
           + `transform:translate(${this.mapTx.toFixed(2)}%, ${this.mapTy.toFixed(2)}%) scale(${this.mapZoom.toFixed(3)});`;
    },
    // Keep the map covering the viewport — never reveal blank gutters.
    clampPan() {
      const minT = 100 * (1 - this.mapZoom); // most-negative translate that still fills the view
      this.mapTx = Math.min(0, Math.max(minT, this.mapTx));
      this.mapTy = Math.min(0, Math.max(minT, this.mapTy));
    },
    // Zoom by `factor` keeping the (ux,uy) container-% point under the cursor fixed.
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
      // Trackpad pinch arrives as wheel+ctrlKey; mouse wheel / two-finger scroll as plain wheel.
      const factor = e.ctrlKey ? Math.exp(-e.deltaY * 0.01)
                               : (e.deltaY < 0 ? 1.12 : 1 / 1.12);
      this.zoomAt(ux, uy, factor);
    },
    fitToPoints() {
      const pts = this.mapPoints();
      if (!pts.length) { this.worldView(); return; }
      let minX = 100, maxX = 0, minY = 100, maxY = 0;
      pts.forEach(p => {
        const lon = (p.dlon !== undefined ? p.dlon : p.lon), lat = (p.dlat !== undefined ? p.dlat : p.lat);
        const x = ((lon + 180) / 360) * 100, y = ((90 - lat) / 180) * 100;
        minX = Math.min(minX, x); maxX = Math.max(maxX, x);
        minY = Math.min(minY, y); maxY = Math.max(maxY, y);
      });
      const padX = Math.max(6, (maxX - minX) * 0.7), padY = Math.max(6, (maxY - minY) * 0.7);
      minX -= padX; maxX += padX; minY -= padY; maxY += padY;
      const spanX = Math.max(2, maxX - minX), spanY = Math.max(2, maxY - minY);
      let s = Math.min(100 / spanX, 100 / spanY);
      s = Math.max(1, Math.min(8, s));             // cap "max zoom" so a single IP doesn't over-zoom
      const cx = (minX + maxX) / 2, cy = (minY + maxY) / 2;
      this.mapZoom = s; this.mapTx = 50 - s * cx; this.mapTy = 50 - s * cy;
      this.clampPan();
    },
    worldView() { this.mapZoom = 1; this.mapTx = 0; this.mapTy = 0; },
    zoomBy(f) { this.zoomAt(50, 50, f); },

    toggleFilter(kind) {
      this.filters[kind] = !this.filters[kind];
      if (this.selected && !this.filters[this.selected.kind]) this.selected = null;
      if (this.view === 'graph') this.layoutAndDraw();
    },

    visibleNodes() { return this.nodes.filter(n => this.filters[n.kind]); },
    mapPoints() {
      const located = this.nodes.filter(n => this.filters[n.kind] && n.kind !== 'self' && ((n.lat && n.lat !== 0) || (n.lon && n.lon !== 0)));
      // IPs from the same city/ISP often resolve to identical coords and stack on
      // one dot. Fan coincident points out in a small ring so all stay visible.
      const groups = {};
      located.forEach(p => { const k = (p.lat).toFixed(2) + ',' + (p.lon).toFixed(2); (groups[k] = groups[k] || []).push(p); });
      const out = [];
      Object.values(groups).forEach(g => {
        if (g.length === 1) { out.push({ ...g[0], dlat: g[0].lat, dlon: g[0].lon }); return; }
        const spread = 1.1; // degrees
        g.forEach((p, i) => {
          const a = (i / g.length) * Math.PI * 2;
          out.push({ ...p, dlat: p.lat + Math.sin(a) * spread, dlon: p.lon + Math.cos(a) * spread });
        });
      });
      return out;
    },
    unlocatable() {
      return this.nodes.filter(n => this.filters[n.kind] && n.kind !== 'self' && !((n.lat && n.lat !== 0) || (n.lon && n.lon !== 0))).length;
    },

    demoData() {
      const nodes = [
        { id: 'me', label: 'soc.tenant', kind: 'self', conn: 0, bytes: 0 },
        { id: 'h1', label: 'WIN-DC-01', kind: 'internal', conn: 47, bytes: 1.2e9 },
        { id: 'h2', label: 'srv-web-03', kind: 'internal', conn: 32, bytes: 8e8 },
        { id: 'e1', label: '185.220.101.45', kind: 'malicious', conn: 247, bytes: 4.2e7 },
        { id: 'e3', label: '52.85.x.x (CloudFront)', kind: 'external', conn: 412, bytes: 2.1e9 },
      ];
      const edges = [['me','h1'],['me','h2'],['h1','e1'],['h2','e3']].map(([a,b]) => ({ from: a, to: b }));
      return [nodes, edges];
    },

    layoutAndDraw() {
      const canvas = document.getElementById('netCanvas');
      if (!canvas) return;
      const dpr = window.devicePixelRatio || 1;
      const rect = canvas.getBoundingClientRect();
      if (rect.width === 0) return; // hidden (map view) — skip
      canvas.width = rect.width * dpr; canvas.height = rect.height * dpr;
      canvas.style.width = rect.width + 'px'; canvas.style.height = rect.height + 'px';
      const cx = rect.width / 2, cy = rect.height / 2;

      const vis = this.visibleNodes();
      const internal = vis.filter(n => n.kind === 'internal');
      const external = vis.filter(n => n.kind === 'external' || n.kind === 'malicious');
      const self     = vis.find(n => n.kind === 'self');

      const r1 = Math.min(cx, cy) * 0.42;
      const r2 = Math.min(cx, cy) * 0.85;

      if (self) { self.x = cx; self.y = cy; }
      internal.forEach((n, i) => {
        const a = (i / Math.max(1, internal.length)) * Math.PI * 2;
        n.x = cx + r1 * Math.cos(a); n.y = cy + r1 * Math.sin(a);
      });
      external.forEach((n, i) => {
        const a = (i / Math.max(1, external.length)) * Math.PI * 2 + Math.PI / Math.max(1, external.length);
        n.x = cx + r2 * Math.cos(a); n.y = cy + r2 * Math.sin(a);
      });

      this.draw();
    },

    draw() {
      const canvas = document.getElementById('netCanvas');
      if (!canvas) return;
      const ctx = canvas.getContext('2d');
      const dpr = window.devicePixelRatio || 1;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      const rect = canvas.getBoundingClientRect();
      ctx.clearRect(0, 0, rect.width, rect.height);

      // Grid background
      ctx.strokeStyle = 'rgba(56,189,248,0.06)';
      ctx.lineWidth = 1;
      for (let x = 0; x < rect.width; x += 32) { ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, rect.height); ctx.stroke(); }
      for (let y = 0; y < rect.height; y += 32) { ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(rect.width, y); ctx.stroke(); }

      const vis = this.visibleNodes();
      const visIds = new Set(vis.map(n => n.id));
      const byId = Object.fromEntries(vis.map(n => [n.id, n]));

      // Edges (only when both endpoints visible)
      ctx.lineWidth = 1;
      this.edges.forEach(e => {
        if (!visIds.has(e.from) || !visIds.has(e.to)) return;
        const a = byId[e.from], b = byId[e.to];
        if (!a || !b) return;
        const grad = ctx.createLinearGradient(a.x, a.y, b.x, b.y);
        grad.addColorStop(0, this.colorFor(a.kind, 0.4));
        grad.addColorStop(1, this.colorFor(b.kind, 0.4));
        ctx.strokeStyle = grad;
        ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
      });

      // Nodes
      vis.forEach(n => {
        const r = n.kind === 'self' ? 18 : Math.min(20, 6 + Math.log10((n.conn || 1) + 1) * 4);
        ctx.fillStyle = this.colorFor(n.kind, 1);
        ctx.beginPath(); ctx.arc(n.x, n.y, r, 0, Math.PI * 2); ctx.fill();
        if (this.selected && this.selected.id === n.id) {
          ctx.strokeStyle = '#fff'; ctx.lineWidth = 2;
          ctx.beginPath(); ctx.arc(n.x, n.y, r + 4, 0, Math.PI * 2); ctx.stroke();
        }
        ctx.fillStyle = '#cbd5e1';
        ctx.font = '11px ui-sans-serif';
        ctx.textAlign = 'center';
        ctx.fillText(n.label.length > 22 ? n.label.slice(0, 20) + '…' : n.label, n.x, n.y + r + 14);
      });

      canvas.onclick = (e) => {
        const rr0 = canvas.getBoundingClientRect();
        const x = e.clientX - rr0.left, y = e.clientY - rr0.top;
        for (const n of this.visibleNodes()) {
          const rr = n.kind === 'self' ? 18 : Math.min(20, 6 + Math.log10((n.conn || 1) + 1) * 4);
          if (Math.hypot(x - n.x, y - n.y) <= rr + 4) { this.selected = n; this.draw(); return; }
        }
        this.selected = null; this.draw();
      };
    },

    colorFor(kind, alpha) {
      const c = { self: [16,185,129], internal: [34,211,238], external: [232,121,249], malicious: [244,63,94] }[kind] || [148,163,184];
      return `rgba(${c[0]},${c[1]},${c[2]},${alpha})`;
    },

    dotStyle(p) {
      const lon = (p.dlon !== undefined ? p.dlon : p.lon), lat = (p.dlat !== undefined ? p.dlat : p.lat);
      const x = ((lon + 180) / 360) * 100, y = ((90 - lat) / 180) * 100;
      const sz = Math.min(22, 9 + Math.sqrt(p.conn || 1) * 1.6);
      const inv = (1 / (this.mapZoom || 1)).toFixed(3); // keep dots constant size as the map zooms
      return `position:absolute;left:${x}%;top:${y}%;width:${sz}px;height:${sz}px;transform:translate(-50%,-50%) scale(${inv});`;
    },

    selectNode(id) {
      this.selected = this.nodes.find(n => n.id === id);
      if (this.view === 'graph') this.draw();
    },

    formatBytes(b) {
      if (!b) return '0 B';
      const u = ['B','KB','MB','GB','TB'];
      let i = 0; while (b >= 1024 && i < u.length-1) { b /= 1024; i++; }
      return b.toFixed(1) + ' ' + u[i];
    },

    async blockIp(ip) {
      if (!confirm(`Block ${ip}?`)) return;
      await fetch('/api/v1/iocs', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-csrf-token': window.CSRF },
        credentials: 'same-origin',
        body: JSON.stringify({ kind: 'ip', value: ip, action: 'block', source: 'manual' }),
      });
      alert('Block submitted. Will propagate to sensors on next refresh.');
    },

    async isolateHost(id) {
      if (!confirm('Isolate this host? Connections will be cut.')) return;
      await fetch(`/api/v1/assets/${id}/command`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-csrf-token': window.CSRF },
        credentials: 'same-origin',
        body: JSON.stringify({ command: 'isolate' }),
      });
      alert('Isolation command queued. Agent will receive on next poll.');
    },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

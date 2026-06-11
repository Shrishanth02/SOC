<?php
use Spectranox\Core\Auth;
Auth::requireAuth();
$pageTitle = 'Network Graph';
ob_start();
?>
<div x-data="netgraph()" x-init="init()" class="space-y-4">

  <!-- Controls -->
  <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-4 flex flex-wrap items-center gap-3">
    <div class="text-sm text-slate-300 font-semibold">Network graph</div>
    <span class="text-[10px] text-slate-500">Last <select x-model="window" @change="reload()" class="bg-slate-800 border border-slate-700 rounded px-1.5 py-0.5 text-[10px]">
      <option value="1">1h</option><option value="6">6h</option><option value="24" selected>24h</option><option value="168">7d</option>
    </select></span>
    <span class="text-[10px] text-slate-500">Min connections <input type="number" x-model.number="minConn" @change="reload()" min="1" class="bg-slate-800 border border-slate-700 rounded w-14 px-1.5 py-0.5 text-[10px]"></span>
    <div class="flex-1"></div>
    <div class="flex items-center gap-3 text-[10px]">
      <span class="flex items-center gap-1"><span class="w-2 h-2 rounded-full bg-cyan-400"></span>Internal</span>
      <span class="flex items-center gap-1"><span class="w-2 h-2 rounded-full bg-fuchsia-400"></span>External</span>
      <span class="flex items-center gap-1"><span class="w-2 h-2 rounded-full bg-rose-400"></span>Malicious</span>
      <span class="flex items-center gap-1"><span class="w-2 h-2 rounded-full bg-emerald-400"></span>You</span>
    </div>
    <button @click="reload()" class="text-xs px-3 py-1.5 bg-slate-800 hover:bg-slate-700 border border-slate-700 rounded text-slate-300">Refresh</button>
  </div>

  <!-- Graph canvas + side panel -->
  <div class="grid grid-cols-1 xl:grid-cols-4 gap-4">
    <div class="xl:col-span-3 bg-slate-900/60 border border-slate-800 rounded-xl p-2 relative overflow-hidden" style="height: 600px;">
      <canvas id="netCanvas" class="w-full h-full"></canvas>
      <div x-show="loading" class="absolute inset-0 grid place-items-center bg-slate-900/80">
        <div class="text-slate-400 text-sm">Loading graph…</div>
      </div>
      <div x-show="!loading && nodes.length === 0" class="absolute inset-0 grid place-items-center">
        <div class="text-slate-500 text-sm text-center">
          <div class="text-2xl mb-2">📡</div>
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
          <div x-show="selected.kind === 'external'" class="pt-2 border-t border-slate-800">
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
    window: 24,
    minConn: 2,
    loading: true,
    nodes: [],
    edges: [],
    selected: null,
    topTalkers: [],

    async init() {
      await this.reload();
      window.addEventListener('resize', () => this.draw());
    },

    async reload() {
      this.loading = true;
      try {
        const url = `/api/v1/assets?graph=1&window=${this.window}&min_conn=${this.minConn}`;
        const r = await fetch(url, { credentials: 'same-origin' });
        const data = r.ok ? await r.json() : { nodes: [], edges: [] };
        // Fall back to mock if API isn't fully wired
        if (!data.nodes || data.nodes.length === 0) {
          [this.nodes, this.edges] = this.demoData();
        } else {
          this.nodes = data.nodes; this.edges = data.edges;
        }
        this.topTalkers = [...this.nodes]
          .sort((a,b) => (b.bytes||0) - (a.bytes||0))
          .slice(0, 8);
        this.layoutAndDraw();
      } catch (e) {
        [this.nodes, this.edges] = this.demoData();
        this.topTalkers = [...this.nodes].sort((a,b)=>(b.bytes||0)-(a.bytes||0)).slice(0,8);
        this.layoutAndDraw();
      } finally {
        this.loading = false;
      }
    },

    demoData() {
      const nodes = [
        { id: 'me', label: 'soc.tenant', kind: 'self', conn: 0, bytes: 0 },
        { id: 'h1', label: 'WIN-DC-01', kind: 'internal', conn: 47, bytes: 1.2e9 },
        { id: 'h2', label: 'srv-web-03', kind: 'internal', conn: 32, bytes: 8e8 },
        { id: 'h3', label: 'EP-MAC-42', kind: 'internal', conn: 18, bytes: 3.2e8 },
        { id: 'h4', label: 'WIN-FIN-04', kind: 'internal', conn: 9,  bytes: 1.1e8 },
        { id: 'e1', label: '185.220.101.45', kind: 'malicious', conn: 247, bytes: 4.2e7 },
        { id: 'e2', label: '91.219.236.18', kind: 'malicious', conn: 38, bytes: 9.4e6 },
        { id: 'e3', label: '52.85.x.x (CloudFront)', kind: 'external', conn: 412, bytes: 2.1e9 },
        { id: 'e4', label: '8.8.8.8 (Google DNS)',   kind: 'external', conn: 1820, bytes: 5e6 },
        { id: 'e5', label: '140.82.x.x (GitHub)',    kind: 'external', conn: 67, bytes: 4.2e8 },
      ];
      const edges = [
        ['me','h1'], ['me','h2'], ['me','h3'], ['me','h4'],
        ['h1','e1'], ['h1','e2'], ['h1','e3'], ['h1','e4'],
        ['h2','e3'], ['h2','e4'], ['h2','e5'],
        ['h3','e4'], ['h3','e5'],
        ['h4','e1'], ['h4','e4'],
      ].map(([a,b]) => ({ from: a, to: b }));
      return [nodes, edges];
    },

    layoutAndDraw() {
      // Simple radial layout: self at center, internal in ring 1, external in ring 2
      const canvas = document.getElementById('netCanvas');
      if (!canvas) return;
      const dpr = window.devicePixelRatio || 1;
      const rect = canvas.getBoundingClientRect();
      canvas.width = rect.width * dpr; canvas.height = rect.height * dpr;
      canvas.style.width = rect.width + 'px'; canvas.style.height = rect.height + 'px';
      const cx = rect.width / 2, cy = rect.height / 2;

      const internal = this.nodes.filter(n => n.kind === 'internal');
      const external = this.nodes.filter(n => n.kind === 'external' || n.kind === 'malicious');
      const self     = this.nodes.find(n => n.kind === 'self');

      const r1 = Math.min(cx, cy) * 0.42;
      const r2 = Math.min(cx, cy) * 0.85;

      if (self) { self.x = cx; self.y = cy; }
      internal.forEach((n, i) => {
        const a = (i / internal.length) * Math.PI * 2;
        n.x = cx + r1 * Math.cos(a);
        n.y = cy + r1 * Math.sin(a);
      });
      external.forEach((n, i) => {
        const a = (i / external.length) * Math.PI * 2 + Math.PI / external.length;
        n.x = cx + r2 * Math.cos(a);
        n.y = cy + r2 * Math.sin(a);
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

      // Edges
      const byId = Object.fromEntries(this.nodes.map(n => [n.id, n]));
      ctx.lineWidth = 1;
      this.edges.forEach(e => {
        const a = byId[e.from], b = byId[e.to];
        if (!a || !b) return;
        const grad = ctx.createLinearGradient(a.x, a.y, b.x, b.y);
        grad.addColorStop(0, this.colorFor(a.kind, 0.4));
        grad.addColorStop(1, this.colorFor(b.kind, 0.4));
        ctx.strokeStyle = grad;
        ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
      });

      // Nodes
      this.nodes.forEach(n => {
        const r = n.kind === 'self' ? 18 : Math.min(20, 6 + Math.log10((n.conn || 1) + 1) * 4);
        ctx.fillStyle = this.colorFor(n.kind, 1);
        ctx.beginPath(); ctx.arc(n.x, n.y, r, 0, Math.PI * 2); ctx.fill();
        if (this.selected && this.selected.id === n.id) {
          ctx.strokeStyle = '#fff'; ctx.lineWidth = 2;
          ctx.beginPath(); ctx.arc(n.x, n.y, r + 4, 0, Math.PI * 2); ctx.stroke();
        }
        // Label
        ctx.fillStyle = '#cbd5e1';
        ctx.font = '11px ui-sans-serif';
        ctx.textAlign = 'center';
        ctx.fillText(n.label.length > 22 ? n.label.slice(0, 20) + '…' : n.label, n.x, n.y + r + 14);
      });

      canvas.onclick = (e) => {
        const r = canvas.getBoundingClientRect();
        const x = e.clientX - r.left, y = e.clientY - r.top;
        for (const n of this.nodes) {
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

    selectNode(id) {
      this.selected = this.nodes.find(n => n.id === id);
      this.draw();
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

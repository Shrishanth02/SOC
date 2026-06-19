<?php
use Spectranox\Core\{Auth};
Auth::requireAuth();
$pageTitle = 'Dashboard';
ob_start();
?>
<div x-data="dashboard()" x-init="init()" class="space-y-6">

  <div class="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-6 gap-4">
    <template x-for="card in kpis" :key="card.label">
      <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-4">
        <div class="text-[10px] uppercase tracking-widest text-slate-500" x-text="card.label"></div>
        <div class="mt-1 flex items-end gap-2">
          <span class="text-2xl font-bold text-white" x-text="card.value"></span>
        </div>
        <div class="text-[11px] text-slate-500 mt-0.5" x-text="card.sub"></div>
      </div>
    </template>
  </div>

  <div class="grid grid-cols-1 xl:grid-cols-3 gap-6">
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-5">
      <div class="text-xs uppercase tracking-widest text-slate-500">Tenant risk</div>
      <div class="mt-3 flex items-center gap-4">
        <div class="relative w-28 h-28">
          <svg viewBox="0 0 100 100" class="w-full h-full -rotate-90">
            <circle cx="50" cy="50" r="42" stroke="#1e293b" stroke-width="10" fill="none"/>
            <circle cx="50" cy="50" r="42" :stroke="riskColor" stroke-width="10" fill="none" :stroke-dasharray="`${stats.risk*2.64} 264`" stroke-linecap="round"/>
          </svg>
          <div class="absolute inset-0 grid place-items-center"><div class="text-3xl font-extrabold text-white" x-text="stats.risk"></div></div>
        </div>
        <div class="text-sm">
          <div :class="riskTextClass" class="font-bold uppercase tracking-widest text-xs" x-text="riskLabel"></div>
          <div class="text-slate-400 mt-1">Composite score across active alerts, severity, recency, and frequency.</div>
        </div>
      </div>
    </div>

    <div class="xl:col-span-2 bg-slate-900/60 border border-slate-800 rounded-xl p-5">
      <div class="flex justify-between items-center">
        <div class="flex items-center gap-2">
          <span class="spx-live-dot" title="Live"></span>
          <div class="text-xs uppercase tracking-widest text-slate-500">Live event stream</div>
          <span x-show="stats.scope" class="text-[10px] px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 font-semibold normal-case" x-text="'Monitoring: ' + stats.scope"></span>
          <span x-show="stats.worker" :title="'Worker last run: ' + (stats.worker && stats.worker.last_run_at ? stats.worker.last_run_at : 'never') + ' (' + (stats.worker ? stats.worker.age_seconds : '?') + 's ago)'"
                class="text-[10px] px-2 py-0.5 rounded border font-semibold normal-case"
                :class="stats.worker && stats.worker.healthy ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30' : 'bg-rose-500/20 text-rose-300 border-rose-500/40'"
                x-text="(stats.worker && stats.worker.healthy ? '● Worker healthy' : '● Worker ' + (stats.worker ? stats.worker.state : 'unknown'))"></span>
        </div>
        <style>
          .spx-live-dot{display:inline-block;width:10px;height:10px;border-radius:9999px;background:#10b981;box-shadow:0 0 0 0 rgba(16,185,129,.7);animation:spxLivePulse 1.5s cubic-bezier(.4,0,.6,1) infinite;flex:none;}
          @keyframes spxLivePulse{0%{box-shadow:0 0 0 0 rgba(16,185,129,.65)}70%{box-shadow:0 0 0 7px rgba(16,185,129,0)}100%{box-shadow:0 0 0 0 rgba(16,185,129,0)}}
        </style>
      </div>
      <div class="mt-3 max-h-72 overflow-auto font-mono text-[11px] space-y-1.5 pr-2">
        <template x-for="ev in stream" :key="ev.id">
          <div class="flex gap-3 border-b border-slate-800/60 pb-1.5">
            <span class="text-slate-500 tabular-nums whitespace-nowrap" :title="utc(ev.recv_ts) + '\nReceived Time'" x-text="fmtLocal(ev.recv_ts) + ' (' + ago(ev.recv_ts) + ')'"></span>
            <span :class="sevClass(ev.severity)" class="px-1.5 rounded text-[9px] font-bold uppercase" x-text="ev.severity"></span>
            <span x-show="ev.client" class="text-fuchsia-400 font-semibold" x-text="ev.client"></span>
            <span class="text-cyan-400" x-text="ev.category"></span>
            <span class="text-slate-400 truncate" x-text="ev.src_ip || ''"></span>
            <span class="text-slate-300 truncate flex-1" x-text="ev.action"></span>
          </div>
        </template>
        <div x-show="stream.length === 0" class="text-slate-600 text-center py-8">No events yet. Send some via the sensor or API.</div>
      </div>
    </div>
  </div>

  <div class="grid grid-cols-1 xl:grid-cols-3 gap-6">
    <div class="xl:col-span-2 bg-slate-900/60 border border-slate-800 rounded-xl">
      <div class="px-5 py-3 border-b border-slate-800 flex items-center justify-between">
        <div class="text-sm font-semibold">Recent alerts</div>
        <a href="/alerts" class="text-xs text-cyan-400 hover:text-cyan-300">View all →</a>
      </div>
      <div class="divide-y divide-slate-800">
        <template x-for="a in stats.recent_alerts || []" :key="a.id">
          <a :href="`/alerts/${a.id}`" class="px-5 py-3 flex items-center gap-3 hover:bg-slate-800/40">
            <span :class="sevClass(a.severity)" class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" x-text="a.severity"></span>
            <div class="flex-1 min-w-0">
              <div class="text-sm font-semibold text-white truncate" x-text="a.title"></div>
              <div class="text-[11px] text-slate-500 flex gap-2"><span x-text="'×' + a.hit_count"></span><span x-text="a.mitre_technique || ''"></span><span x-text="a.last_seen"></span></div>
            </div>
            <span class="text-sm font-mono text-amber-400" x-text="Math.round(a.risk_score)"></span>
          </a>
        </template>
        <div x-show="(stats.recent_alerts||[]).length === 0" class="px-5 py-8 text-center text-slate-600 text-sm">No alerts.</div>
      </div>
    </div>

    <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-5">
      <div class="text-sm font-semibold mb-3">Top attacker IPs (24h)</div>
      <div class="space-y-2">
        <template x-for="ip in stats.top_attacker_ips || []" :key="ip.src_ip">
          <div class="flex items-center justify-between text-sm">
            <span class="font-mono text-slate-300" x-text="ip.src_ip"></span>
            <span class="text-rose-400 font-bold" x-text="ip.c"></span>
          </div>
        </template>
        <div x-show="(stats.top_attacker_ips||[]).length === 0" class="text-slate-600 text-center py-8 text-sm">All quiet.</div>
      </div>
    </div>
  </div>
</div>

<script>
function dashboard() {
  return {
    stats: {risk:0}, stream: [], now: Math.floor(Date.now()/1000),
    get riskColor()  { return this.stats.risk >= 70 ? '#f43f5e' : this.stats.risk >= 30 ? '#f59e0b' : '#10b981'; },
    get riskLabel()  { return this.stats.risk >= 70 ? 'HIGH RISK' : this.stats.risk >= 30 ? 'MEDIUM' : 'LOW'; },
    get riskTextClass() { return this.stats.risk >= 70 ? 'text-rose-400' : this.stats.risk >= 30 ? 'text-amber-400' : 'text-emerald-400'; },
    get kpis() {
      const s = this.stats;
      return [
        {label:'Open alerts', value: s.alerts?.open ?? 0, sub: (s.alerts?.last_24h ?? 0) + ' in 24h'},
        {label:'Critical',    value: s.alerts?.critical ?? 0, sub: 'Active'},
        {label:'Open cases',  value: s.cases?.open ?? 0, sub: (s.cases?.overdue ?? 0) + ' overdue'},
        {label:'Events (24h)',value: s.events_24h ?? 0, sub: 'ingested'},
        {label:'Endpoints',   value: (s.endpoints?.online ?? 0) + '/' + (s.endpoints?.total ?? 0), sub: 'online'},
        {label:'Detections',  value: s.detections_production ?? 0, sub: 'in production'},
      ];
    },
    sevClass(s) {
      return {CRITICAL:'bg-rose-500/20 text-rose-300 border border-rose-500/30',HIGH:'bg-amber-500/20 text-amber-300 border border-amber-500/30',MEDIUM:'bg-yellow-500/20 text-yellow-300 border border-yellow-500/30',LOW:'bg-sky-500/20 text-sky-300 border border-sky-500/30',INFO:'bg-slate-500/20 text-slate-300 border border-slate-500/30'}[s] || 'bg-slate-500/20 text-slate-300';
    },
    ago(ts) {
      if (!ts) return '';
      let d = Math.floor(this.now - ts); if (d < 0) d = 0;
      if (d < 60) return d + 's ago';
      if (d < 3600) return Math.floor(d/60) + 'm ago';
      if (d < 86400) return Math.floor(d/3600) + 'h ago';
      return Math.floor(d/86400) + 'd ago';
    },
    // Absolute received time in the VIEWER's local timezone: "15 Jun 12:26:44".
    fmtLocal(ts) {
      if (!ts) return '';
      const d = new Date(ts * 1000), p = n => String(n).padStart(2, '0');
      const M = ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'];
      return p(d.getDate()) + ' ' + M[d.getMonth()] + ' ' + p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
    },
    // Canonical received time in UTC: "2026-06-15 12:26:44 UTC".
    utc(ts) {
      if (!ts) return '';
      const d = new Date(ts * 1000), p = n => String(n).padStart(2, '0');
      return d.getUTCFullYear() + '-' + p(d.getUTCMonth()+1) + '-' + p(d.getUTCDate()) + ' '
           + p(d.getUTCHours()) + ':' + p(d.getUTCMinutes()) + ':' + p(d.getUTCSeconds()) + ' UTC';
    },
    async init() {
      await this.refresh();
      setInterval(() => this.refresh(), 5000);
      setInterval(() => { this.now = Math.floor(Date.now()/1000); }, 1000);
    },
    async refresh() {
      try {
        const r = await fetch('/api/v1/dashboard/stats', {credentials:'same-origin'});
        if (r.ok) { this.stats = await r.json(); this.stream = this.stats.recent_events || []; }
      } catch {}
    },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

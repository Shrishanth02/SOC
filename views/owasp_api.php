<?php
use Spectranox\Core\Auth;
Auth::requireAuth();
Auth::require('detection.read');
$pageTitle = 'OWASP API Top 10';
ob_start();
?>
<div x-data="owaspApi()" x-init="load()" class="space-y-6">

  <div class="flex items-center justify-between flex-wrap gap-3">
    <div>
      <h2 class="text-lg font-bold text-white">OWASP API Security Top 10 — 2023 Coverage</h2>
      <p class="text-sm text-slate-500">API-design risk coverage, recent activity, ATT&CK mapping and hunting per category</p>
    </div>
    <div class="flex items-center gap-3">
      <div class="text-right">
        <div class="text-2xl font-extrabold" :class="cov.coverage_pct>=80?'text-emerald-300':cov.coverage_pct>=50?'text-amber-300':'text-rose-300'" x-text="(cov.coverage_pct ?? 0)+'%'"></div>
        <div class="text-[10px] uppercase tracking-widest text-slate-500"><span x-text="cov.covered ?? 0"></span>/<span x-text="cov.total ?? 10"></span> covered</div>
      </div>
    </div>
  </div>

  <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
    <template x-for="c in cov.categories || []" :key="c.id">
      <div class="bg-slate-900/60 border rounded-xl p-5"
           :class="{'border-rose-500/40': c.status==='active'||c.status==='active_gap','border-amber-500/30': c.status==='gap','border-slate-800': c.status==='covered'}">
        <div class="flex items-start justify-between gap-3">
          <div class="flex items-center gap-3 min-w-0">
            <span class="font-mono text-sm font-extrabold px-2 py-1 rounded"
                  :class="(c.status==='gap'||c.status==='active_gap')?'bg-rose-500/15 text-rose-300':'bg-cyan-500/15 text-cyan-300'" x-text="c.id"></span>
            <div class="min-w-0">
              <div class="font-bold text-white truncate" x-text="c.name"></div>
              <div class="text-[11px] text-slate-500 font-mono" x-text="(c.techniques||[]).join(' · ') || 'no MITRE mapping'"></div>
            </div>
          </div>
          <span class="px-2 py-0.5 rounded text-[10px] font-bold uppercase shrink-0"
                :class="{'bg-rose-500/20 text-rose-300': c.status==='active'||c.status==='active_gap','bg-amber-500/20 text-amber-300': c.status==='gap','bg-emerald-500/20 text-emerald-300': c.status==='covered'}"
                x-text="c.status==='active'?'active threat':(c.status==='active_gap'?'active · gap':c.status)"></span>
        </div>

        <div class="grid grid-cols-3 gap-2 mt-4 text-center">
          <div><div class="text-lg font-bold" :class="c.detections>0?'text-white':'text-rose-400'" x-text="c.detections"></div><div class="text-[10px] text-slate-500 uppercase">Detections</div></div>
          <div><div class="text-lg font-bold text-amber-300" x-text="c.alerts_30d"></div><div class="text-[10px] text-slate-500 uppercase">Alerts 30d</div></div>
          <div><div class="text-lg font-bold text-slate-300" x-text="c.events_30d"></div><div class="text-[10px] text-slate-500 uppercase">Events 30d</div></div>
        </div>

        <div x-show="c.status==='gap'" class="mt-3 text-[11px] text-rose-300/80">⚠ No production detection mapped — coverage gap.</div>
        <div x-show="c.status==='active_gap'" class="mt-3 text-[11px] text-rose-300">⚠ Live activity observed but no formal detection rule — prioritise this gap.</div>

        <div class="mt-4 pt-3 border-t border-slate-800 flex items-center gap-2">
          <a :href="'/hunt?q=' + encodeURIComponent(c.hunt)" class="text-[11px] px-2.5 py-1 bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-300 border border-cyan-500/30 rounded inline-flex items-center gap-1">
            <svg class="w-3 h-3" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M4 17l6-6-6-6M12 19h8"/></svg> Hunt
          </a>
          <a :href="'/detections'" class="text-[11px] px-2.5 py-1 bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 rounded">Detections</a>
          <a x-show="c.alerts_30d>0" :href="'/alerts'" class="text-[11px] px-2.5 py-1 bg-amber-500/15 hover:bg-amber-500/25 text-amber-300 border border-amber-500/30 rounded">View alerts</a>
        </div>
      </div>
    </template>
  </div>

  <div class="text-[11px] text-slate-600">
    Coverage is computed from production detections (ATT&CK technique mapping), the web-sensor API
    attack vocabulary (BOLA enumeration, mass assignment, JWT key-injection, GraphQL introspection/batching),
    and 30-day alert/event activity. Classic injection is intentionally excluded — it is covered by the
    <a href="/owasp" class="text-cyan-400 hover:underline">OWASP Top 10 (web)</a> view. A category showing
    <span class="text-rose-300">active · gap</span> is being attacked but has no formal detection rule yet.
  </div>
</div>

<script>
function owaspApi() {
  return {
    cov: { categories: [] },
    async load() {
      try { const r = await fetch('/api/v1/detections/owasp-api', { credentials: 'same-origin' }); if (r.ok) this.cov = await r.json(); } catch (e) {}
    },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

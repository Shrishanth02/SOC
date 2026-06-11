<?php
use Spectranox\Core\{Auth};
Auth::requireAuth();
$pageTitle = 'Fleet Console';
ob_start();
?>
<div x-data="fleet()" x-init="init()" class="space-y-6">

  <div class="flex items-center justify-between">
    <div>
      <h2 class="text-lg font-bold text-white">Fleet Console</h2>
      <p class="text-sm text-slate-500">All managed clients · live security posture</p>
    </div>
    <div class="flex items-center gap-3">
      <input x-model="search" type="text" placeholder="Filter clients…" class="hidden md:block bg-slate-800 border border-slate-700 rounded-lg px-3 py-1.5 text-xs w-48 focus:outline-none focus:border-cyan-500">
      <span class="w-2.5 h-2.5 rounded-full bg-emerald-400 animate-pulse" title="Live"></span>
    </div>
  </div>

  <div class="grid grid-cols-2 md:grid-cols-4 gap-4">
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-4">
      <div class="text-[10px] uppercase tracking-widest text-slate-500">Clients</div>
      <div class="text-2xl font-bold text-white mt-1" x-text="totals.clients ?? 0"></div>
      <div class="text-[11px] text-slate-500" x-text="(totals.attacked ?? 0) + ' under attack (24h)'"></div>
    </div>
    <div class="bg-slate-900/60 border border-rose-500/20 rounded-xl p-4">
      <div class="text-[10px] uppercase tracking-widest text-rose-400">Critical alerts</div>
      <div class="text-2xl font-bold text-rose-300 mt-1" x-text="totals.critical ?? 0"></div>
      <div class="text-[11px] text-slate-500">across all clients</div>
    </div>
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-4">
      <div class="text-[10px] uppercase tracking-widest text-slate-500">Open alerts</div>
      <div class="text-2xl font-bold text-amber-300 mt-1" x-text="totals.open_alerts ?? 0"></div>
      <div class="text-[11px] text-slate-500">need triage</div>
    </div>
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-4">
      <div class="text-[10px] uppercase tracking-widest text-slate-500">Events (24h)</div>
      <div class="text-2xl font-bold text-white mt-1" x-text="totals.events_24h ?? 0"></div>
      <div class="text-[11px] text-slate-500">fleet-wide</div>
    </div>
  </div>

  <div class="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
    <template x-for="c in filtered()" :key="c.id">
      <a :href="'/alerts?tenant=' + c.id" class="block bg-slate-900/60 border rounded-xl p-5 transition hover:ring-2 hover:ring-cyan-500/40"
         :class="{'border-rose-500/40': c.level==='critical','border-amber-500/30': c.level==='elevated','border-sky-500/20': c.level==='guarded','border-slate-800': c.level==='healthy'}">
        <div class="flex items-start justify-between">
          <div>
            <div class="text-base font-bold text-white" x-text="c.name"></div>
            <div class="text-[11px] text-slate-500 uppercase tracking-wide" x-text="c.tier + ' · ' + c.slug"></div>
          </div>
          <span class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" :class="{'bg-rose-500/20 text-rose-300': c.level==='critical','bg-amber-500/20 text-amber-300': c.level==='elevated','bg-sky-500/20 text-sky-300': c.level==='guarded','bg-emerald-500/20 text-emerald-300': c.level==='healthy'}" x-text="c.level"></span>
        </div>
        <div class="mt-4">
          <div class="flex justify-between text-[11px] mb-1"><span class="text-slate-500">Risk</span><span class="font-mono" :class="c.risk>=70?'text-rose-400':c.risk>=30?'text-amber-400':'text-emerald-400'" x-text="c.risk"></span></div>
          <div class="h-1.5 rounded-full bg-slate-800 overflow-hidden"><div class="h-full rounded-full" :class="c.risk>=70?'bg-rose-500':c.risk>=30?'bg-amber-500':'bg-emerald-500'" :style="`width:${c.risk}%`"></div></div>
        </div>
        <div class="grid grid-cols-3 gap-2 mt-4 text-center">
          <div><div class="text-lg font-bold text-rose-300" x-text="c.critical"></div><div class="text-[10px] text-slate-500 uppercase">Critical</div></div>
          <div><div class="text-lg font-bold text-amber-300" x-text="c.open_alerts"></div><div class="text-[10px] text-slate-500 uppercase">Open</div></div>
          <div><div class="text-lg font-bold text-white" x-text="c.events_24h"></div><div class="text-[10px] text-slate-500 uppercase">Events 24h</div></div>
        </div>
        <div class="mt-4 pt-3 border-t border-slate-800 text-[11px] space-y-1">
          <div class="flex justify-between"><span class="text-slate-500">Endpoints</span><span class="text-slate-300" x-text="c.assets_online + '/' + c.assets_total + ' online'"></span></div>
          <div class="flex justify-between"><span class="text-slate-500">Top attacker</span><span class="font-mono text-slate-300 truncate ml-2" x-text="c.top_attacker || '—'"></span></div>
          <div class="flex justify-between"><span class="text-slate-500">Last attack</span><span class="text-slate-300" x-text="c.last_attack ? c.last_attack.substring(0,16) : 'none'"></span></div>
        </div>
        <div class="mt-3 text-[11px] text-cyan-400 flex items-center justify-end gap-1">View alerts <svg class="w-3 h-3" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M5 12h14M13 6l6 6-6 6"/></svg></div>
      </a>
    </template>
    <div x-show="clients.length === 0 && loaded" class="col-span-full text-center text-slate-600 py-12">No active clients yet. Add one in Admin → Clients.</div>
  </div>
</div>

<script>
function fleet() {
  return {
    clients: [], totals: {}, loaded: false, search: '',
    async init() { await this.refresh(); setInterval(() => this.refresh(), 10000); },
    async refresh() {
      try { const r = await fetch('/api/v1/fleet', { credentials: 'same-origin' }); if (r.ok) { const d = await r.json(); this.clients = d.clients || []; this.totals = d.totals || {}; } this.loaded = true; } catch (e) { this.loaded = true; }
    },
    filtered() { const s = this.search.trim().toLowerCase(); return s ? this.clients.filter(c => (c.name||'').toLowerCase().includes(s) || (c.slug||'').toLowerCase().includes(s)) : this.clients; },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

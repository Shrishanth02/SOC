<?php
use Spectranox\Core\Auth;
Auth::requireAuth();
Auth::require('admin.audit.read');
$pageTitle = 'Audit Log';
ob_start();
?>
<div x-data="auditLog()" x-init="load()" class="space-y-4">

  <div class="flex items-center gap-2 bg-slate-900/60 border border-slate-800 rounded-xl p-3 flex-wrap">
    <input x-model="q" @input.debounce.300ms="load()" type="text" placeholder="Search actor, action, target…" class="bg-slate-800 border border-slate-700 rounded px-3 py-1.5 text-xs flex-1 min-w-[220px]">
    <select x-model="filterOutcome" @change="load()" class="bg-slate-800 border border-slate-700 rounded px-2 py-1.5 text-xs">
      <option value="">All outcomes</option><option>success</option><option>failure</option><option>denied</option>
    </select>
    <select x-model="filterWindow" @change="filterWindow!=='custom' && load()" class="bg-slate-800 border border-slate-700 rounded px-2 py-1.5 text-xs">
      <option value="1">Last 1h</option><option value="6">Last 6h</option><option value="12">Last 12h</option><option value="24" selected>Last 24h</option><option value="168">Last 7d</option><option value="720">Last 30d</option><option value="1440">Last 60d</option><option value="2160">Last 90d</option><option value="4320">Last 180d</option><option value="0">All</option><option value="custom">Custom Range…</option>
    </select>
    <template x-if="filterWindow==='custom'">
      <div class="flex items-center gap-1">
        <input type="datetime-local" x-model="customFrom" @change="load()" class="bg-slate-800 border border-slate-700 rounded px-2 py-1.5 text-xs text-slate-300">
        <span class="text-slate-500 text-xs">→</span>
        <input type="datetime-local" x-model="customTo" @change="load()" class="bg-slate-800 border border-slate-700 rounded px-2 py-1.5 text-xs text-slate-300">
      </div>
    </template>
    <div class="flex-1"></div>
    <div class="text-[10px] text-slate-500" x-text="items.length + ' entries · HMAC chain ' + (verified ? '✓ verified' : '✗ check failed')"></div>
    <button @click="verifyChain()" class="text-xs px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 rounded">Verify chain</button>
    <button @click="exportLog()" class="text-xs px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 rounded">Export</button>
  </div>

  <div class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
    <table class="w-full text-sm">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500"><tr><th class="text-left px-4 py-2.5">When</th><th>Actor</th><th>Action</th><th>Target</th><th>Outcome</th><th>IP</th><th class="text-right pr-4">Detail</th></tr></thead>
      <tbody class="divide-y divide-slate-800 font-mono text-[11px]">
        <template x-for="(e, i) in items" :key="i">
          <tr class="hover:bg-slate-800/30">
            <td class="px-4 py-2 text-slate-500" x-text="e.occurred_at"></td>
            <td class="text-slate-300" x-text="e.actor_email || e.actor || '—'"></td>
            <td class="text-cyan-400" x-text="e.action"></td>
            <td class="text-slate-400 max-w-xs truncate" x-text="e.target_type + ': ' + (e.target_id || '—')"></td>
            <td><span :class="outcomeClass(e.outcome)" class="px-1.5 py-0.5 rounded text-[9px] font-bold uppercase" x-text="e.outcome"></span></td>
            <td class="text-slate-500" x-text="e.ip"></td>
            <td class="text-right pr-4"><button @click="show = show === i ? null : i" class="text-cyan-400 hover:underline">view</button></td>
          </tr>
          <tr x-show="show === i">
            <td colspan="7" class="px-4 py-2 bg-slate-950/60">
              <pre class="text-[10px] text-slate-400 overflow-x-auto" x-text="JSON.stringify(e.metadata || {}, null, 2)"></pre>
              <div class="text-[10px] text-slate-600 mt-1">hmac: <span class="font-mono" x-text="(e.hmac || '').substring(0,32) + '…'"></span></div>
            </td>
          </tr>
        </template>
        <tr x-show="items.length === 0"><td colspan="7" class="text-center py-8 text-slate-500">No audit events.</td></tr>
      </tbody>
    </table>
  </div>
</div>

<script>
function auditLog() {
  return {
    items: [], q: '', filterOutcome: '', filterWindow: '24', customFrom: '', customTo: '', verified: true, show: null,
    async load() {
      try { const params = { q:this.q, outcome:this.filterOutcome, limit:300 };
            if (this.filterWindow === 'custom') {
              if (!this.customFrom) return;                                  // wait for a start date
              params.from = this.customFrom.replace('T',' ') + ':00';
              params.to   = (this.customTo || new Date().toISOString().slice(0,16)).replace('T',' ') + ':00';
            } else { params.window = this.filterWindow; }
            const p = new URLSearchParams(params);
            const r=await fetch('/api/v1/admin/audit?'+p,{credentials:'same-origin'}); const j=r.ok?await r.json():{data:[]}; this.items = j.data||j; } catch {}
    },
    async verifyChain() { const r=await fetch('/api/v1/admin/audit?verify=1',{credentials:'same-origin'}); if(r.ok){const j=await r.json(); this.verified = j.ok ?? true; alert(this.verified ? '✓ Chain integrity verified' : '✗ Tampering detected at row ' + j.broken_at); } },
    exportLog() {
      let qs = 'export=csv';
      if (this.filterWindow === 'custom' && this.customFrom) {
        qs += '&from=' + encodeURIComponent(this.customFrom.replace('T',' ')+':00') +
              '&to='   + encodeURIComponent((this.customTo || new Date().toISOString().slice(0,16)).replace('T',' ')+':00');
      } else { qs += '&window=' + this.filterWindow; }
      window.open('/api/v1/admin/audit?'+qs, '_blank');
    },
    outcomeClass(o) { return {success:'bg-emerald-500/20 text-emerald-300',failure:'bg-rose-500/20 text-rose-300',denied:'bg-amber-500/20 text-amber-300'}[o]||'bg-slate-700 text-slate-300'; },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

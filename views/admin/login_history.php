<?php
use Spectranox\Core\Auth;
Auth::requireAuth();
Auth::require('admin.audit.read');
$pageTitle = 'Security Events';
ob_start();
?>
<div x-data="loginHistory()" x-init="load()" class="space-y-4">

  <div class="flex items-center gap-2 bg-slate-900/60 border border-slate-800 rounded-xl p-3">
    <div class="text-sm font-semibold text-white">Authentication & Risk Events</div>
    <span class="text-[10px] text-slate-500">— logins, MFA challenges, risk-based step-up / denials</span>
    <div class="flex-1"></div>
    <select x-model="filter" @change="apply()" class="bg-slate-800 border border-slate-700 rounded px-2 py-1.5 text-xs text-slate-200">
      <option value="">All outcomes</option>
      <option value="success">Success</option>
      <option value="failure">Failure</option>
      <option value="mfa_required">MFA required</option>
      <option value="step_up">Step-up</option>
      <option value="denied">Denied</option>
    </select>
    <button @click="load()" class="text-xs px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 rounded">Refresh</button>
  </div>

  <div class="grid grid-cols-2 md:grid-cols-5 gap-3">
    <template x-for="(v,k) in counts" :key="k">
      <div class="bg-slate-900/60 border border-slate-800 rounded-xl px-4 py-3">
        <div class="text-[10px] uppercase tracking-widest text-slate-500" x-text="k"></div>
        <div class="text-xl font-bold text-white" x-text="v"></div>
      </div>
    </template>
  </div>

  <div class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
    <table class="w-full text-sm">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500"><tr>
        <th class="text-left px-4 py-2.5">When</th><th class="text-left">User</th><th class="text-left">Outcome</th>
        <th class="text-left">IP / Location</th><th class="text-center">Risk</th><th class="text-left">Factors</th>
      </tr></thead>
      <tbody class="divide-y divide-slate-800">
        <template x-for="r in shown" :key="r.id">
          <tr class="hover:bg-slate-800/30">
            <td class="px-4 py-2.5 text-[11px] font-mono text-slate-500" x-text="(r.occurred_at||'').substring(0,19)"></td>
            <td class="text-[12px] text-slate-200" x-text="r.user_email || r.username || '—'"></td>
            <td><span class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" :class="cls(r.outcome)" x-text="r.outcome"></span></td>
            <td class="text-[11px] font-mono text-slate-400"><span x-text="r.ip_address||'—'"></span><span class="text-slate-500" x-text="r.geo_country?(' · '+r.geo_country):''"></span></td>
            <td class="text-center"><span class="px-2 py-0.5 rounded text-[10px] font-bold" :class="Number(r.risk_score)>=35?'bg-amber-500/15 text-amber-300':'bg-slate-700/40 text-slate-400'" x-text="Number(r.risk_score).toFixed(0)"></span></td>
            <td class="text-[10px] text-slate-400 font-mono" x-text="factors(r.risk_factors)"></td>
          </tr>
        </template>
        <tr x-show="shown.length === 0"><td colspan="6" class="text-center py-12 text-slate-500">No security events for this filter.</td></tr>
      </tbody>
    </table>
  </div>
</div>

<script>
function loginHistory() {
  return {
    items: [], shown: [], filter: '', counts: {},
    cls(o){ return ({success:'bg-emerald-500/15 text-emerald-300',failure:'bg-rose-500/15 text-rose-300',denied:'bg-rose-500/20 text-rose-300',mfa_required:'bg-amber-500/15 text-amber-300',step_up:'bg-amber-500/15 text-amber-300'})[o] || 'bg-slate-700/40 text-slate-400'; },
    factors(f){ try{ const o=typeof f==='string'?JSON.parse(f):f; if(!o||!Object.keys(o).length)return '—'; return Object.entries(o).map(([k,v])=>typeof v==='object'?k:(k+':'+v)).join(', '); }catch{ return '—'; } },
    async load(){
      const r=await fetch('/api/v1/admin/login-history',{credentials:'same-origin'});
      this.items = r.ok ? ((await r.json()).data||[]) : [];
      const c={success:0,failure:0,mfa_required:0,step_up:0,denied:0};
      this.items.forEach(i=>{ if(c[i.outcome]!==undefined)c[i.outcome]++; });
      this.counts=c; this.apply();
    },
    apply(){ this.shown = this.filter ? this.items.filter(i=>i.outcome===this.filter) : this.items; },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

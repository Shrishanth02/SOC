<?php
use Spectranox\Core\Auth;
Auth::requireAuth();
$pageTitle = 'Dashboards';
$isSuper = (Auth::user()['role'] ?? '') === 'super_admin';
ob_start();
?>
<div x-data="dashboards(<?= $isSuper ? 'true' : 'false' ?>)" x-init="init()" class="space-y-4">

  <div class="flex items-center gap-2 bg-slate-900/60 border border-slate-800 rounded-xl p-3">
    <div class="flex gap-1 flex-wrap">
      <template x-for="t in tabs" :key="t.id">
        <button @click="setTab(t.id)" :class="tab===t.id ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/30' : 'text-slate-400 border-transparent hover:text-white'" class="text-xs px-3 py-1.5 border rounded-full font-bold" x-text="t.label"></button>
      </template>
    </div>
    <div class="flex-1"></div>
    <label class="flex items-center gap-1.5 text-[11px] text-slate-400"><input type="checkbox" x-model="live" @change="toggleLive()" class="accent-cyan-500"> live (1s)</label>
    <span class="text-[10px] text-slate-500 font-mono" x-text="d.time ? d.time.substring(11,19) : ''"></span>
  </div>

  <!-- Executive -->
  <div x-show="tab==='exec'" class="space-y-4">
    <!-- Security posture scorecard -->
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl px-5 py-4 flex items-center gap-5" x-show="d.scorecard">
      <div class="flex items-center justify-center w-20 h-20 rounded-xl border-2 shrink-0"
           :class="gradeColor(d.scorecard && d.scorecard.grade)">
        <span class="text-4xl font-black" x-text="d.scorecard ? d.scorecard.grade : '-'"></span>
      </div>
      <div class="flex-1">
        <div class="text-[10px] uppercase tracking-widest text-slate-500">Security posture score</div>
        <div class="text-2xl font-extrabold text-white"><span x-text="d.scorecard ? d.scorecard.score : 0"></span><span class="text-slate-500 text-base">/100</span></div>
        <div class="flex flex-wrap gap-x-4 gap-y-1 mt-1 text-[11px] text-slate-400">
          <template x-for="(v,k) in (d.scorecard ? d.scorecard.factors : {})" :key="k">
            <span><span class="text-slate-500" x-text="k"></span>: <span class="text-slate-200 font-mono" x-text="v"></span></span>
          </template>
        </div>
      </div>
    </div>
    <div class="grid grid-cols-2 md:grid-cols-5 gap-3">
      <div class="bg-slate-900/60 border border-slate-800 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">MTTD (min)</div><div class="text-2xl font-extrabold text-white" x-text="d.mttd_minutes ?? 0"></div></div>
      <div class="bg-slate-900/60 border border-slate-800 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Alert MTTR (h)</div><div class="text-2xl font-extrabold text-white" x-text="d.alert_mttr_hours ?? 0"></div></div>
      <div class="bg-sky-500/10 border border-sky-500/30 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Triage rate</div><div class="text-2xl font-extrabold text-sky-300" x-text="(d.triage_rate_pct ?? 0)+'%'"></div></div>
      <div class="bg-slate-900/60 border border-slate-800 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Case MTTR (h)</div><div class="text-2xl font-extrabold text-white" x-text="d.mttr_hours ?? 0"></div></div>
      <div class="bg-emerald-500/10 border border-emerald-500/30 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">SLA met</div><div class="text-2xl font-extrabold text-emerald-300" x-text="(d.sla_compliance_pct ?? 0)+'%'"></div></div>
    </div>
    <div class="grid grid-cols-3 gap-3">
      <div class="bg-slate-900/60 border border-slate-800 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Risk score</div><div class="text-2xl font-extrabold" :class="riskColor(d.risk_score)" x-text="d.risk_score ?? 0"></div></div>
      <div class="bg-rose-500/10 border border-rose-500/30 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Open critical</div><div class="text-2xl font-extrabold text-rose-300" x-text="d.open_critical ?? 0"></div></div>
      <div class="bg-amber-500/10 border border-amber-500/30 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Open high</div><div class="text-2xl font-extrabold text-amber-300" x-text="d.open_high ?? 0"></div></div>
    </div>
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-4">
      <div class="text-xs uppercase tracking-widest text-slate-500 mb-2">Event volume (30d)</div>
      <div class="flex items-end gap-0.5 h-24">
        <template x-for="(p,i) in (d.events_trend_30d||[])" :key="i"><div class="flex-1 bg-cyan-500/40 rounded-t" :style="`height:${barH(p.c, d.events_trend_30d)}%`" :title="p.d+': '+p.c"></div></template>
      </div>
    </div>
  </div>

  <!-- SOC -->
  <div x-show="tab==='soc'" class="space-y-4">
    <div class="grid grid-cols-2 md:grid-cols-4 gap-3">
      <div class="bg-slate-900/60 border border-slate-800 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Open alerts</div><div class="text-2xl font-extrabold text-white" x-text="d.alerts ? d.alerts.active : 0"></div></div>
      <div class="bg-rose-500/10 border border-rose-500/30 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Critical</div><div class="text-2xl font-extrabold text-rose-300" x-text="d.alerts ? d.alerts.critical : 0"></div></div>
      <div class="bg-cyan-500/10 border border-cyan-500/30 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Events (1h)</div><div class="text-2xl font-extrabold text-cyan-300" x-text="d.events_1h ?? 0"></div></div>
      <div class="bg-slate-900/60 border border-slate-800 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Analysts active</div><div class="text-2xl font-extrabold text-white" x-text="(d.analyst_workload||[]).length"></div></div>
    </div>
    <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
      <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-4"><div class="text-xs uppercase tracking-widest text-slate-500 mb-2">Analyst workload</div>
        <template x-for="w in (d.analyst_workload||[])" :key="w.analyst"><div class="flex justify-between text-xs py-1"><span class="text-slate-300" x-text="w.analyst"></span><span class="text-cyan-300 font-mono" x-text="w.c"></span></div></template>
      </div>
      <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-4"><div class="text-xs uppercase tracking-widest text-slate-500 mb-2">Recent alerts</div>
        <template x-for="a in (d.recent_alerts||[]).slice(0,10)" :key="a.id"><a :href="'/alerts/'+a.id" class="flex items-center gap-2 text-xs py-1 hover:bg-slate-800/40 px-1 rounded"><span class="px-1.5 rounded text-[9px] font-bold" :class="sev(a.severity)" x-text="a.severity"></span><span class="text-slate-300 truncate" x-text="a.title"></span></a></template>
      </div>
    </div>
  </div>

  <!-- Threat -->
  <div x-show="tab==='threat'" class="space-y-4">
    <div class="grid grid-cols-2 md:grid-cols-4 gap-3">
      <div class="bg-slate-900/60 border border-slate-800 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Active campaigns</div><div class="text-2xl font-extrabold text-white" x-text="d.active_campaigns ?? 0"></div></div>
      <div class="bg-slate-900/60 border border-slate-800 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Attack chains</div><div class="text-2xl font-extrabold text-amber-300" x-text="d.open_attack_chains ?? 0"></div></div>
      <div class="bg-slate-900/60 border border-slate-800 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">IOC hits</div><div class="text-2xl font-extrabold text-cyan-300" x-text="d.ioc_hits ?? 0"></div></div>
      <div class="bg-slate-900/60 border border-slate-800 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Attacker IPs (24h)</div><div class="text-2xl font-extrabold text-white" x-text="(d.top_attacker_ips||[]).length"></div></div>
    </div>
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-4 overflow-x-auto">
      <div class="text-xs uppercase tracking-widest text-slate-500 mb-3">ATT&CK heatmap (30d observed)</div>
      <div class="flex gap-2 min-w-max">
        <template x-for="(techs, tactic) in (d.attack_heatmap||{})" :key="tactic">
          <div class="w-40 shrink-0">
            <div class="text-[10px] font-bold uppercase text-slate-300 bg-slate-800 px-2 py-1 rounded-t" x-text="tactic"></div>
            <div class="space-y-1 mt-1">
              <template x-for="t in techs" :key="t.technique"><div class="px-2 py-1 rounded text-[10px] font-mono flex justify-between" :class="heatClass(t.count)"><span x-text="t.technique"></span><span x-text="t.count"></span></div></template>
            </div>
          </div>
        </template>
      </div>
    </div>
  </div>

  <!-- Compliance -->
  <div x-show="tab==='compliance'" class="grid grid-cols-2 md:grid-cols-3 gap-3">
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">MFA adoption</div><div class="text-2xl font-extrabold text-emerald-300" x-text="(d.mfa_adoption_pct ?? 0)+'%'"></div></div>
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Audit records</div><div class="text-2xl font-extrabold text-white" x-text="d.audit_records ?? 0"></div></div>
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Evidence items</div><div class="text-2xl font-extrabold text-white" x-text="d.evidence_items ?? 0"></div></div>
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Cases closed (30d)</div><div class="text-2xl font-extrabold text-cyan-300" x-text="d.cases_closed_30d ?? 0"></div></div>
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Active users</div><div class="text-2xl font-extrabold text-white" x-text="d.active_users ?? 0"></div></div>
    <div class="bg-emerald-500/10 border border-emerald-500/30 rounded-xl px-4 py-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Audit chain</div><div class="text-sm font-bold text-emerald-300 mt-2">HMAC signed ✓</div></div>
  </div>

  <!-- MSSP -->
  <div x-show="tab==='mssp'" class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
    <table class="w-full text-sm">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500"><tr><th class="text-left px-4 py-2.5">Client</th><th>Tier</th><th class="text-center">Open alerts</th><th class="text-center">Open cases</th><th class="text-center">Assets</th><th class="text-center">Risk</th></tr></thead>
      <tbody class="divide-y divide-slate-800">
        <template x-for="t in (d.tenants||[])" :key="t.id">
          <tr class="hover:bg-slate-800/30">
            <td class="px-4 py-2 font-semibold text-white" x-text="t.name"></td>
            <td class="text-[11px] text-slate-400" x-text="t.tier"></td>
            <td class="text-center" x-text="t.open_alerts"></td>
            <td class="text-center" x-text="t.open_cases"></td>
            <td class="text-center text-slate-400" x-text="t.assets"></td>
            <td class="text-center"><span class="px-2 py-0.5 rounded text-[10px] font-bold" :class="riskBg(t.risk)" x-text="t.risk"></span></td>
          </tr>
        </template>
        <tr x-show="(d.tenants||[]).length===0"><td colspan="6" class="text-center py-10 text-slate-500" x-text="d.error==='forbidden' ? 'MSSP dashboard is super-admin only.' : 'No tenants.'"></td></tr>
      </tbody>
    </table>
  </div>
</div>

<script>
function dashboards(isSuper) {
  return {
    isSuper, tab:'exec', d:{}, live:true, timer:null,
    tabs: [ {id:'exec',label:'Executive'},{id:'soc',label:'SOC'},{id:'threat',label:'Threat'},{id:'compliance',label:'Compliance'} ].concat(isSuper?[{id:'mssp',label:'MSSP'}]:[]),
    init(){ this.load(); this.toggleLive(); },
    setTab(t){ this.tab=t; this.d={}; this.load(); },
    async load(){ const r=await fetch('/api/v1/dashboard/variant?type='+this.tab,{credentials:'same-origin'}); if(r.ok) this.d=await r.json(); },
    toggleLive(){ clearInterval(this.timer); if(this.live) this.timer=setInterval(()=>this.load(), 1000); },
    riskColor(s){ s=Number(s); return s>=70?'text-rose-300':s>=40?'text-amber-300':'text-emerald-300'; },
    riskBg(s){ s=Number(s); return s>=70?'bg-rose-500/20 text-rose-300':s>=40?'bg-amber-500/20 text-amber-300':'bg-emerald-500/20 text-emerald-300'; },
    sev(s){ return ({CRITICAL:'bg-rose-500/20 text-rose-300',HIGH:'bg-amber-500/20 text-amber-300',MEDIUM:'bg-yellow-500/20 text-yellow-300',LOW:'bg-sky-500/20 text-sky-300'})[s]||'bg-slate-700 text-slate-300'; },
    heatClass(c){ c=Number(c); return c>=50?'bg-rose-500/30 text-rose-200':c>=10?'bg-amber-500/25 text-amber-200':'bg-slate-800 text-slate-300'; },
    barH(c, arr){ const max=Math.max(1,...(arr||[]).map(x=>Number(x.c))); return Math.max(3, Number(c)/max*100); },
    gradeColor(g){ return ({A:'border-emerald-500/50 text-emerald-300',B:'border-sky-500/50 text-sky-300',C:'border-amber-500/50 text-amber-300',D:'border-orange-500/50 text-orange-300',F:'border-rose-500/50 text-rose-300'})[g]||'border-slate-700 text-slate-400'; },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

<?php
use Spectranox\Core\Auth; Auth::requireAuth();
$pageTitle = 'Alert';
$id = $_GET['id'] ?? ($GLOBALS['request']->params['id'] ?? '');
ob_start();
?>
<div x-data="alertDetail('<?= htmlspecialchars($id, ENT_QUOTES) ?>')" x-init="load()" class="space-y-5">
  <div class="flex items-start justify-between" x-show="alert">
    <div class="space-y-1">
      <div class="flex items-center gap-3">
        <span :class="sevClass(alert.severity)" class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" x-text="alert.severity"></span>
        <span class="px-2 py-0.5 rounded text-[10px] font-bold uppercase bg-slate-700 text-slate-300" x-text="alert.status"></span>
        <span class="text-xs text-slate-500" x-text="alert.id"></span>
      </div>
      <h1 class="text-xl font-bold text-white" x-text="alert.title"></h1>
      <p class="text-sm text-slate-400" x-text="alert.description"></p>
    </div>
    <div class="flex gap-2">
      <button @click="aiSummarize()" class="px-3 py-1.5 text-xs rounded-lg bg-fuchsia-500/20 text-fuchsia-300 hover:bg-fuchsia-500/30 border border-fuchsia-500/30">AI summarize</button>
      <button @click="close()" class="px-3 py-1.5 text-xs rounded-lg bg-emerald-500/20 text-emerald-300 hover:bg-emerald-500/30 border border-emerald-500/30">Close as resolved</button>
      <button @click="markFp()" class="px-3 py-1.5 text-xs rounded-lg bg-slate-700 text-slate-300 hover:bg-slate-600">Mark FP</button>
    </div>
  </div>

  <div class="grid grid-cols-1 xl:grid-cols-3 gap-5">
    <div class="xl:col-span-2 space-y-5">
      <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-5">
        <div class="text-xs uppercase tracking-widest text-slate-500 mb-3">Entities</div>
        <div class="grid grid-cols-2 md:grid-cols-3 gap-3 text-sm">
          <template x-for="(vs, k) in entities" :key="k">
            <div>
              <div class="text-[10px] uppercase text-slate-500"><span x-text="k"></span><span x-show="k==='ips' && vs.length>1" class="ml-1 text-rose-300" x-text="'(' + vs.length + ' attackers)'"></span></div>
              <div class="space-y-1 mt-1">
                <template x-for="v in vs" :key="v">
                  <div class="flex items-center gap-2">
                    <a :href="`/hunt?q=` + encodeURIComponent(huntField(k) + ':' + v)" class="text-cyan-400 hover:text-cyan-300 font-mono text-xs truncate" x-text="v"></a>
                    <button x-show="k==='ips'" @click.prevent="blockIp(v)" title="Block this IP (IPv6 → /64)" class="shrink-0 text-[9px] px-1.5 py-0.5 rounded bg-rose-500/20 text-rose-300 hover:bg-rose-500/30 border border-rose-500/20">Block</button>
                  </div>
                </template>
              </div>
            </div>
          </template>
        </div>
      </div>

      <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-5" x-show="aiOut">
        <div class="text-xs uppercase tracking-widest text-fuchsia-400 mb-2">AI summary</div>
        <pre class="whitespace-pre-wrap text-sm text-slate-200" x-text="aiOut"></pre>
      </div>

      <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-5">
        <div class="text-xs uppercase tracking-widest text-slate-500 mb-3">Linked events</div>
        <div class="overflow-x-auto">
          <table class="w-full text-xs">
            <thead class="text-[10px] uppercase tracking-widest text-slate-500"><tr>
              <th class="text-left py-2">Time</th><th class="text-left">Cat</th><th class="text-left">Action</th><th class="text-left">Src</th><th class="text-left">Msg</th>
            </tr></thead>
            <tbody class="divide-y divide-slate-800">
              <template x-for="e in events" :key="e.id">
                <tr><td class="py-1.5 font-mono text-slate-400" x-text="e.occurred_at"></td><td x-text="e.category"></td><td x-text="e.action||''"></td><td class="font-mono" x-text="e.src_ip||''"></td><td x-text="e.message"></td></tr>
              </template>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <aside class="space-y-5">
      <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-5">
        <div class="text-xs uppercase tracking-widest text-slate-500 mb-3">Scoring</div>
        <div class="grid grid-cols-2 gap-3 text-sm">
          <div><div class="text-[10px] uppercase text-slate-500">Risk</div><div class="text-2xl font-bold text-amber-400" x-text="Math.round(alert.risk_score)"></div></div>
          <div><div class="text-[10px] uppercase text-slate-500">Confidence</div><div class="text-2xl font-bold text-cyan-400" x-text="alert.confidence + '%'"></div></div>
          <div><div class="text-[10px] uppercase text-slate-500">Hit count</div><div class="text-2xl font-bold text-white" x-text="alert.hit_count"></div></div>
          <div><div class="text-[10px] uppercase text-slate-500">First seen</div><div class="text-xs text-slate-300" x-text="alert.first_seen"></div></div>
        </div>
      </div>

      <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-5" x-show="alert.trigger_received_ts">
        <div class="text-xs uppercase tracking-widest text-slate-500 mb-3">Timing</div>
        <div class="space-y-1.5 text-sm">
          <div><span class="text-slate-500">Occurred:</span> <span class="text-slate-300" :title="utc(alert.trigger_occurred_ts)" x-text="fmtLocal(alert.trigger_occurred_ts)"></span></div>
          <div><span class="text-slate-500">Received:</span> <span class="text-slate-300" :title="utc(alert.trigger_received_ts)" x-text="fmtLocal(alert.trigger_received_ts)"></span></div>
          <div><span class="text-slate-500">Delay:</span> <span class="text-amber-300 font-semibold" x-text="delay(alert.trigger_occurred_ts, alert.trigger_received_ts)"></span></div>
        </div>
      </div>

      <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-5">
        <div class="text-xs uppercase tracking-widest text-slate-500 mb-3">ATT&amp;CK</div>
        <div class="text-sm"><span class="text-slate-500">Tactic:</span> <span class="text-fuchsia-300" x-text="alert.mitre_tactic || '—'"></span></div>
        <div class="text-sm"><span class="text-slate-500">Technique:</span> <span class="font-mono text-fuchsia-300" x-text="alert.mitre_technique || '—'"></span></div>
      </div>

      <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-5">
        <div class="text-xs uppercase tracking-widest text-slate-500 mb-3">Actions</div>
        <div class="space-y-2 text-sm">
          <button @click="openCase()" class="w-full text-left px-3 py-2 rounded bg-slate-800 hover:bg-slate-700">Open case from this alert</button>
          <button @click="blockIp()" class="w-full text-left px-3 py-2 rounded bg-rose-500/20 text-rose-300 hover:bg-rose-500/30 border border-rose-500/20">Block primary IP</button>
          <button @click="blockAll()" class="w-full text-left px-3 py-2 rounded bg-rose-500/30 text-rose-200 hover:bg-rose-500/40 border border-rose-500/30">Block ALL attacker IPs</button>
        </div>
      </div>
    </aside>
  </div>
</div>

<script>
function alertDetail(id) {
  return {
    id, alert: {}, events: [], entities: {}, aiOut: '',
    async load() {
      const r = await fetch('/api/v1/alerts/' + id, {credentials:'same-origin'});
      this.alert = await r.json();
      try { this.entities = typeof this.alert.entities === 'string' ? JSON.parse(this.alert.entities) : (this.alert.entities||{}); } catch { this.entities = {}; }
      const ids = (() => { try { return JSON.parse(this.alert.event_ids || '[]'); } catch { return []; }})();
      if (ids.length) {
        const q = ids.map(i => 'id:'+i).join(' OR ');
        // simple fetch: pull from hunt
        const hr = await fetch('/api/v1/hunt?q=' + encodeURIComponent(''), {credentials:'same-origin'});
        const j = await hr.json();
        this.events = (j.data||[]).filter(e => ids.includes(e.id)).slice(0,50);
      }
    },
    async aiSummarize() {
      this.aiOut = 'Thinking…';
      const r = await fetch('/api/v1/ai/summarize', {method:'POST', credentials:'same-origin', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, body: JSON.stringify({alert_id: id})});
      const j = await r.json();
      this.aiOut = j.text || j.error || 'No response.';
    },
    async close() {
      await fetch('/api/v1/alerts/' + id + '/close', {method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({reason:'analyst_resolved'})});
      this.load();
    },
    async markFp() {
      await fetch('/api/v1/alerts/' + id, {method:'PATCH', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({status:'false_positive'})});
      this.load();
    },
    async openCase() {
      const r = await fetch('/api/v1/cases', {method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({title:'Investigate: '+this.alert.title, severity: this.alert.severity, alert_ids:[id]})});
      const c = await r.json();
      if (c.id) window.location = '/cases/' + c.id;
    },
    async blockIp(ip) {
      ip = ip || (this.entities.ips||[])[0]; if (!ip) return alert('No IP on this alert.');
      if (!confirm('Block ' + ip + ' for this client (24h)?\n\nThe client sensor will return HTTP 403 to this IP (IPv6 blocked as its /64 network).')) return;
      const r = await fetch('/api/v1/blocklist/block', {method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({alert_id: id, ip})});
      const j = r.ok ? await r.json().catch(()=>({})) : {};
      if (r.ok && j.ok) alert('Blocked ' + ip + ' (active ~' + Math.round((j.expires_in_minutes||1440)/60) + 'h).'); else alert('Block failed: ' + (j.error || j.reason || r.status));
    },
    async blockAll() {
      if (!confirm('Block ALL attacker IPs on this alert for this client (24h)?\n\nEvery distinct source IP from the alert\'s linked events is blocked (IPv6 as /64). The client sensor will return HTTP 403 to each.')) return;
      const r = await fetch('/api/v1/blocklist/block-all', {method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({alert_id: id})});
      const j = r.ok ? await r.json().catch(()=>({})) : {};
      if (r.ok && j.ok) alert('Blocked ' + (j.count||0) + ' attacker network(s):\n' + (j.blocked||[]).join('\n') + ((j.skipped&&j.skipped.length)?('\n\nSkipped (invalid): '+j.skipped.join(', ')):'')); else alert('Block-all failed: ' + (j.error || j.reason || r.status));
    },
    huntField(k) { return {ips:'src_ip', users:'user_name', hosts:'host_name', hashes:'file_hash_sha256', domains:'http_url', urls:'http_url'}[k] || ''; },
    fmtLocal(ts) { if (!ts) return '—'; const d=new Date(ts*1000), p=n=>String(n).padStart(2,'0'), M=['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec']; return p(d.getDate())+' '+M[d.getMonth()]+' '+p(d.getHours())+':'+p(d.getMinutes())+':'+p(d.getSeconds()); },
    utc(ts) { if (!ts) return ''; const d=new Date(ts*1000), p=n=>String(n).padStart(2,'0'); return d.getUTCFullYear()+'-'+p(d.getUTCMonth()+1)+'-'+p(d.getUTCDate())+' '+p(d.getUTCHours())+':'+p(d.getUTCMinutes())+':'+p(d.getUTCSeconds())+' UTC'; },
    delay(o, r) { if (!o || !r) return '—'; let s=Math.max(0, Math.round(r-o)); if (s<60) return s+'s'; const m=Math.floor(s/60), ss=s%60; if (m<60) return m+'m '+ss+'s'; const h=Math.floor(m/60); return h+'h '+(m%60)+'m'; },
    sevClass(s) { return {CRITICAL:'bg-rose-500/20 text-rose-300 border border-rose-500/30',HIGH:'bg-amber-500/20 text-amber-300 border border-amber-500/30',MEDIUM:'bg-yellow-500/20 text-yellow-300 border border-yellow-500/30',LOW:'bg-sky-500/20 text-sky-300 border border-sky-500/30',INFO:'bg-slate-500/20 text-slate-300 border border-slate-500/30'}[s] || 'bg-slate-500/20 text-slate-300'; },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

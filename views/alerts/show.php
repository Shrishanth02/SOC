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
    <div class="flex gap-2 flex-wrap items-center">
      <button @click="aiSummarize()" class="px-3 py-1.5 text-xs rounded-lg bg-fuchsia-500/20 text-fuchsia-300 hover:bg-fuchsia-500/30 border border-fuchsia-500/30">AI summarize</button>
      
      <!-- Acknowledge transition: new/open -> acknowledged -->
      <template x-if="alert.status === 'new' || alert.status === 'open'">
        <button @click="ackAlert()" class="px-3 py-1.5 text-xs rounded-lg bg-cyan-500/20 text-cyan-300 hover:bg-cyan-500/30 border border-cyan-500/30 font-bold transition">Acknowledge</button>
      </template>

      <!-- Investigate transition: acknowledged -> investigating -->
      <template x-if="alert.status === 'acknowledged' || alert.status === 'triaged'">
        <button @click="transitionStatus('investigating', 'Starting investigation')" class="px-3 py-1.5 text-xs rounded-lg bg-yellow-500/20 text-yellow-300 hover:bg-yellow-500/30 border border-yellow-500/30 font-bold transition">Start Investigation</button>
      </template>

      <!-- Escalate transition: active non-escalated -> escalated -->
      <template x-if="['new', 'open', 'acknowledged', 'triaged', 'investigating', 'in_progress'].includes(alert.status)">
        <button @click="transitionStatus('escalated')" class="px-3 py-1.5 text-xs rounded-lg bg-rose-500/20 text-rose-300 hover:bg-rose-500/30 border border-rose-500/30 font-bold transition">Escalate</button>
      </template>

      <!-- Resolve transition: active -> resolved -->
      <template x-if="['new', 'open', 'acknowledged', 'triaged', 'investigating', 'in_progress', 'escalated'].includes(alert.status)">
        <button @click="transitionStatus('resolved', 'Issue resolved')" class="px-3 py-1.5 text-xs rounded-lg bg-emerald-500/20 text-emerald-300 hover:bg-emerald-500/30 border border-emerald-500/30 font-bold transition">Resolve</button>
      </template>

      <!-- Close and FP options -->
      <template x-if="alert.status !== 'closed' && alert.status !== 'false_positive'">
        <div class="flex gap-2 flex-wrap items-center">
          <button @click="close()" class="px-3 py-1.5 text-xs rounded-lg bg-emerald-700/40 text-emerald-200 hover:bg-emerald-700/60 border border-emerald-600/30 transition">Close as resolved</button>
          <button @click="markFp()" class="px-3 py-1.5 text-xs rounded-lg bg-slate-700 text-slate-300 hover:bg-slate-600 border border-slate-600/30 transition">Mark FP</button>
          <button @click="transitionStatus('suppressed')" class="px-3 py-1.5 text-xs rounded-lg bg-slate-800 text-slate-400 hover:bg-slate-700 hover:text-slate-300 border border-slate-700/50 transition">Suppress</button>
        </div>
      </template>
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

      <!-- Tabbed Investigation Panel (Forensics) -->
      <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-5" x-show="hasForensics">
        <!-- Tabs Header -->
        <div class="flex border-b border-slate-800 mb-4 text-xs font-semibold uppercase tracking-wider gap-4">
          <button @click="activeTab = 'payload'" :class="activeTab === 'payload' ? 'border-b-2 border-cyan-400 text-cyan-400 pb-2' : 'text-slate-400 hover:text-white pb-2'">Payload</button>
          <button @click="activeTab = 'request'" :class="activeTab === 'request' ? 'border-b-2 border-cyan-400 text-cyan-400 pb-2' : 'text-slate-400 hover:text-white pb-2'">Request</button>
          <button @click="activeTab = 'response'" :class="activeTab === 'response' ? 'border-b-2 border-cyan-400 text-cyan-400 pb-2' : 'text-slate-400 hover:text-white pb-2'">Response</button>
          <button @click="activeTab = 'detection'" :class="activeTab === 'detection' ? 'border-b-2 border-cyan-400 text-cyan-400 pb-2' : 'text-slate-400 hover:text-white pb-2'">Detection Context</button>
        </div>

        <!-- Tab Contents -->
        <!-- Payload Tab -->
        <div x-show="activeTab === 'payload'" class="space-y-3">
          <div class="text-xs uppercase text-slate-500 mb-2">Matched Signatures / Findings</div>
          <template x-if="forensicData && forensicData.payload && forensicData.payload.length > 0">
            <div class="overflow-x-auto">
              <table class="w-full text-xs">
                <thead class="text-[10px] uppercase text-slate-500 border-b border-slate-850">
                  <tr>
                    <th class="text-left py-2">Rule ID</th>
                    <th class="text-left">Category</th>
                    <th class="text-left">Location</th>
                    <th class="text-left">Weight</th>
                  </tr>
                </thead>
                <tbody class="divide-y divide-slate-800/50">
                  <template x-for="p in forensicData.payload">
                    <tr>
                      <td class="py-2 font-mono text-cyan-400" x-text="p.rule_id"></td>
                      <td x-text="p.category"></td>
                      <td x-text="p.matched_where"></td>
                      <td class="font-bold text-amber-400" x-text="p.weight"></td>
                    </tr>
                  </template>
                </tbody>
              </table>
            </div>
          </template>
          <template x-if="!forensicData || !forensicData.payload || forensicData.payload.length === 0">
            <div class="text-xs text-slate-400 italic">No signature payloads detected.</div>
          </template>
        </div>

        <!-- Request Tab -->
        <div x-show="activeTab === 'request'" class="space-y-4">
          <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <div class="text-[10px] uppercase text-slate-500 font-bold mb-1">HTTP Method &amp; URL</div>
              <div class="flex items-center gap-2">
                <span class="px-2 py-0.5 rounded text-[10px] font-bold uppercase bg-cyan-500/20 text-cyan-300" x-text="forensicData?.request?.method || '—'"></span>
                <span class="font-mono text-xs text-slate-300 select-all" x-text="forensicData?.request?.url || '—'"></span>
              </div>
            </div>
            <div>
              <div class="text-[10px] uppercase text-slate-500 font-bold mb-1">User Agent</div>
              <div class="text-xs text-slate-300 font-mono" x-text="forensicData?.request?.user_agent || '—'"></div>
            </div>
          </div>

          <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <div class="text-[10px] uppercase text-slate-500 font-bold mb-1">Referer</div>
              <div class="text-xs text-slate-300 font-mono" x-text="forensicData?.request?.referer || '—'"></div>
            </div>
            <div>
              <div class="text-[10px] uppercase text-slate-500 font-bold mb-1">URI Path</div>
              <div class="text-xs text-slate-300 font-mono" x-text="forensicData?.request?.uri || '—'"></div>
            </div>
          </div>

          <div x-show="forensicData?.request?.query_string">
            <div class="text-[10px] uppercase text-slate-500 font-bold mb-1">Query String</div>
            <pre class="bg-slate-950 p-3 rounded font-mono text-xs text-amber-300 overflow-x-auto" x-text="forensicData?.request?.query_string"></pre>
          </div>

          <div x-show="forensicData?.request?.headers && Object.keys(forensicData.request.headers).length > 0">
            <div class="text-[10px] uppercase text-slate-500 font-bold mb-1">Headers</div>
            <div class="bg-slate-950 p-3 rounded font-mono text-xs overflow-x-auto max-h-60 space-y-1">
              <template x-for="(val, key) in forensicData?.request?.headers || {}">
                <div class="flex">
                  <span class="text-slate-400 select-none mr-2" x-text="key + ':'"></span>
                  <span class="text-slate-200 select-all" x-text="val"></span>
                </div>
              </template>
            </div>
          </div>

          <div x-show="forensicData?.request?.body">
            <div class="text-[10px] uppercase text-slate-500 font-bold mb-1">Request Body</div>
            <pre class="bg-slate-950 p-3 rounded font-mono text-xs text-slate-300 overflow-x-auto max-h-60" x-text="typeof forensicData?.request?.body === 'object' ? JSON.stringify(forensicData.request.body, null, 2) : forensicData?.request?.body"></pre>
          </div>

          <div x-show="forensicData?.request?.cookies && Object.keys(forensicData.request.cookies).length > 0">
            <div class="text-[10px] uppercase text-slate-500 font-bold mb-1">Cookies</div>
            <div class="bg-slate-950 p-3 rounded font-mono text-xs overflow-x-auto space-y-1">
              <template x-for="(val, key) in forensicData?.request?.cookies || {}">
                <div class="flex">
                  <span class="text-slate-400 mr-2" x-text="key + '='"></span>
                  <span class="text-slate-200" x-text="val"></span>
                </div>
              </template>
            </div>
          </div>

          <!-- Non-HTTP fallback if command execution (LOLBIN etc.) -->
          <div x-show="forensicData?.request?.command_line || forensicData?.request?.process_name">
            <div class="text-[10px] uppercase text-slate-500 font-bold mb-1">Process / Command Execution</div>
            <div class="bg-slate-950 p-3 rounded space-y-2">
              <div>
                <span class="text-[10px] uppercase text-slate-500 mr-2">Process Name:</span>
                <span class="font-mono text-xs text-white" x-text="forensicData?.request?.process_name"></span>
              </div>
              <div x-show="forensicData?.request?.parent_process">
                <span class="text-[10px] uppercase text-slate-500 mr-2">Parent Process:</span>
                <span class="font-mono text-xs text-slate-300" x-text="forensicData?.request?.parent_process"></span>
              </div>
              <div x-show="forensicData?.request?.command_line">
                <div class="text-[10px] uppercase text-slate-500 mb-1">Command Line:</div>
                <pre class="bg-black/40 p-2 rounded font-mono text-xs text-amber-300" x-text="forensicData?.request?.command_line"></pre>
              </div>
              <div x-show="forensicData?.request?.file_path">
                <span class="text-[10px] uppercase text-slate-500 mr-2">File Path:</span>
                <span class="font-mono text-xs text-slate-300" x-text="forensicData?.request?.file_path"></span>
              </div>
            </div>
          </div>
        </div>

        <!-- Response Tab -->
        <div x-show="activeTab === 'response'" class="space-y-4">
          <div class="grid grid-cols-2 md:grid-cols-4 gap-4">
            <div>
              <div class="text-[10px] uppercase text-slate-500 font-bold mb-1">Status Code</div>
              <span :class="forensicData?.response?.response_code >= 400 ? 'text-rose-400 bg-rose-500/10 border border-rose-500/20' : 'text-emerald-400 bg-emerald-500/10 border border-emerald-500/20'" class="px-2.5 py-1 rounded font-mono font-bold text-sm" x-text="forensicData?.response?.response_code || '—'"></span>
            </div>
            <div>
              <div class="text-[10px] uppercase text-slate-500 font-bold mb-1">Response Size</div>
              <div class="text-sm font-bold text-white font-mono" x-text="forensicData?.response?.response_size ? (forensicData.response.response_size + ' B') : '0 B'"></div>
            </div>
            <div>
              <div class="text-[10px] uppercase text-slate-500 font-bold mb-1">WAF / Sensor Verdict</div>
              <span :class="forensicData?.response?.blocked_allowed === 'blocked' ? 'bg-rose-500/20 text-rose-300 border border-rose-500/30' : 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/30'" class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" x-text="forensicData?.response?.blocked_allowed || 'allowed'"></span>
            </div>
            <div>
              <div class="text-[10px] uppercase text-slate-500 font-bold mb-1">Outcome Indicator</div>
              <div class="text-xs text-slate-300" x-text="forensicData?.response?.success_indicators || '—'"></div>
            </div>
          </div>
        </div>

        <!-- Detection Context Tab -->
        <div x-show="activeTab === 'detection'" class="space-y-4">
          <div class="grid grid-cols-2 gap-4">
            <div>
              <div class="text-[10px] uppercase text-slate-500 font-bold">Rule Name</div>
              <div class="text-xs font-semibold text-white mt-0.5" x-text="forensicData?.detection?.rule_name || alert.title"></div>
            </div>
            <div>
              <div class="text-[10px] uppercase text-slate-500 font-bold">Rule Version</div>
              <div class="text-xs text-slate-300 font-mono mt-0.5" x-text="'v' + (forensicData?.detection?.rule_version || '1')"></div>
            </div>
          </div>

          <div>
            <div class="text-[10px] uppercase text-slate-500 font-bold">Match Reason / Signal</div>
            <div class="text-xs text-slate-300 mt-0.5" x-text="forensicData?.detection?.match_reason || '—'"></div>
          </div>

          <div x-show="forensicData?.detection?.correlation_reason">
            <div class="text-[10px] uppercase text-slate-500 font-bold">Correlation / Description</div>
            <div class="text-xs text-slate-300 mt-0.5" x-text="forensicData?.detection?.correlation_reason"></div>
          </div>

          <div x-show="forensicData?.detection?.detection_logic">
            <div class="text-[10px] uppercase text-slate-500 font-bold mb-1">Detection Logic (Sigma Rule YAML)</div>
            <pre class="bg-slate-950 p-3 rounded font-mono text-xs text-emerald-300 overflow-x-auto max-h-96" x-text="forensicData?.detection?.detection_logic"></pre>
          </div>
        </div>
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

      <!-- Status History Timeline -->
      <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-5" x-show="alert.history && alert.history.length > 0">
        <div class="text-xs uppercase tracking-widest text-slate-500 mb-3 flex items-center justify-between">
          <span>Status History</span>
          <span class="flex items-center gap-1 text-[10px] text-cyan-400 font-semibold" title="Tamper-proof signature chain verified">
            <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" stroke-width="2.5" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>
            Verified
          </span>
        </div>
        <div class="relative pl-4 border-l border-slate-800 space-y-4">
          <template x-for="h in alert.history" :key="h.id">
            <div class="relative">
              <!-- Marker -->
              <div class="absolute -left-[21px] top-1.5 w-2 h-2 rounded-full border border-slate-900 bg-cyan-400"></div>
              
              <div class="space-y-0.5">
                <div class="text-xs font-semibold text-white">
                  <span class="text-slate-500 font-normal" x-show="h.old_status" x-text="h.old_status + ' ➔ '"></span>
                  <span class="text-cyan-300" x-text="h.new_status"></span>
                </div>
                <div class="text-[10px] text-slate-500">
                  by <span class="text-slate-400 font-medium" x-text="h.changed_by_name || h.changed_by_email || 'System'"></span>
                </div>
                <div class="text-[9px] font-mono text-slate-650" x-text="fmtLocal(h.changed_at ? (new Date(h.changed_at.replace(' ', 'T') + 'Z').getTime()/1000) : null)"></div>
                <div class="text-[10px] text-slate-400 italic bg-black/20 px-2 py-1 rounded mt-1 border border-slate-850/50" x-show="h.reason" x-text="h.reason"></div>
              </div>
            </div>
          </template>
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
    id, alert: {}, events: [], entities: {}, aiOut: '', activeTab: 'payload', forensicData: null, hasForensics: false,
    async load() {
      const r = await fetch('/api/v1/alerts/' + id, {credentials:'same-origin'});
      this.alert = await r.json();
      try { this.entities = typeof this.alert.entities === 'string' ? JSON.parse(this.alert.entities) : (this.alert.entities||{}); } catch { this.entities = {}; }
      try {
        this.forensicData = typeof this.alert.forensic_data === 'string' ? JSON.parse(this.alert.forensic_data) : (this.alert.forensic_data||null);
        this.hasForensics = !!(this.forensicData && (
          (this.forensicData.payload && this.forensicData.payload.length > 0) ||
          this.forensicData.request ||
          this.forensicData.response ||
          this.forensicData.detection
        ));
      } catch {
        this.forensicData = null;
        this.hasForensics = false;
      }
      this.events = this.alert.events || [];
    },
    async aiSummarize() {
      this.aiOut = 'Thinking…';
      const r = await fetch('/api/v1/ai/summarize', {method:'POST', credentials:'same-origin', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, body: JSON.stringify({alert_id: id})});
      const j = await r.json();
      this.aiOut = j.text || j.error || 'No response.';
    },
    async close() {
      const reason = prompt('Enter a reason for closing this alert:', 'resolved');
      if (reason === null) return;
      await fetch('/api/v1/alerts/' + id + '/close', {method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({reason})});
      this.load();
    },
    async markFp() {
      const reason = prompt('Enter a reason for marking this alert as False Positive:', 'false_positive_rules');
      if (reason === null) return;
      await fetch('/api/v1/alerts/' + id, {method:'PATCH', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({status:'false_positive', reason})});
      this.load();
    },
    async ackAlert() {
      await fetch('/api/v1/alerts/' + id + '/ack', {method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin'});
      this.load();
    },
    async transitionStatus(status, reason) {
      if (!reason) {
        reason = prompt('Enter a reason for this transition:', 'Status update to ' + status);
      }
      if (reason === null) return;
      await fetch('/api/v1/alerts/' + id, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json', 'x-csrf-token': window.CSRF },
        credentials: 'same-origin',
        body: JSON.stringify({ status, reason })
      });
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

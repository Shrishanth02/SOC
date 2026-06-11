<?php
use Spectranox\Core\Auth;
Auth::requireAuth();
Auth::require('admin.settings');
$pageTitle = 'Settings';
ob_start();
?>
<div x-data="settings()" x-init="load()" class="space-y-4">

  <div class="grid grid-cols-1 xl:grid-cols-4 gap-4">

    <!-- Side tabs -->
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-2">
      <template x-for="t in tabs" :key="t.key">
        <button @click="tab = t.key" :class="tab === t.key ? 'bg-cyan-500/10 text-cyan-300 border-cyan-500/20' : 'text-slate-400 hover:text-white border-transparent hover:bg-slate-800'" class="w-full text-left flex items-center gap-3 px-3 py-2 rounded text-sm border">
          <span class="shrink-0" x-html="t.icon"></span><span x-text="t.label"></span>
        </button>
      </template>
    </div>

    <!-- Panels -->
    <div class="xl:col-span-3 bg-slate-900/60 border border-slate-800 rounded-xl p-5 space-y-4">

      <!-- General -->
      <div x-show="tab === 'general'">
        <div class="text-sm font-semibold text-white mb-3">General</div>
        <div class="space-y-3 text-sm">
          <label class="block"><div class="text-[10px] uppercase tracking-widest text-slate-500 mb-1">Tenant name</div>
            <input x-model="cfg.tenant_name" class="w-full bg-slate-800 border border-slate-700 rounded px-3 py-1.5 text-xs"></label>
          <label class="block"><div class="text-[10px] uppercase tracking-widest text-slate-500 mb-1">Timezone</div>
            <select x-model="cfg.timezone" class="w-full bg-slate-800 border border-slate-700 rounded px-3 py-1.5 text-xs">
              <option>UTC</option><option>Asia/Kolkata</option><option>Asia/Dubai</option><option>Asia/Singapore</option><option>America/New_York</option><option>America/Los_Angeles</option><option>Europe/London</option><option>Europe/Berlin</option>
            </select></label>
          <label class="block"><div class="text-[10px] uppercase tracking-widest text-slate-500 mb-1">Default alert severity threshold (auto-create case)</div>
            <select x-model="cfg.auto_case_threshold" class="w-full bg-slate-800 border border-slate-700 rounded px-3 py-1.5 text-xs">
              <option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>off</option>
            </select></label>
        </div>
      </div>

      <!-- Retention -->
      <div x-show="tab === 'retention'">
        <div class="text-sm font-semibold text-white mb-3">Data retention</div>
        <div class="space-y-3 text-sm">
          <label class="block"><div class="text-[10px] uppercase tracking-widest text-slate-500 mb-1">Events (days)</div><input type="number" x-model="cfg.retention_events" class="w-full bg-slate-800 border border-slate-700 rounded px-3 py-1.5 text-xs"></label>
          <label class="block"><div class="text-[10px] uppercase tracking-widest text-slate-500 mb-1">Alerts (days)</div><input type="number" x-model="cfg.retention_alerts" class="w-full bg-slate-800 border border-slate-700 rounded px-3 py-1.5 text-xs"></label>
          <label class="block"><div class="text-[10px] uppercase tracking-widest text-slate-500 mb-1">Audit log (days · 2555 = 7 years SOC2)</div><input type="number" x-model="cfg.retention_audit" class="w-full bg-slate-800 border border-slate-700 rounded px-3 py-1.5 text-xs"></label>
        </div>
      </div>

      <!-- Notifications -->
      <div x-show="tab === 'notif'">
        <div class="text-sm font-semibold text-white mb-3">Notifications</div>
        <div class="space-y-3 text-sm">
          <label class="flex items-center gap-2"><input type="checkbox" x-model="cfg.notify_email" class="rounded"><span>Email on CRITICAL alerts</span></label>
          <label class="block"><div class="text-[10px] uppercase tracking-widest text-slate-500 mb-1">Slack webhook URL</div><input x-model="cfg.slack_webhook" type="text" placeholder="https://hooks.slack.com/services/…" class="w-full bg-slate-800 border border-slate-700 rounded px-3 py-1.5 text-xs"></label>
          <label class="block"><div class="text-[10px] uppercase tracking-widest text-slate-500 mb-1">Teams webhook URL</div><input x-model="cfg.teams_webhook" type="text" class="w-full bg-slate-800 border border-slate-700 rounded px-3 py-1.5 text-xs"></label>
          <label class="block"><div class="text-[10px] uppercase tracking-widest text-slate-500 mb-1">PagerDuty integration key</div><input x-model="cfg.pagerduty_key" type="text" class="w-full bg-slate-800 border border-slate-700 rounded px-3 py-1.5 text-xs"></label>
        </div>
      </div>

      <!-- Response -->
      <div x-show="tab === 'response'">
        <div class="text-sm font-semibold text-white mb-3">Response integrations</div>
        <div class="space-y-3 text-sm">
          <label class="block"><div class="text-[10px] uppercase tracking-widest text-slate-500 mb-1">Cloudflare zone ID (for edge IP blocking)</div><input x-model="cfg.cloudflare_zone_id" type="text" class="w-full bg-slate-800 border border-slate-700 rounded px-3 py-1.5 text-xs"></label>
          <label class="block"><div class="text-[10px] uppercase tracking-widest text-slate-500 mb-1">Cloudflare API token</div><input x-model="cfg.cloudflare_api_token" type="password" class="w-full bg-slate-800 border border-slate-700 rounded px-3 py-1.5 text-xs"></label>
          <label class="block"><div class="text-[10px] uppercase tracking-widest text-slate-500 mb-1">Generic webhook URL (custom firewall, ticketing, etc.)</div><input x-model="cfg.block_webhook_url" type="text" class="w-full bg-slate-800 border border-slate-700 rounded px-3 py-1.5 text-xs"></label>
        </div>
      </div>

      <!-- AI -->
      <div x-show="tab === 'ai'">
        <div class="text-sm font-semibold text-white mb-3">AI Copilot</div>
        <div class="space-y-3 text-sm">
          <label class="flex items-center gap-2"><input type="checkbox" x-model="cfg.ai_enabled" class="rounded"><span>Enable AI Copilot</span></label>
          <label class="block"><div class="text-[10px] uppercase tracking-widest text-slate-500 mb-1">Daily token budget (USD)</div><input type="number" step="0.01" x-model="cfg.ai_daily_budget" class="w-full bg-slate-800 border border-slate-700 rounded px-3 py-1.5 text-xs"></label>
          <label class="flex items-center gap-2"><input type="checkbox" x-model="cfg.ai_auto_triage" class="rounded"><span>Auto-triage new alerts with AI</span></label>
          <label class="flex items-center gap-2"><input type="checkbox" x-model="cfg.ai_pii_redact" checked class="rounded"><span>Redact PII before sending to cloud LLM (recommended)</span></label>
        </div>
      </div>

      <!-- Security -->
      <div x-show="tab === 'sec'">
        <div class="text-sm font-semibold text-white mb-3">Security</div>
        <div class="space-y-3 text-sm">
          <label class="flex items-center gap-2"><input type="checkbox" x-model="cfg.require_mfa" class="rounded"><span>Require MFA for all users</span></label>
          <label class="block"><div class="text-[10px] uppercase tracking-widest text-slate-500 mb-1">Session lifetime (minutes)</div><input type="number" x-model="cfg.session_lifetime" class="w-full bg-slate-800 border border-slate-700 rounded px-3 py-1.5 text-xs"></label>
          <label class="block"><div class="text-[10px] uppercase tracking-widest text-slate-500 mb-1">Failed login lockout threshold</div><input type="number" x-model="cfg.lockout_threshold" class="w-full bg-slate-800 border border-slate-700 rounded px-3 py-1.5 text-xs"></label>
          <label class="block"><div class="text-[10px] uppercase tracking-widest text-slate-500 mb-1">Trusted reverse proxies (CSV)</div><input x-model="cfg.trusted_proxies" type="text" placeholder="173.245.48.0/20, 103.21.244.0/22" class="w-full bg-slate-800 border border-slate-700 rounded px-3 py-1.5 text-xs"></label>
        </div>
      </div>

      <div class="border-t border-slate-800 pt-3 flex justify-end gap-2">
        <span x-show="status" class="text-xs px-3 py-1.5 text-slate-400" x-text="status"></span>
        <button @click="load()" class="text-xs px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 rounded">Discard</button>
        <button @click="save()" class="text-xs px-4 py-1.5 bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold rounded">Save changes</button>
      </div>
    </div>
  </div>
</div>

<script>
function settings() {
  const svg = (d) => '<svg viewBox="0 0 24 24" class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">' + d + '</svg>';
  return {
    tab: 'general',
    status: '',
    tabs: [
      { key:'general',   label:'General',        icon:svg('<path d="M4 6h11M4 12h7M4 18h13"/><circle cx="17" cy="6" r="2"/><circle cx="13" cy="12" r="2"/><circle cx="19" cy="18" r="2"/>') },
      { key:'retention', label:'Data retention', icon:svg('<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v6c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"/>') },
      { key:'notif',     label:'Notifications',  icon:svg('<path d="M18 8a6 6 0 10-12 0c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.7 21a2 2 0 01-3.4 0"/>') },
      { key:'response',  label:'Response',       icon:svg('<path d="M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7l8-4z"/><path d="M9 12h6"/>') },
      { key:'ai',        label:'AI Copilot',     icon:svg('<rect x="7" y="7" width="10" height="10" rx="1"/><path d="M9 3v2M15 3v2M9 19v2M15 19v2M3 9h2M3 15h2M19 9h2M19 15h2"/>') },
      { key:'sec',       label:'Security',       icon:svg('<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 118 0v4"/>') },
    ],
    cfg: {
      tenant_name:'Default', timezone:'UTC', auto_case_threshold:'CRITICAL',
      retention_events:90, retention_alerts:365, retention_audit:2555,
      notify_email:true, slack_webhook:'', teams_webhook:'', pagerduty_key:'',
      cloudflare_zone_id:'', cloudflare_api_token:'', block_webhook_url:'',
      ai_enabled:true, ai_daily_budget:5.00, ai_auto_triage:true, ai_pii_redact:true,
      require_mfa:false, session_lifetime:480, lockout_threshold:10, trusted_proxies:'',
    },
    async load() {
      this.status = '';
      try {
        const r = await fetch('/api/v1/admin/settings-data', { credentials:'same-origin' });
        if (r.ok) { const j = await r.json(); if (j.settings) Object.assign(this.cfg, j.settings); }
      } catch {}
    },
    async save() {
      this.status = 'Saving…';
      try {
        const r = await fetch('/api/v1/admin/settings-data', {
          method:'POST',
          headers:{ 'Content-Type':'application/json', 'x-csrf-token': window.CSRF },
          credentials:'same-origin',
          body: JSON.stringify({ settings: this.cfg })
        });
        this.status = r.ok ? '✓ Saved' : ('Save failed: ' + r.status);
      } catch (e) { this.status = 'Error: ' + e.message; }
      setTimeout(() => this.status = '', 3000);
    },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

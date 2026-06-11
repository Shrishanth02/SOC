<?php
use Spectranox\Core\Auth;
Auth::requireAuth();
Auth::require('admin.api_keys');
$pageTitle = 'API Keys';
ob_start();
?>
<div x-data="apiKeysAdmin()" x-init="load()" class="space-y-4">

  <div x-show="newKey" x-cloak class="bg-emerald-500/10 border border-emerald-500/30 rounded-xl p-4">
    <div class="text-sm font-semibold text-emerald-300 mb-1">API key created</div>
    <div class="text-[11px] text-slate-400 mb-2">Reveal it again later from the list. Anyone with this key can ingest events into your SOC.</div>
    <div class="flex gap-2 items-center">
      <code class="flex-1 bg-slate-950 border border-slate-700 rounded px-3 py-2 text-xs font-mono break-all text-emerald-300" x-text="newKey"></code>
      <button @click="navigator.clipboard.writeText(newKey); flash('Copied')" class="text-xs px-3 py-2 bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-300 border border-emerald-500/30 rounded font-bold">Copy</button>
      <button @click="newKey = null" class="text-xs px-3 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 rounded">Dismiss</button>
    </div>
  </div>

  <div class="flex items-center gap-2 bg-slate-900/60 border border-slate-800 rounded-xl p-3">
    <div class="text-sm font-semibold text-white">API Keys</div>
    <span class="text-[10px] text-slate-500">— sensor / client integration keys<span x-show="scope==='all'"> · across all clients</span></span>
    <div class="flex-1"></div>
    <select x-show="tenants.length > 0" x-model="filterTenant" @change="load()" class="bg-slate-800 border border-cyan-700/50 rounded px-2 py-1.5 text-xs text-cyan-200">
      <option value="">All clients</option>
      <template x-for="t in tenants" :key="t.id"><option :value="t.id" x-text="t.name"></option></template>
    </select>
    <button @click="createKey()" class="text-xs px-3 py-1.5 bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 border border-cyan-500/30 rounded font-bold">+ New API key</button>
  </div>

  <div class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
    <table class="w-full text-sm">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500"><tr>
        <th class="text-left px-4 py-2.5">Name</th>
        <th class="text-left" x-show="scope==='all'">Client</th>
        <th>Key</th><th>Permissions</th><th class="text-center">Status</th><th>Created</th><th>Last used</th>
        <th class="text-right pr-4">Actions</th>
      </tr></thead>
      <tbody class="divide-y divide-slate-800">
        <template x-for="k in items" :key="k.id">
          <tr class="hover:bg-slate-800/30">
            <td class="px-4 py-2.5">
              <div class="font-semibold text-white" x-text="k.name || '(unnamed)'"></div>
              <div class="text-[10px] text-slate-500 font-mono" x-text="'id ' + (k.id||'').substring(0,12) + '…'"></div>
            </td>
            <td x-show="scope==='all'"><span class="px-2 py-0.5 rounded text-[10px] font-bold bg-cyan-500/15 text-cyan-300 border border-cyan-500/25" x-text="k.client || '—'"></span></td>
            <td class="font-mono text-[11px]">
              <template x-if="revealed[k.id]"><span class="text-emerald-300 break-all" x-text="revealed[k.id]"></span></template>
              <template x-if="!revealed[k.id]"><span class="text-slate-500" x-text="k.prefix + '.•••••••••••'"></span></template>
            </td>
            <td><div class="flex gap-1 flex-wrap"><template x-for="s in (parseScopes(k.scopes))" :key="s"><span class="text-[9px] px-1.5 py-0.5 bg-slate-800 text-slate-400 rounded" x-text="s"></span></template></div></td>
            <td class="text-center">
              <button @click="toggle(k)" class="inline-flex items-center gap-1.5">
                <span :class="!k.revoked_at ? 'bg-emerald-500' : 'bg-slate-600'" class="relative w-8 h-4 rounded-full transition"><span :class="!k.revoked_at ? 'translate-x-4' : 'translate-x-0.5'" class="absolute top-0.5 w-3 h-3 bg-white rounded-full transition transform"></span></span>
                <span :class="!k.revoked_at ? 'text-emerald-300' : 'text-slate-400'" class="text-[10px] font-bold uppercase" x-text="!k.revoked_at ? 'enabled' : 'disabled'"></span>
              </button>
            </td>
            <td class="text-[11px] font-mono text-slate-500" x-text="(k.created_at||'').substring(0,10)"></td>
            <td class="text-[11px] font-mono text-slate-500" x-text="k.last_used_at ? k.last_used_at.substring(0,16) : 'never'"></td>
            <td class="text-right pr-4 space-x-1 whitespace-nowrap">
              <button @click="revealed[k.id] ? hide(k) : reveal(k)" :title="revealed[k.id] ? 'Hide key' : 'Reveal full key'" class="text-[10px] px-2 py-1 bg-slate-700 hover:bg-slate-600 text-slate-200 border border-slate-600 rounded"><span x-text="revealed[k.id] ? 'Hide' : 'Reveal'"></span></button>
              <button @click="copyKey(k)" x-show="revealed[k.id]" class="text-[10px] px-2 py-1 bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 border border-cyan-500/30 rounded font-bold">Copy</button>
              <button @click="del(k)" class="text-[10px] px-2 py-1 bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 border border-rose-500/30 rounded">Delete</button>
            </td>
          </tr>
        </template>
        <tr x-show="items.length === 0">
          <td colspan="8" class="text-center py-12 text-slate-500">
            <svg viewBox="0 0 24 24" class="w-10 h-10 mx-auto mb-2 text-slate-600" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M15 7a4 4 0 11-7.999.001A4 4 0 0115 7z"/><path d="M11 11l-7 7v4h4l1-1v-2h2v-2h2l3-3"/></svg>
            No API keys yet. <button @click="createKey()" class="text-cyan-400 hover:underline text-xs">Create one →</button>
          </td>
        </tr>
      </tbody>
    </table>
  </div>

  <div x-show="toast" x-transition class="fixed bottom-4 right-4 bg-slate-800 border border-slate-700 text-slate-200 px-4 py-2 rounded shadow text-xs" x-text="toast"></div>
</div>

<script>
function apiKeysAdmin() {
  return {
    items: [], revealed: {}, newKey: null, toast: '', tenants: [], scope: 'tenant', filterTenant: '',
    async load() {
      try {
        const r = await fetch('/api/v1/admin/api-keys?tenant=' + encodeURIComponent(this.filterTenant), { credentials:'same-origin' });
        const j = r.ok ? await r.json() : { data: [] };
        this.items = j.data || [];
        this.scope = j.scope || 'tenant';
        if (j.tenants) this.tenants = j.tenants;
      } catch { this.items = []; }
    },
    parseScopes(s) { if (!s) return ['ingest']; if (Array.isArray(s)) return s; try { const v=JSON.parse(s); return Array.isArray(v)?v:[String(v)]; } catch { return [String(s)]; } },
    async createKey() {
      const name = prompt('Key name (e.g. "client-acme-prod"):'); if (!name) return;
      const body = { name, scopes:['events:write','agent:report'] };
      if (this.filterTenant) body.tenant_id = this.filterTenant;  // create under the selected client
      const r = await fetch('/api/v1/admin/api-keys', { method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify(body) });
      if (r.ok) { const j=await r.json(); this.newKey = j.key || j.api_key; this.load(); } else alert('Failed: ' + r.status);
    },
    async reveal(k) {
      const r = await fetch('/api/v1/admin.php?action=reveal_api_key&id=' + encodeURIComponent(k.id), { credentials:'same-origin' });
      if (r.ok) { const j=await r.json(); this.revealed = { ...this.revealed, [k.id]: j.key }; this.flash('Revealed'); }
      else if (r.status === 410) { const j=await r.json(); alert(j.reason || 'Key cannot be revealed.'); }
      else alert('Reveal failed: ' + r.status);
    },
    hide(k) { const c={...this.revealed}; delete c[k.id]; this.revealed=c; },
    copyKey(k) { const v=this.revealed[k.id]; if (v) { navigator.clipboard.writeText(v); this.flash('Copied'); } },
    async toggle(k) {
      const r = await fetch('/api/v1/admin.php?action=toggle_api_key&id=' + encodeURIComponent(k.id), { method:'POST', headers:{'x-csrf-token':window.CSRF}, credentials:'same-origin' });
      if (r.ok) { const j=await r.json(); this.flash(j.enabled ? 'Enabled' : 'Disabled'); this.load(); } else alert('Toggle failed: ' + r.status);
    },
    async del(k) {
      if (!confirm('Permanently delete this API key? Clients using it will stop working.')) return;
      const r = await fetch('/api/v1/admin.php?action=delete_api_key&id=' + encodeURIComponent(k.id), { method:'POST', headers:{'x-csrf-token':window.CSRF}, credentials:'same-origin' });
      const j = r.ok ? await r.json().catch(()=>({})) : {};
      if (r.ok && (j.deleted ?? 0) > 0) { this.flash('Deleted'); this.load(); } else alert('Delete failed.');
    },
    flash(msg) { this.toast = msg; clearTimeout(this._t); this._t = setTimeout(() => this.toast = '', 2000); },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

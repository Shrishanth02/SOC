<?php
use Spectranox\Core\Auth; Auth::requireAuth(); Auth::require('admin.users');
$pageTitle = 'Users';
ob_start();
?>
<div x-data="users()" x-init="load()" class="space-y-4">
  <div class="flex justify-between items-center">
    <div class="text-sm text-slate-400">Tenant users with roles and MFA status.</div>
    <button @click="create()" class="bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold px-3 py-1.5 rounded text-xs">+ Create user</button>
  </div>
  <div class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
    <table class="w-full text-sm">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500"><tr>
        <th class="text-left px-4 py-3">Email</th><th class="text-left">Username</th><th class="text-left">Role</th><th class="text-left">MFA</th><th class="text-left">Status</th><th class="text-right">Last login</th>
      </tr></thead>
      <tbody class="divide-y divide-slate-800">
        <template x-for="u in items" :key="u.id">
          <tr>
            <td class="px-4 py-3 text-white" x-text="u.email"></td>
            <td x-text="u.username"></td>
            <td><span class="px-2 py-0.5 rounded text-[10px] uppercase font-bold bg-fuchsia-500/20 text-fuchsia-300 border border-fuchsia-500/20" x-text="u.role"></span></td>
            <td><span :class="u.mfa_enabled ? 'text-emerald-400' : 'text-slate-500'" x-text="u.mfa_enabled ? 'enabled' : 'off'"></span></td>
            <td><span class="text-xs" x-text="u.status"></span></td>
            <td class="text-right font-mono text-[11px] text-slate-500" x-text="u.last_login_at || '—'"></td>
          </tr>
        </template>
      </tbody>
    </table>
  </div>
</div>
<script>
function users() {
  return {
    items: [],
    async load() { this.items = (await (await fetch('/api/v1/admin/users',{credentials:'same-origin'})).json()).data || []; },
    async create() {
      const email = prompt('Email?'); if (!email) return;
      const role = prompt('Role (analyst_l1, analyst_l2, analyst_l3, responder, engineer, tenant_admin, auditor, viewer):','analyst_l1'); if (!role) return;
      const r = await fetch('/api/v1/admin/users', {method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({email, role})});
      const j = await r.json();
      alert('Temporary password (share securely):\n\n' + j.temporary_password);
      this.load();
    },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

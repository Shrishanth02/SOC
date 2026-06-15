<?php
use Spectranox\Core\{Auth, DB, Tenant};
Auth::requireAuth();
Auth::require('admin.users');
$pageTitle = 'Users & Roles';
$selfId = Auth::user()['id'] ?? '';
$role   = Auth::user()['role'] ?? '';
// super_admin manages users across ALL clients; load the client list for the
// "assign to client" picker and the per-row Move action.
$clients = ($role === 'super_admin') ? DB::all("SELECT id, name FROM tenants ORDER BY name") : [];
ob_start();
?>
<div x-data="usersAdmin()" x-init="load()" class="space-y-4">

  <?php if ($role === 'super_admin'): ?>
  <div class="flex items-center gap-2 bg-cyan-500/10 border border-cyan-500/30 rounded-xl px-4 py-2.5 text-sm">
    <svg class="w-4 h-4 text-cyan-300 shrink-0" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M12 8v4m0 4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>
    <div>
      You are managing users across <b class="text-white">all clients</b> (see the <b>Client</b> column). When you add a user you choose which client they belong to &mdash; that user will only see that client&#39;s data. Use <b>Move</b> to reassign an existing user to a different client.
    </div>
  </div>
  <?php endif; ?>

  <div class="flex items-center gap-2 bg-slate-900/60 border border-slate-800 rounded-xl p-3">
    <input x-model="q" type="text" placeholder="Search users…" class="bg-slate-800 border border-slate-700 rounded px-3 py-1.5 text-xs flex-1 min-w-[200px]">
    <select x-model="filterRole" class="bg-slate-800 border border-slate-700 rounded px-2 py-1.5 text-xs">
      <option value="">All roles</option><option>super_admin</option><option>tenant_admin</option><option>engineer</option><option>analyst_l3</option><option>analyst_l2</option><option>analyst_l1</option><option>responder</option><option>auditor</option><option>viewer</option>
    </select>
    <div class="flex-1"></div>
    <button @click="invite()" class="text-xs px-3 py-1.5 bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 border border-cyan-500/30 rounded font-bold">+ Add user</button>
  </div>

  <div class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
    <table class="w-full text-sm">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500"><tr><th class="text-left px-4 py-2.5">User</th><th>Role</th><?php if ($role === 'super_admin'): ?><th class="text-left">Client</th><?php endif; ?><th>Status</th><th>MFA</th><th>Last login</th><th class="text-right pr-4">Actions</th></tr></thead>
      <tbody class="divide-y divide-slate-800">
        <template x-for="u in filtered()" :key="u.id">
          <tr class="hover:bg-slate-800/30">
            <td class="px-4 py-2.5">
              <div class="flex items-center gap-2">
                <div class="w-8 h-8 rounded-full bg-gradient-to-br from-cyan-500 to-fuchsia-500 grid place-items-center text-[10px] font-bold text-slate-950" x-text="initials(u)"></div>
                <div>
                  <div class="font-semibold text-white" x-text="(u.display_name || u.email)"></div>
                  <div class="text-[10px] text-slate-500" x-text="u.email"></div>
                </div>
                <span x-show="u.id === selfId" class="text-[9px] px-1.5 py-0.5 rounded bg-slate-700 text-slate-300 uppercase">you</span>
              </div>
            </td>
            <td><span :class="roleClass(u.role)" class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" x-text="u.role"></span></td>
            <?php if ($role === 'super_admin'): ?><td class="text-[11px] font-semibold text-fuchsia-300" x-text="u.client || '—'"></td><?php endif; ?>
            <td><span :class="u.status === 'active' ? 'bg-emerald-500/20 text-emerald-300' : 'bg-rose-500/20 text-rose-300'" class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" x-text="u.status"></span></td>
            <td><span :class="u.mfa_enabled ? 'text-emerald-400' : 'text-slate-500'" class="text-[11px] font-bold" x-text="u.mfa_enabled ? 'ON' : 'OFF'"></span></td>
            <td class="text-[11px] font-mono text-slate-500" x-text="u.last_login_at || 'never'"></td>
            <td class="text-right pr-4 space-x-1">
              <button @click="resetPassword(u)" class="text-[10px] px-2 py-1 bg-amber-500/20 hover:bg-amber-500/30 text-amber-300 border border-amber-500/30 rounded">Reset pwd</button>
              <template x-if="u.id !== selfId">
                <span>
                  <button @click="setStatus(u, 'locked')"  x-show="u.status === 'active'" class="text-[10px] px-2 py-1 bg-slate-700 hover:bg-slate-600 text-slate-200 border border-slate-600 rounded">Disable</button>
                  <button @click="setStatus(u, 'active')"  x-show="u.status !== 'active'" class="text-[10px] px-2 py-1 bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-300 border border-emerald-500/30 rounded">Enable</button>
                  <?php if ($role === 'super_admin'): ?><button @click="move(u)" class="text-[10px] px-2 py-1 bg-fuchsia-500/20 hover:bg-fuchsia-500/30 text-fuchsia-300 border border-fuchsia-500/30 rounded">Move</button><?php endif; ?>
                  <button @click="toggleTrust(u)" :class="u.risk_bypass ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/30' : 'bg-slate-700 text-slate-300 border-slate-600'" class="text-[10px] px-2 py-1 border rounded" x-text="u.risk_bypass ? 'Trusted ✓' : 'Trust geo'" title="Allow this user to log in from any location (bypass geo/impossible-travel block)"></button>
                </span>
              </template>
              <span x-show="u.id === selfId" class="text-[10px] text-slate-600">—</span>
            </td>
          </tr>
        </template>
        <tr x-show="items.length === 0"><td colspan="<?= $role === 'super_admin' ? 7 : 6 ?>" class="text-center py-10 text-slate-500">No users yet. Click “+ Add user”.</td></tr>
      </tbody>
    </table>
  </div>

  <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-4">
    <div class="text-sm font-semibold text-white mb-1">Role hierarchy</div>
    <div class="text-[11px] text-slate-500 mb-3">A user's role decides what they can do. Higher roles include the abilities of lower ones.</div>
    <div class="grid grid-cols-3 md:grid-cols-5 gap-2 text-[10px]">
      <template x-for="r in roles" :key="r.name">
        <div class="bg-slate-800/60 rounded p-2 border border-slate-700">
          <div class="font-bold" :class="r.color" x-text="r.name"></div>
          <div class="text-slate-400 text-[9px] mt-0.5" x-text="r.description"></div>
        </div>
      </template>
    </div>
  </div>
</div>

<script>
function usersAdmin() {
  return {
    items: [], q: '', filterRole: '', selfId: <?= json_encode($selfId) ?>,
    isSuper: <?= json_encode($role === 'super_admin') ?>, clients: <?= json_encode($clients) ?>,
    pickClient(promptText) {
      if (!this.clients.length) return undefined;
      const list = this.clients.map((c, i) => (i + 1) + ') ' + c.name).join('\n');
      const pick = prompt(promptText + '\n\n' + list + '\n\nEnter the number:');
      if (pick === null) return null;
      const idx = parseInt(pick, 10) - 1;
      if (isNaN(idx) || !this.clients[idx]) { alert('Invalid choice.'); return null; }
      return this.clients[idx].id;
    },
    roles: [
      { name:'super_admin',  color:'text-rose-400',    description:'Everything, across all clients' },
      { name:'tenant_admin', color:'text-amber-400',   description:'Full control of one client' },
      { name:'engineer',     color:'text-cyan-400',    description:'Write detections & playbooks' },
      { name:'analyst_l3',   color:'text-fuchsia-400', description:'Senior analyst — can close alerts/cases' },
      { name:'analyst_l2',   color:'text-fuchsia-400', description:'Triage + investigate' },
      { name:'analyst_l1',   color:'text-sky-400',     description:'Junior — triage & acknowledge' },
      { name:'responder',    color:'text-amber-400',   description:'Run response actions (block/isolate)' },
      { name:'auditor',      color:'text-slate-300',   description:'Read-only + audit log access' },
      { name:'viewer',       color:'text-slate-400',   description:'Dashboards only' },
    ],
    async load() { try { const r=await fetch('/api/v1/admin/users',{credentials:'same-origin'}); const j=r.ok?await r.json():{data:[]}; this.items = j.data||[]; } catch {} },
    filtered() { const q=this.q.toLowerCase(); return this.items.filter(u => (!q||((u.email||'').toLowerCase().includes(q)||(u.display_name||'').toLowerCase().includes(q))) && (!this.filterRole||u.role===this.filterRole)); },
    initials(u) { const s=(u.display_name||u.email||'?').toUpperCase(); const p=s.split(/[\s@]+/).filter(Boolean); return (p[0]?.[0]||'')+(p[1]?.[0]||''); },
    roleClass(r) { return {super_admin:'bg-rose-500/20 text-rose-300',tenant_admin:'bg-amber-500/20 text-amber-300',engineer:'bg-cyan-500/20 text-cyan-300',analyst_l3:'bg-fuchsia-500/20 text-fuchsia-300',analyst_l2:'bg-fuchsia-500/20 text-fuchsia-300',analyst_l1:'bg-sky-500/20 text-sky-300',responder:'bg-amber-500/20 text-amber-300',auditor:'bg-slate-700 text-slate-300',viewer:'bg-slate-700 text-slate-400'}[r]||'bg-slate-700 text-slate-300'; },
    async invite() {
      const email = prompt('New user email:'); if (!email) return;
      const role = prompt('Role (analyst_l1 / analyst_l2 / analyst_l3 / engineer / responder / auditor / viewer / tenant_admin):','analyst_l1'); if (!role) return;
      const pw = prompt('Set a password (min 8 chars) — or leave blank to auto-generate:', '');
      if (pw === null) return;
      if (pw !== '' && pw.length < 8) { alert('Password must be at least 8 characters.'); return; }
      const body = { email, role, display_name: email.split('@')[0] };
      if (pw !== '') body.password = pw;
      if (this.isSuper) {
        const tid = this.pickClient('Assign this user to which client?'); if (tid === null) return;
        if (tid) body.tenant_id = tid;
      }
      const r = await fetch('/api/v1/admin/users', { method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify(body) });
      const j = r.ok ? await r.json() : {};
      if (r.ok) {
        const note = j.generated ? '\n  Password (auto-generated, copy it):' : '\n  Password (the one you set):';
        prompt('User created. Give them this login:\n\n  Email: ' + email + note, j.temporary_password || j.password); this.load();
      } else alert('Failed: ' + (j.error || (j.reason ? j.error + ' — ' + j.reason : r.status)));
    },
    async move(u) {
      const tid = this.pickClient('Move ' + u.email + ' to which client?'); if (!tid) return;
      const r = await fetch('/api/v1/admin.php?action=move_user&id=' + encodeURIComponent(u.id), { method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({ tenant_id: tid }) });
      const j = r.ok ? await r.json().catch(()=>({})) : {};
      if (r.ok && j.ok) { this.load(); alert('Moved ' + u.email + ' to ' + j.client); }
      else alert('Failed: ' + (j.error || r.status));
    },
    async resetPassword(u) {
      const pw = prompt('Set a new password for ' + u.email + ' (min 8 chars) — or leave blank to auto-generate:', '');
      if (pw === null) return;
      if (pw !== '' && pw.length < 8) { alert('Password must be at least 8 characters.'); return; }
      const r = await fetch('/api/v1/admin/users/'+u.id+'/reset', { method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify(pw !== '' ? {password: pw} : {}) });
      const j = r.ok ? await r.json() : {};
      if (r.ok) prompt('Password for ' + u.email + (j.generated ? ' (auto-generated, copy it):' : ' (the one you set):'), j.temporary_password || j.password);
      else alert('Failed: ' + (j.error || (j.reason ? j.error + ' — ' + j.reason : r.status)));
    },
    async toggleTrust(u) {
      const on = u.risk_bypass ? 0 : 1;
      if (!confirm((on ? 'TRUST location for ' : 'Remove trusted location for ') + u.email + '?\n\n' + (on ? 'This user will no longer be blocked by geo / impossible-travel risk (still recorded for audit). Use for known remote analysts.' : 'Geo risk blocking will apply again.'))) return;
      const r = await fetch('/api/v1/admin.php?action=toggle_risk_bypass&id='+encodeURIComponent(u.id), { method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({on}) });
      const j = r.ok ? await r.json().catch(()=>({})) : {};
      if (r.ok && j.ok) { this.load(); } else alert('Failed: ' + (j.error || r.status));
    },
    async setStatus(u, status) {
      const verb = status === 'active' ? 'enable' : 'disable';
      if (!confirm('Are you sure you want to ' + verb + ' ' + u.email + '?')) return;
      const r = await fetch('/api/v1/admin.php?action=set_user_status&id=' + encodeURIComponent(u.id), { method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({ status }) });
      const j = r.ok ? await r.json().catch(()=>({})) : {};
      if (r.ok && j.ok) this.load();
      else alert('Failed: ' + (j.reason || j.error || r.status));
    },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

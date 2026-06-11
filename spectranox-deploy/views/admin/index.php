<?php
use Spectranox\Core\Auth; Auth::requireAuth(); Auth::require('admin.users');
$pageTitle = 'Admin';
ob_start();
?>
<div class="grid grid-cols-2 md:grid-cols-4 gap-4">
  <a href="/admin/users"    class="bg-slate-900/60 border border-slate-800 rounded-xl p-5 hover:border-cyan-500/40">
    <div class="text-sm font-semibold text-white">Users &amp; Roles</div>
    <div class="text-xs text-slate-400 mt-1">Manage SOC team, roles, and MFA.</div>
  </a>
  <a href="/admin/api-keys" class="bg-slate-900/60 border border-slate-800 rounded-xl p-5 hover:border-cyan-500/40">
    <div class="text-sm font-semibold text-white">API Keys</div>
    <div class="text-xs text-slate-400 mt-1">Issue and rotate tokens for sensors and agents.</div>
  </a>
  <a href="/admin/audit"    class="bg-slate-900/60 border border-slate-800 rounded-xl p-5 hover:border-cyan-500/40">
    <div class="text-sm font-semibold text-white">Audit Log</div>
    <div class="text-xs text-slate-400 mt-1">Signed append-only trail of privileged actions.</div>
  </a>
  <a href="/admin/settings" class="bg-slate-900/60 border border-slate-800 rounded-xl p-5 hover:border-cyan-500/40">
    <div class="text-sm font-semibold text-white">Tenant Settings</div>
    <div class="text-xs text-slate-400 mt-1">Retention, integrations, AI budget.</div>
  </a>
</div>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

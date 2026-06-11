<?php
use Spectranox\Core\Auth; Auth::requireAuth(); Auth::require('admin.settings');
$pageTitle = 'Settings';
ob_start();
?>
<div class="bg-slate-900/60 border border-slate-800 rounded-xl p-6 max-w-2xl space-y-4">
  <h2 class="text-lg font-bold text-white">Tenant settings</h2>
  <p class="text-sm text-slate-400">Edit <code class="text-cyan-300">.env</code> on the server to change these. UI editor coming in next sprint.</p>
  <dl class="text-sm space-y-2">
    <div class="flex justify-between"><dt class="text-slate-500">Retention — events</dt><dd class="text-slate-300 font-mono"><?= htmlspecialchars((string)(env('RETENTION_EVENTS','90'))) ?> days</dd></div>
    <div class="flex justify-between"><dt class="text-slate-500">Retention — alerts</dt><dd class="text-slate-300 font-mono"><?= htmlspecialchars((string)(env('RETENTION_ALERTS','365'))) ?> days</dd></div>
    <div class="flex justify-between"><dt class="text-slate-500">Retention — audit</dt><dd class="text-slate-300 font-mono"><?= htmlspecialchars((string)(env('RETENTION_AUDIT','2555'))) ?> days</dd></div>
    <div class="flex justify-between"><dt class="text-slate-500">AI daily budget</dt><dd class="text-slate-300 font-mono">$<?= htmlspecialchars((string)(env('AI_DAILY_BUDGET_USD','20'))) ?></dd></div>
    <div class="flex justify-between"><dt class="text-slate-500">PII redaction</dt><dd class="text-slate-300"><?= env('AI_REDACT_PII','true')==='true' ? 'enabled' : 'off' ?></dd></div>
    <div class="flex justify-between"><dt class="text-slate-500">MFA enforcement</dt><dd class="text-slate-300">per-user (set in profile)</dd></div>
  </dl>
</div>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

<?php
use Spectranox\Core\{Auth, DB}; Auth::requireAuth(); Auth::require('admin.tenants');
$pageTitle = 'Tenants';
$tenants = DB::all("SELECT id, slug, name, tier, status, created_at FROM tenants ORDER BY created_at DESC");
ob_start();
?>
<div class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
  <table class="w-full text-sm">
    <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500"><tr>
      <th class="text-left px-4 py-3">Slug</th><th class="text-left">Name</th><th class="text-left">Tier</th><th class="text-left">Status</th><th class="text-right">Created</th>
    </tr></thead>
    <tbody class="divide-y divide-slate-800">
      <?php foreach ($tenants as $t): ?>
        <tr><td class="px-4 py-3 font-mono text-cyan-400"><?= htmlspecialchars((string)$t['slug']) ?></td><td class="text-white"><?= htmlspecialchars((string)$t['name']) ?></td><td class="uppercase text-xs"><?= htmlspecialchars((string)$t['tier']) ?></td><td><?= htmlspecialchars((string)$t['status']) ?></td><td class="text-right font-mono text-[11px] text-slate-500"><?= htmlspecialchars((string)$t['created_at']) ?></td></tr>
      <?php endforeach; ?>
    </tbody>
  </table>
</div>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

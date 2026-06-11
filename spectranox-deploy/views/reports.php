<?php
use Spectranox\Core\{Auth, Tenant};
use Spectranox\Modules\Reports\Generator;
Auth::requireAuth();
$pageTitle = 'Reports';

$tid = Tenant::require();
$exec = Generator::executiveSummary($tid, 30);
$soc2 = Generator::complianceEvidence($tid, 'SOC2', 90);

ob_start();
?>
<div class="space-y-6">
  <section class="bg-slate-900/60 border border-slate-800 rounded-xl p-5">
    <div class="flex justify-between items-baseline">
      <h2 class="text-lg font-bold text-white">Executive Summary <span class="text-slate-500 text-sm">(last 30 days)</span></h2>
      <a href="/api/v1/admin/audit" class="text-xs text-cyan-400">Export JSON</a>
    </div>
    <div class="grid grid-cols-2 md:grid-cols-4 gap-4 mt-4">
      <div><div class="text-[10px] uppercase tracking-widest text-slate-500">Total alerts</div><div class="text-2xl font-bold text-white"><?= (int)$exec['alerts']['total'] ?></div></div>
      <div><div class="text-[10px] uppercase tracking-widest text-slate-500">Critical</div><div class="text-2xl font-bold text-rose-400"><?= (int)$exec['alerts']['critical'] ?></div></div>
      <div><div class="text-[10px] uppercase tracking-widest text-slate-500">Closed</div><div class="text-2xl font-bold text-emerald-400"><?= (int)$exec['alerts']['closed'] ?></div></div>
      <div><div class="text-[10px] uppercase tracking-widest text-slate-500">False-positive rate</div><div class="text-2xl font-bold text-amber-400"><?= number_format($exec['alerts']['fp_rate'], 1) ?>%</div></div>
    </div>

    <div class="grid grid-cols-1 md:grid-cols-2 gap-6 mt-6 text-sm">
      <div>
        <div class="text-xs uppercase tracking-widest text-slate-500 mb-2">Top attacker IPs</div>
        <table class="w-full text-xs"><tbody class="divide-y divide-slate-800">
        <?php foreach ($exec['top_attacker_ips'] as $r): ?>
          <tr><td class="py-1 font-mono"><?= htmlspecialchars((string)$r['src_ip']) ?></td><td class="text-right font-bold text-rose-400"><?= (int)$r['c'] ?></td></tr>
        <?php endforeach; ?>
        </tbody></table>
      </div>
      <div>
        <div class="text-xs uppercase tracking-widest text-slate-500 mb-2">Top ATT&amp;CK techniques</div>
        <table class="w-full text-xs"><tbody class="divide-y divide-slate-800">
        <?php foreach ($exec['top_mitre'] as $r): ?>
          <tr><td class="py-1 font-mono text-fuchsia-300"><?= htmlspecialchars((string)$r['mitre_technique']) ?></td><td class="text-right font-bold"><?= (int)$r['c'] ?></td></tr>
        <?php endforeach; ?>
        </tbody></table>
      </div>
    </div>
  </section>

  <section class="bg-slate-900/60 border border-slate-800 rounded-xl p-5">
    <h2 class="text-lg font-bold text-white">Compliance — SOC 2 <span class="text-slate-500 text-sm">(90d evidence)</span></h2>
    <pre class="mt-4 bg-slate-950 text-xs text-slate-300 p-4 rounded overflow-auto"><?= htmlspecialchars(json_encode($soc2, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)) ?></pre>
  </section>
</div>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

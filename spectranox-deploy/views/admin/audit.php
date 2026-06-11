<?php
use Spectranox\Core\Auth; Auth::requireAuth(); Auth::require('admin.audit.read');
$pageTitle = 'Audit Log';
ob_start();
?>
<div x-data="audit()" x-init="load()" class="space-y-4">
  <div class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
    <table class="w-full text-xs font-mono">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500"><tr>
        <th class="text-left px-3 py-2">When</th><th class="text-left">Actor</th><th class="text-left">Action</th><th class="text-left">Resource</th><th class="text-left">IP</th><th class="text-left">Result</th>
      </tr></thead>
      <tbody class="divide-y divide-slate-800">
        <template x-for="r in items" :key="r.id">
          <tr>
            <td class="px-3 py-1.5 text-slate-400" x-text="r.occurred_at"></td>
            <td x-text="r.actor_label + ' (' + r.actor_type + ')'"></td>
            <td class="text-cyan-300" x-text="r.action"></td>
            <td x-text="(r.resource_type || '') + ' ' + (r.resource_id || '')"></td>
            <td x-text="r.ip_address"></td>
            <td :class="{success:'text-emerald-400',failure:'text-rose-400',denied:'text-amber-400'}[r.result]" x-text="r.result"></td>
          </tr>
        </template>
      </tbody>
    </table>
  </div>
</div>
<script>
function audit() { return { items: [], async load() { this.items = (await (await fetch('/api/v1/admin/audit',{credentials:'same-origin'})).json()).data || []; } }; }
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

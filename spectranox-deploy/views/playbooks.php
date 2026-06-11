<?php
use Spectranox\Core\Auth; Auth::requireAuth();
$pageTitle = 'Playbooks';
ob_start();
?>
<div x-data="pbs()" x-init="load()" class="space-y-5">
  <div class="grid grid-cols-1 xl:grid-cols-2 gap-5">
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl">
      <div class="px-5 py-3 border-b border-slate-800 text-sm font-semibold flex justify-between">
        <span>Playbooks</span>
        <button @click="create()" class="text-xs bg-slate-800 hover:bg-slate-700 px-3 py-1 rounded">+ New</button>
      </div>
      <div class="divide-y divide-slate-800">
        <template x-for="p in items" :key="p.id">
          <div class="px-5 py-3 flex items-center justify-between">
            <div>
              <div class="text-sm font-semibold text-white" x-text="p.name"></div>
              <div class="text-[11px] text-slate-500" x-text="p.description"></div>
            </div>
            <button @click="run(p.id)" class="text-xs bg-cyan-500/20 text-cyan-300 hover:bg-cyan-500/30 px-3 py-1 rounded border border-cyan-500/20">Run</button>
          </div>
        </template>
      </div>
    </div>

    <div class="bg-slate-900/60 border border-slate-800 rounded-xl">
      <div class="px-5 py-3 border-b border-slate-800 text-sm font-semibold">Recent runs</div>
      <div class="divide-y divide-slate-800 max-h-[60vh] overflow-y-auto">
        <template x-for="r in runs" :key="r.id">
          <div class="px-5 py-3 text-sm">
            <div class="flex justify-between items-center">
              <span class="text-white font-semibold" x-text="r.playbook_name"></span>
              <span :class="{succeeded:'text-emerald-400',failed:'text-rose-400',running:'text-amber-400'}[r.status]" class="text-xs uppercase font-bold" x-text="r.status"></span>
            </div>
            <div class="text-[11px] text-slate-500 font-mono" x-text="r.created_at + (r.alert_id ? ' · alert ' + r.alert_id.substring(0,8) : '')"></div>
          </div>
        </template>
      </div>
    </div>
  </div>
</div>

<script>
function pbs() {
  return {
    items: [], runs: [],
    async load() { const r = await fetch('/api/v1/playbooks',{credentials:'same-origin'}); const j = await r.json(); this.items = j.playbooks || []; this.runs = j.recent_runs || []; },
    async run(id) { await fetch('/api/v1/playbooks/'+id+'/run', {method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: '{}'}); this.load(); },
    async create() {
      const name = prompt('Playbook name?'); if (!name) return;
      await fetch('/api/v1/playbooks', {method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({name, trigger:{type:'manual'}, graph:[{id:'s1', action:'notify_slack', input:{message:'Hello from Spectranox'}}], enabled:false})});
      this.load();
    },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

<?php
use Spectranox\Core\Auth; Auth::requireAuth();
$pageTitle = 'Threat Hunt';
ob_start();
?>
<div x-data="hunt()" x-init="init()" class="space-y-4">
  <form @submit.prevent="search()" class="flex gap-2">
    <div class="relative flex-1">
      <input x-model="q" placeholder='Try: severity:CRITICAL src_ip:1.2.3.4 process_name:powershell.exe "credential dump"'
             class="w-full bg-slate-900 border border-slate-800 rounded-lg px-4 py-3 text-sm font-mono focus:border-cyan-500 focus:outline-none">
    </div>
    <button class="bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold px-5 rounded-lg text-sm">Hunt</button>
    <button type="button" @click="aiHunt()" class="bg-fuchsia-500/20 text-fuchsia-300 hover:bg-fuchsia-500/30 font-bold px-5 rounded-lg text-sm border border-fuchsia-500/30">AI ←</button>
  </form>

  <div class="text-xs text-slate-500" x-show="results.length"><span x-text="results.length"></span> events matched · <span class="font-mono" x-text="query"></span></div>

  <div class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
    <table class="w-full text-xs font-mono">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500">
        <tr><th class="text-left px-3 py-2">Time</th><th class="text-left">Sev</th><th class="text-left">Cat</th><th class="text-left">Action</th><th class="text-left">Src</th><th class="text-left">User</th><th class="text-left">Host</th><th class="text-left">Msg</th></tr>
      </thead>
      <tbody class="divide-y divide-slate-800">
        <template x-for="e in results" :key="e.id">
          <tr class="hover:bg-slate-800/40">
            <td class="px-3 py-1.5 text-slate-400" x-text="e.occurred_at"></td>
            <td><span :class="sevClass(e.severity)" class="px-1.5 py-0.5 rounded text-[9px] font-bold uppercase" x-text="e.severity"></span></td>
            <td class="text-cyan-400" x-text="e.category"></td>
            <td x-text="e.action || ''"></td>
            <td x-text="e.src_ip || ''"></td>
            <td x-text="e.user_name || ''"></td>
            <td x-text="e.host_name || ''"></td>
            <td class="text-slate-300" x-text="e.message"></td>
          </tr>
        </template>
        <tr x-show="results.length === 0"><td colspan="8" class="text-center py-12 text-slate-600">No matches. Try a broader query.</td></tr>
      </tbody>
    </table>
  </div>
</div>

<script>
function hunt() {
  return {
    q: '', query: '', results: [],
    init() { const url = new URL(location.href); if (url.searchParams.get('q')) { this.q = url.searchParams.get('q'); this.search(); }},
    async search() {
      this.query = this.q;
      const r = await fetch('/api/v1/hunt', {method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({query: this.q})});
      const j = await r.json();
      this.results = j.data || [];
    },
    async aiHunt() {
      if (!this.q.trim()) return alert('Type your question first, e.g. "Find PowerShell downloading exes in last hour"');
      const r = await fetch('/api/v1/ai/hunt', {method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({question: this.q})});
      const j = await r.json();
      if (j.text) { this.q = j.text.trim().replace(/^["'`]|["'`]$/g,''); this.search(); }
      else alert(j.error || 'AI failed');
    },
    sevClass(s) { return {CRITICAL:'bg-rose-500/20 text-rose-300 border border-rose-500/30',HIGH:'bg-amber-500/20 text-amber-300 border border-amber-500/30',MEDIUM:'bg-yellow-500/20 text-yellow-300 border border-yellow-500/30',LOW:'bg-sky-500/20 text-sky-300 border border-sky-500/30',INFO:'bg-slate-500/20 text-slate-300 border border-slate-500/30'}[s] || 'bg-slate-500/20 text-slate-300'; },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

<?php
use Spectranox\Core\Auth; Auth::requireAuth();
$pageTitle = 'AI Copilot';
ob_start();
?>
<div x-data="copilot()" class="grid grid-cols-1 xl:grid-cols-3 gap-5 h-[calc(100vh-7rem)]">
  <div class="xl:col-span-2 bg-slate-900/60 border border-slate-800 rounded-xl flex flex-col overflow-hidden">
    <div class="px-5 py-3 border-b border-slate-800 text-sm font-semibold flex items-center justify-between">
      <span>AI SOC analyst</span>
      <span class="text-[10px] text-fuchsia-400 uppercase tracking-widest">PII-redacted</span>
    </div>
    <div class="flex-1 overflow-auto p-5 space-y-3" x-ref="log">
      <template x-for="m in messages">
        <div :class="m.role==='user' ? 'self-end bg-slate-800' : 'bg-fuchsia-500/10 border border-fuchsia-500/20'" class="rounded-xl p-3 max-w-2xl">
          <pre class="whitespace-pre-wrap text-sm text-slate-200" x-text="m.content"></pre>
        </div>
      </template>
    </div>
    <form @submit.prevent="ask()" class="border-t border-slate-800 p-3 flex gap-2">
      <input x-model="q" placeholder="Ask: explain T1059, summarize last critical alert, write rule for credential dumping…" class="flex-1 bg-slate-800 border border-slate-700 rounded px-3 py-2 text-sm">
      <button class="bg-fuchsia-500 hover:bg-fuchsia-400 text-slate-950 font-bold px-4 rounded text-sm">Ask</button>
    </form>
  </div>
  <aside class="bg-slate-900/60 border border-slate-800 rounded-xl p-5">
    <div class="text-xs uppercase tracking-widest text-slate-500 mb-3">Quick prompts</div>
    <div class="space-y-2">
      <template x-for="p in prompts">
        <button @click="q = p; ask()" class="block w-full text-left text-xs bg-slate-800 hover:bg-slate-700 p-2 rounded" x-text="p"></button>
      </template>
    </div>
  </aside>
</div>

<script>
function copilot() {
  return {
    q: '', messages: [],
    prompts: [
      'Explain MITRE T1110 in two sentences',
      'What does process powershell.exe -enc indicate?',
      'Write a Sigma rule for suspicious cmd.exe spawning from Office app',
      'List five hunting queries for a possible AD compromise',
    ],
    async ask() {
      const q = this.q.trim(); if (!q) return;
      this.messages.push({role:'user', content:q}); this.q='';
      this.messages.push({role:'assistant', content:'Thinking…'});
      const r = await fetch('/api/v1/ai/explain', {method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({text:q})});
      const j = await r.json();
      this.messages[this.messages.length-1].content = j.text || j.error || 'No response';
      this.$nextTick(() => this.$refs.log.scrollTop = this.$refs.log.scrollHeight);
    },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

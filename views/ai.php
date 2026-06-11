<?php
use Spectranox\Core\Auth;
Auth::requireAuth();
$pageTitle = 'AI Copilot';
ob_start();
?>
<div x-data="copilot()" x-init="init()" class="space-y-4 h-full flex flex-col">

  <!-- Header -->
  <div class="bg-slate-900/60 border border-fuchsia-500/30 rounded-xl p-4 flex items-center gap-3">
    <div class="w-10 h-10 rounded-lg bg-gradient-to-br from-cyan-400 to-fuchsia-500 grid place-items-center text-slate-950 font-bold">AI</div>
    <div class="flex-1">
      <div class="text-sm font-bold text-white">Spectra Copilot</div>
      <div class="text-[11px] text-slate-400">Ask in plain English. I can hunt, summarize alerts, write detection rules, explain MITRE techniques, and trigger playbooks.</div>
    </div>
    <div class="text-right">
      <div class="text-[11px] text-slate-500">Today</div>
      <div class="text-sm font-mono text-cyan-400"><span x-text="usage.tokens_today || 0"></span> tokens · $<span x-text="(usage.cost_today || 0).toFixed(2)"></span></div>
    </div>
  </div>

  <!-- Suggested actions -->
  <div class="flex flex-wrap gap-2" x-show="messages.length === 0">
    <template x-for="s in suggestions" :key="s.text">
      <button @click="ask(s.text)" class="text-xs px-3 py-2 bg-slate-900/60 border border-slate-800 hover:border-fuchsia-500/40 rounded-lg text-slate-300 text-left">
        <div class="font-semibold" x-text="s.title"></div>
        <div class="text-[10px] text-slate-500 mt-0.5" x-text="s.text"></div>
      </button>
    </template>
  </div>

  <!-- Conversation -->
  <div class="flex-1 bg-slate-900/60 border border-slate-800 rounded-xl p-4 overflow-y-auto min-h-[400px]" x-show="messages.length > 0">
    <template x-for="(m, i) in messages" :key="i">
      <div :class="m.role === 'user' ? 'ml-auto bg-slate-800/60 border-slate-700' : 'mr-auto bg-fuchsia-500/10 border-fuchsia-500/20'" class="border rounded-lg p-3 mb-3 max-w-3xl">
        <div class="text-[10px] uppercase tracking-widest mb-1" :class="m.role === 'user' ? 'text-slate-500' : 'text-fuchsia-300'" x-text="m.role === 'user' ? 'You' : 'Spectra'"></div>
        <div class="text-sm text-slate-200 whitespace-pre-wrap" x-text="m.content"></div>
        <div x-show="m.actions" class="flex gap-2 mt-2">
          <template x-for="a in (m.actions || [])" :key="a.label">
            <button @click="runAction(a)" class="text-[10px] px-2 py-1 bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 border border-cyan-500/30 rounded font-bold" x-text="a.label"></button>
          </template>
        </div>
      </div>
    </template>
    <div x-show="thinking" class="mr-auto bg-fuchsia-500/10 border border-fuchsia-500/20 rounded-lg p-3 max-w-3xl">
      <div class="text-[10px] uppercase tracking-widest text-fuchsia-300">Spectra</div>
      <div class="text-sm text-slate-400 italic">Thinking…</div>
    </div>
  </div>

  <!-- Input -->
  <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-2 flex gap-2 items-end">
    <textarea x-model="input" @keydown.enter.prevent="if(!$event.shiftKey){ask(input);}" rows="2" placeholder="Ask anything…  (Enter to send · Shift+Enter for newline)" class="flex-1 bg-transparent text-sm resize-none outline-none px-2 py-1.5"></textarea>
    <button @click="ask(input)" :disabled="!input.trim() || thinking" class="px-4 py-2 bg-gradient-to-r from-cyan-500 to-fuchsia-500 hover:opacity-90 text-slate-950 text-sm font-bold rounded disabled:opacity-40">Send</button>
  </div>
</div>

<script>
function copilot() {
  return {
    messages: [], input: '', thinking: false, usage: {},
    suggestions: [
      { title: 'Summarize today\'s alerts',  text: 'Summarize the top critical and high severity alerts from the last 24 hours.' },
      { title: 'Explain MITRE T1110',        text: 'Explain MITRE T1110 (Brute Force) and how to detect it.' },
      { title: 'Hunt for cred stuffing',     text: 'Build a hunt query for credential stuffing across multiple accounts from same IP.' },
      { title: 'Write a Sigma rule',         text: 'Write a Sigma rule that detects PowerShell with encoded command parameter.' },
      { title: 'Triage 185.220.x.x range',   text: 'Investigate IPs in the 185.220.0.0/16 range — what are they and what should I do?' },
      { title: 'Compliance gap analysis',    text: 'Show me which SOC2 and ISO controls are currently failing or drifting.' },
    ],
    init() { this.loadUsage(); },
    async loadUsage() { try { const r=await fetch('/api/v1/ai/explain?usage=1',{credentials:'same-origin'}); if(r.ok)this.usage = await r.json(); } catch {} },
    async ask(text) {
      const t = (text || '').trim(); if (!t) return;
      this.messages.push({ role:'user', content: t });
      this.input = ''; this.thinking = true;
      try {
        const r = await fetch('/api/v1/ai/explain', { method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({ prompt: t, context: 'soc_analyst' }) });
        const j = r.ok ? await r.json() : { content: 'I could not process that. (' + r.status + ')' };
        this.messages.push({ role:'assistant', content: j.content || j.text || j.summary || '(empty)', actions: j.actions });
      } catch (e) { this.messages.push({ role:'assistant', content: 'Error reaching AI: ' + e.message }); }
      this.thinking = false; this.loadUsage();
      this.$nextTick(() => { const c = document.querySelector('[x-data] .overflow-y-auto'); if (c) c.scrollTop = c.scrollHeight; });
    },
    async runAction(a) { if (a.url) window.location = a.url; else if (a.query) { window.location = '/hunt?q=' + encodeURIComponent(a.query); } },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

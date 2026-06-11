<?php
use Spectranox\Core\Auth; Auth::requireAuth();
$pageTitle = 'Detection editor';
$id = $_GET['id'] ?? ($GLOBALS['request']->params['id'] ?? '');
ob_start();
?>
<div x-data="editor('<?= htmlspecialchars($id, ENT_QUOTES) ?>')" x-init="load()" class="space-y-4 h-full flex flex-col">
  <div class="flex items-center justify-between gap-3">
    <input x-model="title" class="text-lg font-bold bg-transparent border-0 text-white focus:outline-none w-full" placeholder="Rule title">
    <div class="flex gap-2">
      <button @click="aiGen()" class="px-3 py-1.5 text-xs rounded-lg bg-fuchsia-500/20 text-fuchsia-300 hover:bg-fuchsia-500/30 border border-fuchsia-500/30">AI generate</button>
      <button @click="test()"  class="px-3 py-1.5 text-xs rounded-lg bg-amber-500/20 text-amber-300 hover:bg-amber-500/30 border border-amber-500/30">Test (24h)</button>
      <button @click="save()"  class="px-3 py-1.5 text-xs rounded-lg bg-cyan-500 text-slate-950 font-bold">Save</button>
      <button @click="promote()" x-show="id" class="px-3 py-1.5 text-xs rounded-lg bg-emerald-500/20 text-emerald-300 hover:bg-emerald-500/30 border border-emerald-500/30">Promote</button>
    </div>
  </div>

  <div class="grid grid-cols-2 gap-4 flex-1 min-h-0">
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl flex flex-col overflow-hidden">
      <div class="px-4 py-2 border-b border-slate-800 text-xs uppercase tracking-widest text-slate-500">Sigma YAML</div>
      <textarea x-model="yaml" spellcheck="false"
                class="flex-1 bg-slate-950 text-cyan-200 font-mono text-xs p-4 focus:outline-none resize-none"></textarea>
    </div>
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl flex flex-col overflow-hidden">
      <div class="px-4 py-2 border-b border-slate-800 text-xs uppercase tracking-widest text-slate-500">Test output</div>
      <pre class="flex-1 bg-slate-950 text-slate-300 font-mono text-xs p-4 overflow-auto" x-text="testOut"></pre>
    </div>
  </div>
</div>

<script>
function editor(id) {
  return {
    id, title: '', yaml: `title: My new rule\nid: ${crypto.randomUUID()}\nstatus: draft\nlevel: medium\ndescription: Describe what this detects\nlogsource:\n  category: web\ntags:\n  - attack.initial_access\n  - attack.t1190\ndetection:\n  selection:\n    http_url|contains: "' OR 1=1"\n  condition: selection\nfalsepositives:\n  - Legitimate test traffic\n`,
    testOut: '',
    async load() {
      if (!id) return;
      const r = await fetch('/api/v1/detections/'+id,{credentials:'same-origin'});
      const d = await r.json();
      this.title = d.title || '';
      this.yaml = d.rule_yaml || '';
    },
    async save() {
      const url = id ? '/api/v1/detections/'+id : '/api/v1/detections';
      const method = id ? 'PUT' : 'POST';
      const r = await fetch(url, {method, headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({rule_yaml: this.yaml})});
      const j = await r.json();
      if (j.id) window.location = '/detections/' + j.id;
      else alert(JSON.stringify(j));
    },
    async test() {
      if (!id) return alert('Save first.');
      const r = await fetch('/api/v1/detections/'+id+'/test', {method:'POST', headers:{'x-csrf-token':window.CSRF}, credentials:'same-origin'});
      this.testOut = JSON.stringify(await r.json(), null, 2);
    },
    async promote() {
      if (!id) return;
      await fetch('/api/v1/detections/'+id+'/promote', {method:'POST', headers:{'x-csrf-token':window.CSRF}, credentials:'same-origin'});
      alert('Promoted to production.');
    },
    async aiGen() {
      const d = prompt('Describe the threat to detect:'); if (!d) return;
      const r = await fetch('/api/v1/ai/generate-rule', {method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({description: d})});
      const j = await r.json();
      if (j.text) this.yaml = j.text.replace(/^```ya?ml\s*|```\s*$/g, '').trim();
      else alert(j.error || 'AI failed');
    },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

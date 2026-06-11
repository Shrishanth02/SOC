<?php
use Spectranox\Core\Auth; Auth::requireAuth();
$pageTitle = 'Case';
$id = $_GET['id'] ?? ($GLOBALS['request']->params['id'] ?? '');
ob_start();
?>
<div x-data="caseDetail('<?= htmlspecialchars($id, ENT_QUOTES) ?>')" x-init="load()" class="space-y-5">
  <div class="flex items-start justify-between" x-show="cs">
    <div>
      <div class="flex items-center gap-2">
        <span class="text-xs font-mono text-slate-400" x-text="'#' + cs.number"></span>
        <span :class="sevClass(cs.severity)" class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" x-text="cs.severity"></span>
        <span class="px-2 py-0.5 rounded text-[10px] font-bold uppercase bg-slate-700 text-slate-300" x-text="cs.status"></span>
      </div>
      <h1 class="text-xl font-bold text-white mt-1" x-text="cs.title"></h1>
    </div>
    <div class="flex items-center gap-2">
      <select x-model="cs.status" @change="updateField('status', cs.status)" class="bg-slate-900 border border-slate-700 rounded text-xs px-2 py-1">
        <template x-for="s in ['new','triaged','investigating','containing','eradicating','recovering','closed']"><option x-text="s" :value="s"></option></template>
      </select>
    </div>
  </div>

  <div class="grid grid-cols-1 xl:grid-cols-3 gap-5">
    <div class="xl:col-span-2 space-y-5">
      <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-5">
        <div class="text-xs uppercase tracking-widest text-slate-500 mb-3">Linked alerts (<span x-text="(cs.alerts||[]).length"></span>)</div>
        <div class="divide-y divide-slate-800">
          <template x-for="a in cs.alerts || []" :key="a.id">
            <a :href="'/alerts/'+a.id" class="block py-2 hover:bg-slate-800/30 px-2 rounded">
              <div class="flex items-center gap-2 text-sm"><span :class="sevClass(a.severity)" class="px-1.5 py-0.5 rounded text-[10px]" x-text="a.severity"></span><span class="text-white" x-text="a.title"></span></div>
            </a>
          </template>
        </div>
      </div>

      <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-5">
        <div class="text-xs uppercase tracking-widest text-slate-500 mb-3">Timeline reconstruction</div>
        <div class="relative pl-4 space-y-3 max-h-96 overflow-y-auto border-l border-slate-800">
          <template x-for="(t,i) in timeline" :key="i">
            <div class="relative">
              <span class="absolute -left-[21px] top-1 w-2 h-2 rounded-full" :class="dotClass(t.type)"></span>
              <div class="flex items-center gap-2 text-[11px]">
                <span class="font-mono text-slate-500" x-text="(t.at||'').substring(0,19)"></span>
                <span class="px-1.5 rounded text-[9px] uppercase font-bold" :class="dotText(t.type)" x-text="t.type"></span>
              </div>
              <div class="text-sm text-slate-200" x-text="t.title"></div>
              <div class="text-[11px] text-slate-500 truncate" x-text="t.detail"></div>
            </div>
          </template>
          <div x-show="timeline.length===0" class="text-slate-600 text-sm py-6">No timeline activity yet.</div>
        </div>
      </div>

      <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-5">
        <div class="text-xs uppercase tracking-widest text-slate-500 mb-3">Investigation notes</div>
        <div class="space-y-3 mb-4 max-h-72 overflow-y-auto">
          <template x-for="n in cs.notes || []">
            <div class="bg-slate-800/50 rounded-lg p-3">
              <div class="flex justify-between text-[11px] text-slate-500 mb-1"><span x-text="n.email || 'analyst'"></span><span x-text="n.created_at"></span></div>
              <div class="text-sm text-slate-200 whitespace-pre-wrap" x-text="n.body"></div>
            </div>
          </template>
          <div x-show="(cs.notes||[]).length===0" class="text-center text-slate-600 py-8 text-sm">No notes yet.</div>
        </div>
        <form @submit.prevent="addNote()" class="flex gap-2">
          <textarea x-model="newNote" rows="2" placeholder="Add a note…" class="flex-1 bg-slate-800 border border-slate-700 rounded-lg p-2 text-sm focus:border-cyan-500 focus:outline-none"></textarea>
          <button class="bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold px-4 rounded-lg text-sm">Post</button>
        </form>
      </div>

      <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-5">
        <div class="text-xs uppercase tracking-widest text-slate-500 mb-3">Evidence</div>
        <form @submit.prevent="uploadEvidence($event)" class="flex gap-2 items-center mb-3">
          <input type="file" name="file" class="text-xs">
          <button class="px-3 py-1.5 bg-slate-700 hover:bg-slate-600 rounded text-xs">Upload</button>
        </form>
        <div class="divide-y divide-slate-800">
          <template x-for="ev in cs.evidence || []">
            <div class="py-2 flex items-center justify-between text-xs">
              <div><div class="text-white" x-text="ev.filename"></div><div class="text-slate-500 font-mono" x-text="ev.sha256.substring(0,16) + '…'"></div></div>
              <div class="text-slate-400 font-mono" x-text="ev.size_bytes + ' B'"></div>
            </div>
          </template>
          <div x-show="(cs.evidence||[]).length===0" class="text-slate-600 text-sm text-center py-6">No evidence attached.</div>
        </div>
      </div>
    </div>

    <aside class="space-y-5">
      <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-5">
        <div class="text-xs uppercase tracking-widest text-slate-500 mb-3">Metadata</div>
        <dl class="text-sm space-y-2">
          <div class="flex justify-between"><dt class="text-slate-500">Opened</dt><dd class="text-slate-300 font-mono text-xs" x-text="cs.opened_at"></dd></div>
          <div class="flex justify-between"><dt class="text-slate-500">SLA due</dt><dd class="text-slate-300 font-mono text-xs" x-text="cs.sla_due_at"></dd></div>
          <div class="flex justify-between"><dt class="text-slate-500">TLP</dt><dd class="text-slate-300 uppercase" x-text="cs.tlp"></dd></div>
          <div class="flex justify-between"><dt class="text-slate-500">Priority</dt><dd class="text-slate-300" x-text="'P'+cs.priority"></dd></div>
        </dl>
      </div>

      <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-5">
        <div class="text-xs uppercase tracking-widest text-slate-500 mb-3">ATT&CK mapping</div>
        <div class="flex flex-wrap gap-1.5">
          <template x-for="(t,i) in attack" :key="i">
            <span class="px-2 py-0.5 rounded text-[10px] bg-slate-800 text-cyan-200" :title="t.tactic" x-text="t.technique + (t.count>1 ? ' ×'+t.count : '')"></span>
          </template>
          <span x-show="attack.length===0" class="text-slate-600 text-xs">No mapped techniques.</span>
        </div>
      </div>

      <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-5">
        <div class="text-xs uppercase tracking-widest text-slate-500 mb-3">Linked cases</div>
        <div class="space-y-2 mb-3">
          <template x-for="l in links" :key="l.id">
            <div class="flex items-center justify-between text-xs">
              <a :href="'/cases/'+l.id" class="text-cyan-300 hover:underline"><span x-text="'#'+l.number"></span> <span class="text-slate-300" x-text="l.title"></span></a>
              <span class="text-[10px] px-1.5 rounded bg-slate-800 text-slate-400" x-text="l.relation"></span>
            </div>
          </template>
          <div x-show="links.length===0" class="text-slate-600 text-xs">No linked cases.</div>
        </div>
        <form @submit.prevent="linkCase()" class="flex gap-1">
          <input x-model="linkId" placeholder="case id to link" class="flex-1 bg-slate-800 border border-slate-700 rounded px-2 py-1 text-[11px] font-mono">
          <select x-model="linkRel" class="bg-slate-800 border border-slate-700 rounded px-1 text-[11px]"><option>related</option><option>duplicate</option><option>parent</option><option>child</option></select>
          <button class="px-2 bg-slate-700 hover:bg-slate-600 rounded text-[11px]">Link</button>
        </form>
      </div>
    </aside>
  </div>
</div>

<script>
function caseDetail(id) {
  return {
    id, cs: {}, newNote: '', timeline: [], attack: [], links: [], linkId: '', linkRel: 'related',
    async load() {
      const r = await fetch('/api/v1/cases/'+id, {credentials:'same-origin'});
      this.cs = await r.json();
      this.loadExtras();
    },
    async loadExtras() {
      try {
        const [tl, at, lk] = await Promise.all([
          fetch('/api/v1/cases/'+id+'/timeline',{credentials:'same-origin'}),
          fetch('/api/v1/cases/'+id+'/attack',{credentials:'same-origin'}),
          fetch('/api/v1/cases/'+id+'/links',{credentials:'same-origin'}),
        ]);
        if (tl.ok) this.timeline = (await tl.json()).data || [];
        if (at.ok) this.attack = (await at.json()).data || [];
        if (lk.ok) this.links = (await lk.json()).data || [];
      } catch (e) {}
    },
    async linkCase() {
      if (!this.linkId.trim()) return;
      const r = await fetch('/api/v1/cases/'+id+'/link', {method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({linked_case_id:this.linkId.trim(), relation:this.linkRel})});
      if (r.ok) { this.linkId=''; this.loadExtras(); } else alert('Link failed.');
    },
    dotClass(t){ return ({alert:'bg-rose-400',event:'bg-slate-500',note:'bg-cyan-400',evidence:'bg-amber-400',case:'bg-emerald-400'})[t]||'bg-slate-500'; },
    dotText(t){ return ({alert:'bg-rose-500/15 text-rose-300',event:'bg-slate-700 text-slate-400',note:'bg-cyan-500/15 text-cyan-300',evidence:'bg-amber-500/15 text-amber-300',case:'bg-emerald-500/15 text-emerald-300'})[t]||'bg-slate-700 text-slate-400'; },
    async addNote() {
      if (!this.newNote.trim()) return;
      await fetch('/api/v1/cases/'+id+'/notes', {method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({body: this.newNote})});
      this.newNote = ''; this.load();
    },
    async updateField(k,v) {
      await fetch('/api/v1/cases/'+id, {method:'PATCH', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({[k]: v})});
    },
    async uploadEvidence(e) {
      const fd = new FormData(e.target);
      await fetch('/api/v1/cases/'+id+'/evidence', {method:'POST', body: fd, headers:{'x-csrf-token':window.CSRF}, credentials:'same-origin'});
      e.target.reset(); this.load();
    },
    sevClass(s) { return {CRITICAL:'bg-rose-500/20 text-rose-300 border border-rose-500/30',HIGH:'bg-amber-500/20 text-amber-300 border border-amber-500/30',MEDIUM:'bg-yellow-500/20 text-yellow-300 border border-yellow-500/30',LOW:'bg-sky-500/20 text-sky-300 border border-sky-500/30',INFO:'bg-slate-500/20 text-slate-300 border border-slate-500/30'}[s] || 'bg-slate-500/20 text-slate-300'; },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

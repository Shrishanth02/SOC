<?php
use Spectranox\Core\Auth;
Auth::requireAuth();
$pageTitle = 'Automation';
ob_start();
?>
<div x-data="pb()" x-init="load()" class="space-y-4">
  <div class="grid grid-cols-2 md:grid-cols-4 gap-3">
    <div class="bg-slate-900/60 border border-slate-800 rounded-xl p-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Playbooks</div><div class="text-2xl font-extrabold text-white mt-1" x-text="items.length"></div></div>
    <div class="bg-cyan-500/10 border border-cyan-500/30 rounded-xl p-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Enabled</div><div class="text-2xl font-extrabold text-cyan-300 mt-1" x-text="items.filter(p=>p.enabled).length"></div></div>
    <div class="bg-emerald-500/10 border border-emerald-500/30 rounded-xl p-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Runs (recent)</div><div class="text-2xl font-extrabold text-emerald-300 mt-1" x-text="runs.length"></div></div>
    <div class="bg-rose-500/10 border border-rose-500/30 rounded-xl p-3"><div class="text-[10px] uppercase tracking-widest text-slate-500">Failed</div><div class="text-2xl font-extrabold text-rose-300 mt-1" x-text="runs.filter(r=>r.status==='failed').length"></div></div>
  </div>

  <div class="bg-slate-900/60 border border-slate-800 rounded-xl">
    <div class="border-b border-slate-800 flex items-center">
      <button @click="tab='catalog'" :class="tab==='catalog' ? 'text-cyan-400 border-b-2 border-cyan-400' : 'text-slate-400 hover:text-white border-b-2 border-transparent'" class="px-5 py-3 text-sm font-semibold">Playbooks</button>
      <button @click="tab='runs'" :class="tab==='runs' ? 'text-cyan-400 border-b-2 border-cyan-400' : 'text-slate-400 hover:text-white border-b-2 border-transparent'" class="px-5 py-3 text-sm font-semibold">Run history</button>
      <div class="flex-1"></div>
      <button @click="newPb()" class="mr-3 text-xs px-3 py-1.5 bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 border border-cyan-500/30 rounded font-bold">+ New playbook</button>
    </div>

    <div x-show="tab === 'catalog'" class="p-4 grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
      <template x-for="p in items" :key="p.id">
        <div class="bg-slate-900/80 border border-slate-800 rounded-lg p-4 hover:border-slate-700">
          <div class="flex items-start justify-between mb-2">
            <div class="font-bold text-white" x-text="p.name"></div>
            <button @click="toggle(p)"><span :class="p.enabled ? 'bg-emerald-500/20 text-emerald-300' : 'bg-slate-700 text-slate-400'" class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" x-text="p.enabled ? 'ON' : 'OFF'"></span></button>
          </div>
          <div class="text-[11px] text-slate-400 mb-3 min-h-[40px]" x-text="p.description"></div>
          <div class="flex items-center justify-between text-[10px] text-slate-500">
            <span><span class="text-cyan-400" x-text="stepCount(p)"></span> steps</span>
            <span x-text="triggerType(p)"></span>
          </div>
          <div class="flex gap-2 mt-3">
            <button @click="runPb(p.id)" class="flex-1 inline-flex items-center justify-center gap-1.5 text-[10px] px-2 py-1.5 bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 border border-cyan-500/30 rounded font-bold"><svg viewBox="0 0 24 24" class="w-3 h-3" fill="currentColor"><path d="M8 5v14l11-7z"/></svg>Run</button>
            <button @click="editPb(p)" class="flex-1 text-[10px] px-2 py-1.5 bg-slate-700 hover:bg-slate-600 text-slate-200 border border-slate-600 rounded">Edit</button>
            <button @click="del(p)" class="text-[10px] px-2 py-1.5 bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 border border-rose-500/30 rounded">Del</button>
          </div>
        </div>
      </template>
      <div x-show="items.length === 0" class="col-span-full text-center py-12 text-slate-500">No playbooks yet. <button @click="newPb()" class="text-cyan-400 hover:underline text-xs">Create one →</button></div>
    </div>

    <div x-show="tab === 'runs'" class="p-4">
      <table class="w-full text-sm">
        <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500"><tr><th class="text-left px-3 py-2">Playbook</th><th>Status</th><th>Triggered by</th><th class="text-right pr-3">Started</th></tr></thead>
        <tbody class="divide-y divide-slate-800">
          <template x-for="r in runs" :key="r.id">
            <tr class="hover:bg-slate-800/30">
              <td class="px-3 py-2 font-semibold text-white" x-text="r.playbook_name || '—'"></td>
              <td><span :class="statusClass(r.status)" class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" x-text="r.status"></span></td>
              <td class="text-[11px] text-slate-400" x-text="r.triggered_by || 'system'"></td>
              <td class="text-right pr-3 text-[11px] font-mono text-slate-500" x-text="r.started_at || r.created_at"></td>
            </tr>
          </template>
          <tr x-show="runs.length === 0"><td colspan="4" class="text-center py-8 text-slate-500">No runs yet.</td></tr>
        </tbody>
      </table>
    </div>
  </div>

  <!-- ───────── Visual builder ───────── -->
  <div x-show="builder.open" x-cloak class="fixed inset-0 z-50 flex">
    <div class="absolute inset-0 bg-black/60" @click="builder.open=false"></div>
    <div class="ml-auto relative w-full max-w-3xl h-full bg-slate-950 border-l border-slate-800 overflow-y-auto">
      <div class="sticky top-0 bg-slate-950/95 border-b border-slate-800 px-5 py-3 flex items-center gap-2 z-10">
        <h2 class="text-sm font-bold text-white" x-text="builder.id ? 'Edit playbook' : 'New playbook'"></h2>
        <div class="flex-1"></div>
        <button @click="builder.open=false" class="text-xs px-3 py-1.5 bg-slate-800 text-slate-300 border border-slate-700 rounded">Cancel</button>
        <button @click="save()" class="text-xs px-3 py-1.5 bg-cyan-500 text-slate-950 font-bold rounded">Save</button>
      </div>

      <div class="p-5 space-y-4">
        <div class="grid grid-cols-2 gap-3">
          <div><label class="text-[10px] uppercase tracking-widest text-slate-500">Name</label><input x-model="builder.name" class="w-full mt-1 bg-slate-900 border border-slate-700 rounded px-3 py-2 text-sm"></div>
          <div class="flex items-end gap-2"><label class="flex items-center gap-2 text-xs text-slate-300"><input type="checkbox" x-model="builder.enabled" class="accent-cyan-500"> Enabled</label></div>
        </div>
        <div><label class="text-[10px] uppercase tracking-widest text-slate-500">Description</label><input x-model="builder.description" class="w-full mt-1 bg-slate-900 border border-slate-700 rounded px-3 py-2 text-sm"></div>

        <!-- Trigger -->
        <div class="bg-slate-900/60 border border-slate-800 rounded-lg p-3">
          <div class="text-[10px] uppercase tracking-widest text-slate-500 mb-2">Trigger</div>
          <div class="flex items-center gap-2">
            <select x-model="builder.triggerType" class="bg-slate-800 border border-slate-700 rounded px-2 py-1.5 text-xs"><option value="manual">Manual</option><option value="alert">On alert</option></select>
            <template x-if="builder.triggerType==='alert'">
              <div class="flex items-center gap-1 flex-wrap">
                <span class="text-[10px] text-slate-500">severity in:</span>
                <template x-for="sev in ['CRITICAL','HIGH','MEDIUM','LOW']" :key="sev">
                  <label class="text-[10px] flex items-center gap-1 px-1.5 py-0.5 bg-slate-800 rounded"><input type="checkbox" :value="sev" x-model="builder.severities" class="accent-cyan-500"><span x-text="sev"></span></label>
                </template>
              </div>
            </template>
          </div>
        </div>

        <!-- Steps -->
        <div class="space-y-2">
          <div class="flex items-center gap-2">
            <div class="text-[10px] uppercase tracking-widest text-slate-500">Steps (run top-to-bottom)</div>
            <div class="flex-1"></div>
            <select x-model="addAction" class="bg-slate-800 border border-slate-700 rounded px-2 py-1 text-xs">
              <option value="">+ add action…</option>
              <template x-for="a in catalog" :key="a.id"><option :value="a.id" x-text="a.category+': '+a.label"></option></template>
            </select>
            <button @click="addStep()" class="text-xs px-2 py-1 bg-cyan-500/20 text-cyan-300 border border-cyan-500/30 rounded">Add</button>
          </div>

          <template x-for="(step, idx) in builder.steps" :key="step._k">
            <div class="bg-slate-900/80 border border-slate-800 rounded-lg p-3">
              <div class="flex items-center gap-2 mb-2">
                <span class="text-[10px] font-mono text-slate-500" x-text="'s'+(idx+1)"></span>
                <span class="text-sm font-semibold text-cyan-300" x-text="labelFor(step.action)"></span>
                <span class="text-[10px] px-1.5 rounded bg-slate-800 text-slate-400" x-text="categoryFor(step.action)"></span>
                <div class="flex-1"></div>
                <button @click="move(idx,-1)" :disabled="idx===0" class="text-slate-400 disabled:opacity-30 px-1">▲</button>
                <button @click="move(idx,1)" :disabled="idx===builder.steps.length-1" class="text-slate-400 disabled:opacity-30 px-1">▼</button>
                <button @click="builder.steps.splice(idx,1)" class="text-rose-400 px-1">✕</button>
              </div>
              <div class="grid grid-cols-2 gap-2">
                <template x-for="inp in inputsFor(step.action)" :key="inp">
                  <div>
                    <label class="text-[9px] uppercase tracking-widest text-slate-600" x-text="inp"></label>
                    <input x-model="step.input[inp]" :placeholder="hint(inp)" class="w-full bg-slate-950 border border-slate-700 rounded px-2 py-1 text-[11px] font-mono text-slate-200">
                  </div>
                </template>
              </div>
              <label class="flex items-center gap-1.5 text-[10px] text-slate-400 mt-2"><input type="checkbox" x-model="step.stop_on_failure" class="accent-rose-500"> stop playbook if this step fails</label>
            </div>
          </template>
          <div x-show="builder.steps.length===0" class="text-center py-6 text-slate-500 text-xs border border-dashed border-slate-700 rounded-lg">No steps yet — add an action above.</div>
        </div>
      </div>
    </div>
  </div>

  <div x-show="toast" x-transition class="fixed bottom-4 right-4 bg-slate-800 border border-slate-700 text-slate-200 px-4 py-2 rounded shadow text-xs" x-text="toast"></div>
</div>

<script>
function pb() {
  return {
    tab: 'catalog', items: [], runs: [], catalog: [], addAction: '', toast: '',
    builder: { open:false, id:null, name:'', description:'', enabled:false, triggerType:'manual', severities:['HIGH','CRITICAL'], steps:[] },
    async load() {
      try {
        const r = await fetch('/api/v1/playbooks',{credentials:'same-origin'}); const j = r.ok?await r.json():{};
        this.items = j.playbooks || []; this.runs = j.recent_runs || [];
        const c = await fetch('/api/v1/playbooks/catalog',{credentials:'same-origin'}); if(c.ok) this.catalog = (await c.json()).actions || [];
      } catch (e) {}
    },
    flash(m){ this.toast=m; clearTimeout(this._t); this._t=setTimeout(()=>this.toast='',2500); },
    stepCount(p){ try{ return (JSON.parse(p.graph_json||'[]')||[]).length; }catch{ return 0; } },
    triggerType(p){ try{ return (JSON.parse(p.trigger_json||'{}').type)||'manual'; }catch{ return 'manual'; } },
    actionMeta(id){ return this.catalog.find(a=>a.id===id) || {label:id, category:'', inputs:[]}; },
    labelFor(id){ return this.actionMeta(id).label; },
    categoryFor(id){ return this.actionMeta(id).category; },
    inputsFor(id){ return this.actionMeta(id).inputs || []; },
    hint(inp){ return ({ip:'${alert.entities.ips.0}',asset_id:'${alert.asset_id}',message:'${alert.title}',username:'${alert.entities.users.0}',value:'${alert.entities.ips.0}'})[inp] || ''; },

    newPb(){ this.builder = { open:true, id:null, name:'', description:'', enabled:false, triggerType:'manual', severities:['HIGH','CRITICAL'], steps:[] }; },
    async editPb(p){
      const r = await fetch('/api/v1/playbooks/'+p.id,{credentials:'same-origin'}); const full = r.ok?await r.json():p;
      let graph=[], trig={};
      try{ graph = JSON.parse(full.graph_json||'[]')||[]; }catch{}
      try{ trig = JSON.parse(full.trigger_json||'{}')||{}; }catch{}
      this.builder = {
        open:true, id:full.id, name:full.name, description:full.description||'', enabled:!!full.enabled,
        triggerType: trig.type||'manual', severities: (trig.filter&&trig.filter.severity)||['HIGH','CRITICAL'],
        steps: graph.map((s,i)=>({ _k:i+'-'+Math.random(), action:s.action, input:s.input||{}, stop_on_failure:!!s.stop_on_failure })),
      };
    },
    addStep(){ if(!this.addAction)return; this.builder.steps.push({ _k:Date.now()+'-'+Math.random(), action:this.addAction, input:{}, stop_on_failure:false }); this.addAction=''; },
    move(idx,dir){ const t=idx+dir; if(t<0||t>=this.builder.steps.length)return; const s=this.builder.steps; [s[idx],s[t]]=[s[t],s[idx]]; },

    payload(){
      const graph = this.builder.steps.map((s,i)=>({ id:'s'+(i+1), action:s.action, input:s.input, stop_on_failure:s.stop_on_failure }));
      const trigger = this.builder.triggerType==='alert'
        ? { type:'alert', filter:{ severity:this.builder.severities } }
        : { type:'manual' };
      return { name:this.builder.name, description:this.builder.description, enabled:this.builder.enabled, trigger, graph };
    },
    async save(){
      if(!this.builder.name){ alert('Name is required'); return; }
      const body = this.payload();
      const url = this.builder.id ? '/api/v1/playbooks/'+this.builder.id : '/api/v1/playbooks';
      const method = this.builder.id ? 'PUT' : 'POST';
      const r = await fetch(url,{method,headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF},credentials:'same-origin',body:JSON.stringify(body)});
      if(r.ok){ this.builder.open=false; this.flash('Saved'); this.load(); } else alert('Save failed: '+r.status);
    },
    async runPb(id){ if(!confirm('Run this playbook now?'))return; const r=await fetch('/api/v1/playbooks/'+id+'/run',{method:'POST',headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF},credentials:'same-origin',body:'{}'}); this.flash(r.ok?'Run executed':'Run failed'); this.load(); },
    async toggle(p){ const r=await fetch('/api/v1/playbooks/'+p.id+'/toggle',{method:'POST',headers:{'x-csrf-token':window.CSRF},credentials:'same-origin'}); if(r.ok){ const j=await r.json(); p.enabled=j.enabled; } },
    async del(p){ if(!confirm('Delete playbook "'+p.name+'"?'))return; const r=await fetch('/api/v1/playbooks/'+p.id,{method:'DELETE',headers:{'x-csrf-token':window.CSRF},credentials:'same-origin'}); if(r.ok){ this.flash('Deleted'); this.load(); } },
    statusClass(s){ return {running:'bg-cyan-500/20 text-cyan-300',completed:'bg-emerald-500/20 text-emerald-300',succeeded:'bg-emerald-500/20 text-emerald-300',failed:'bg-rose-500/20 text-rose-300',queued:'bg-amber-500/20 text-amber-300'}[s]||'bg-slate-700 text-slate-300'; },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

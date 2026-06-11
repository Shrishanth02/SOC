<?php
use Spectranox\Core\Auth;
Auth::requireAuth();
$pageTitle = 'Account Security';
ob_start();
?>
<div x-data="securityCenter()" x-init="init()" class="space-y-6 max-w-5xl">

  <!-- ───────── Passkeys ───────── -->
  <section class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
    <div class="flex items-center gap-2 px-4 py-3 border-b border-slate-800">
      <svg viewBox="0 0 24 24" class="w-4 h-4 text-cyan-300" fill="none" stroke="currentColor" stroke-width="2"><path d="M15 7a4 4 0 11-7.999.001A4 4 0 0115 7z"/><path d="M11 11l-7 7v4h4l1-1v-2h2v-2h2l3-3"/></svg>
      <div class="text-sm font-semibold text-white">Passkeys</div>
      <span class="text-[10px] text-slate-500">— phishing-resistant sign-in (WebAuthn / FIDO2)</span>
      <div class="flex-1"></div>
      <button @click="addPasskey()" :disabled="busy" class="text-xs px-3 py-1.5 bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-300 border border-cyan-500/30 rounded font-bold disabled:opacity-40">+ Add passkey</button>
    </div>
    <table class="w-full text-sm">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500"><tr>
        <th class="text-left px-4 py-2.5">Label</th><th class="text-left">Authenticator</th>
        <th class="text-center">Uses</th><th>Last used</th><th>Added</th><th class="text-right pr-4">Actions</th>
      </tr></thead>
      <tbody class="divide-y divide-slate-800">
        <template x-for="c in passkeys" :key="c.id">
          <tr class="hover:bg-slate-800/30">
            <td class="px-4 py-2.5 font-semibold text-white" x-text="c.label || 'passkey'"></td>
            <td class="text-[11px] font-mono text-slate-400" x-text="c.aaguid || '—'"></td>
            <td class="text-center text-slate-300" x-text="c.sign_count"></td>
            <td class="text-[11px] font-mono text-slate-500" x-text="c.last_used_at ? c.last_used_at.substring(0,16) : 'never'"></td>
            <td class="text-[11px] font-mono text-slate-500" x-text="(c.created_at||'').substring(0,10)"></td>
            <td class="text-right pr-4">
              <button @click="delPasskey(c)" class="text-[10px] px-2 py-1 bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 border border-rose-500/30 rounded">Remove</button>
            </td>
          </tr>
        </template>
        <tr x-show="passkeys.length === 0"><td colspan="6" class="text-center py-8 text-slate-500">No passkeys yet. Add one for passwordless, phishing-resistant sign-in.</td></tr>
      </tbody>
    </table>
  </section>

  <!-- ───────── Active sessions ───────── -->
  <section class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
    <div class="flex items-center gap-2 px-4 py-3 border-b border-slate-800">
      <svg viewBox="0 0 24 24" class="w-4 h-4 text-cyan-300" fill="none" stroke="currentColor" stroke-width="2"><path d="M9 17v-6h13M9 17H4V5a2 2 0 012-2h11a2 2 0 012 2v6"/></svg>
      <div class="text-sm font-semibold text-white">Active sessions</div>
      <span class="text-[10px] text-slate-500">— devices currently signed in to your account</span>
      <div class="flex-1"></div>
      <button @click="revokeOthers()" class="text-xs px-3 py-1.5 bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 border border-rose-500/30 rounded font-bold">Sign out all other sessions</button>
    </div>
    <table class="w-full text-sm">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500"><tr>
        <th class="text-left px-4 py-2.5">Device</th><th class="text-left">IP / Location</th>
        <th class="text-center">Risk</th><th class="text-center">MFA</th><th>Last seen</th><th class="text-right pr-4">Actions</th>
      </tr></thead>
      <tbody class="divide-y divide-slate-800">
        <template x-for="s in sessions" :key="s.id">
          <tr class="hover:bg-slate-800/30" :class="s.current && 'bg-cyan-500/5'">
            <td class="px-4 py-2.5">
              <div class="text-slate-200 text-[12px] truncate max-w-[280px]" x-text="s.user_agent || 'unknown device'"></div>
              <div x-show="s.current" class="text-[10px] text-cyan-400 font-bold">THIS DEVICE</div>
            </td>
            <td class="text-[11px] font-mono text-slate-400">
              <span x-text="s.ip_address || '—'"></span>
              <span class="text-slate-500" x-text="s.geo_country ? (' · ' + s.geo_country) : ''"></span>
            </td>
            <td class="text-center">
              <span class="px-2 py-0.5 rounded text-[10px] font-bold"
                    :class="Number(s.risk_score) >= 35 ? 'bg-amber-500/15 text-amber-300' : 'bg-slate-700/40 text-slate-400'"
                    x-text="Number(s.risk_score).toFixed(0)"></span>
            </td>
            <td class="text-center" x-text="Number(s.mfa_satisfied) ? '✓' : '—'"></td>
            <td class="text-[11px] font-mono text-slate-500" x-text="(s.last_seen_at||'').substring(0,16)"></td>
            <td class="text-right pr-4">
              <button x-show="!s.current" @click="revoke(s)" class="text-[10px] px-2 py-1 bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 border border-rose-500/30 rounded">Revoke</button>
              <span x-show="s.current" class="text-[10px] text-slate-600">current</span>
            </td>
          </tr>
        </template>
        <tr x-show="sessions.length === 0"><td colspan="6" class="text-center py-8 text-slate-500">No active sessions recorded.</td></tr>
      </tbody>
    </table>
  </section>

  <!-- ───────── My security events ───────── -->
  <section class="bg-slate-900/60 border border-slate-800 rounded-xl overflow-hidden">
    <div class="flex items-center gap-2 px-4 py-3 border-b border-slate-800">
      <svg viewBox="0 0 24 24" class="w-4 h-4 text-cyan-300" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 8v4l3 2M3 12a9 9 0 1018 0 9 9 0 00-18 0z"/></svg>
      <div class="text-sm font-semibold text-white">Recent sign-in activity</div>
      <span class="text-[10px] text-slate-500">— last 50 authentication events on your account</span>
    </div>
    <table class="w-full text-sm">
      <thead class="bg-slate-900/80 text-[10px] uppercase tracking-widest text-slate-500"><tr>
        <th class="text-left px-4 py-2.5">When</th><th class="text-left">Outcome</th>
        <th class="text-left">IP / Location</th><th class="text-center">Risk</th><th class="text-left">Factors</th>
      </tr></thead>
      <tbody class="divide-y divide-slate-800">
        <template x-for="(h,i) in history" :key="i">
          <tr class="hover:bg-slate-800/30">
            <td class="px-4 py-2.5 text-[11px] font-mono text-slate-500" x-text="(h.occurred_at||'').substring(0,19)"></td>
            <td><span class="px-2 py-0.5 rounded text-[10px] font-bold uppercase" :class="outcomeClass(h.outcome)" x-text="h.outcome"></span></td>
            <td class="text-[11px] font-mono text-slate-400"><span x-text="h.ip_address || '—'"></span><span class="text-slate-500" x-text="h.geo_country ? (' · ' + h.geo_country) : ''"></span></td>
            <td class="text-center" x-text="Number(h.risk_score).toFixed(0)"></td>
            <td class="text-[10px] text-slate-400 font-mono" x-text="factorList(h.risk_factors)"></td>
          </tr>
        </template>
        <tr x-show="history.length === 0"><td colspan="5" class="text-center py-8 text-slate-500">No sign-in activity recorded yet.</td></tr>
      </tbody>
    </table>
  </section>

  <div x-show="toast" x-transition class="fixed bottom-4 right-4 bg-slate-800 border border-slate-700 text-slate-200 px-4 py-2 rounded shadow text-xs" x-text="toast"></div>
</div>

<script>
// base64url <-> ArrayBuffer helpers for the WebAuthn browser API.
function b64urlToBuf(s){ s=s.replace(/-/g,'+').replace(/_/g,'/'); const pad=s.length%4; if(pad)s+='='.repeat(4-pad); const bin=atob(s); const buf=new Uint8Array(bin.length); for(let i=0;i<bin.length;i++)buf[i]=bin.charCodeAt(i); return buf.buffer; }
function bufToB64url(buf){ const bytes=new Uint8Array(buf); let bin=''; for(let i=0;i<bytes.length;i++)bin+=String.fromCharCode(bytes[i]); return btoa(bin).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,''); }

function securityCenter() {
  return {
    passkeys: [], sessions: [], history: [], toast: '', busy: false,
    async init() { await Promise.all([this.loadPasskeys(), this.loadSessions(), this.loadHistory()]); },
    flash(m){ this.toast=m; clearTimeout(this._t); this._t=setTimeout(()=>this.toast='',2500); },
    outcomeClass(o){ return ({success:'bg-emerald-500/15 text-emerald-300',failure:'bg-rose-500/15 text-rose-300',denied:'bg-rose-500/20 text-rose-300',mfa_required:'bg-amber-500/15 text-amber-300',step_up:'bg-amber-500/15 text-amber-300'})[o] || 'bg-slate-700/40 text-slate-400'; },
    factorList(f){ try{ const o=typeof f==='string'?JSON.parse(f):f; if(!o)return ''; return Object.keys(o).join(', '); }catch{ return ''; } },

    async loadPasskeys(){ const r=await fetch('/api/v1/webauthn/credentials',{credentials:'same-origin'}); if(r.ok){ this.passkeys=(await r.json()).credentials||[]; } },
    async loadSessions(){ const r=await fetch('/api/v1/sessions',{credentials:'same-origin'}); if(r.ok){ this.sessions=(await r.json()).sessions||[]; } },
    async loadHistory(){ const r=await fetch('/api/v1/sessions/history',{credentials:'same-origin'}); if(r.ok){ this.history=(await r.json()).history||[]; } },

    async addPasskey(){
      if(!window.PublicKeyCredential){ alert('This browser does not support passkeys.'); return; }
      this.busy=true;
      try{
        const optsRes=await fetch('/api/v1/webauthn/register/options',{method:'POST',headers:{'x-csrf-token':window.CSRF},credentials:'same-origin'});
        if(!optsRes.ok){ throw new Error('options '+optsRes.status); }
        const opts=await optsRes.json();
        opts.challenge=b64urlToBuf(opts.challenge);
        opts.user.id=b64urlToBuf(opts.user.id);
        (opts.excludeCredentials||[]).forEach(c=>c.id=b64urlToBuf(c.id));
        const cred=await navigator.credentials.create({publicKey:opts});
        const label=prompt('Name this passkey (e.g. "MacBook Touch ID"):')||'passkey';
        const payload={ label, credential:{
          id:cred.id, rawId:bufToB64url(cred.rawId), type:cred.type,
          transports:(cred.response.getTransports&&cred.response.getTransports())||[],
          response:{ clientDataJSON:bufToB64url(cred.response.clientDataJSON), attestationObject:bufToB64url(cred.response.attestationObject) }
        }};
        const vr=await fetch('/api/v1/webauthn/register/verify',{method:'POST',headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF},credentials:'same-origin',body:JSON.stringify(payload)});
        const j=await vr.json();
        if(vr.ok&&j.ok){ this.flash('Passkey added'); this.loadPasskeys(); } else { alert('Could not register passkey: '+(j.error||vr.status)); }
      }catch(e){ if(e.name!=='NotAllowedError') alert('Passkey registration failed: '+e.message); }
      finally{ this.busy=false; }
    },
    async delPasskey(c){
      if(!confirm('Remove this passkey? You will no longer be able to sign in with it.'))return;
      const r=await fetch('/api/v1/webauthn/credentials/'+encodeURIComponent(c.id)+'/delete',{method:'POST',headers:{'x-csrf-token':window.CSRF},credentials:'same-origin'});
      const j=r.ok?await r.json():{}; if((j.deleted??0)>0){ this.flash('Passkey removed'); this.loadPasskeys(); } else alert('Remove failed.');
    },
    async revoke(s){
      const r=await fetch('/api/v1/sessions/'+encodeURIComponent(s.id)+'/revoke',{method:'POST',headers:{'x-csrf-token':window.CSRF},credentials:'same-origin'});
      if(r.ok){ this.flash('Session revoked'); this.loadSessions(); } else alert('Revoke failed.');
    },
    async revokeOthers(){
      if(!confirm('Sign out every other device? They will need to log in again.'))return;
      const r=await fetch('/api/v1/sessions/revoke-others',{method:'POST',headers:{'x-csrf-token':window.CSRF},credentials:'same-origin'});
      const j=r.ok?await r.json():{}; this.flash('Revoked '+(j.revoked??0)+' session(s)'); this.loadSessions();
    },
  };
}
</script>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/app.php';

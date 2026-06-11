<?php
use Spectranox\Core\{Csrf};
$pageTitle = 'Sign in';
// Which SSO providers are configured?
$sso = [
  'google'    => (bool)env('SSO_GOOGLE_CLIENT_ID', ''),
  'microsoft' => (bool)env('SSO_MICROSOFT_CLIENT_ID', ''),
  'okta'      => (bool)(env('SSO_OKTA_CLIENT_ID', '') && env('SSO_OKTA_DOMAIN', '')),
];
$anySso = in_array(true, $sso, true);
ob_start();
?>
<?php $err = $_GET['error'] ?? null; ?>
<?php if ($err): ?>
  <div class="mb-4 px-3 py-2 rounded bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs text-center">
    <?= htmlspecialchars(match ($err) {
      'invalid_credentials' => 'Invalid username or password.',
      'too_many_attempts'   => 'Too many attempts. Try again in 5 min.',
      'csrf_failed'         => 'Session expired. Please retry.',
      'sso_no_account'      => 'No Spectranox account for that email. Ask your admin to add you first.',
      'sso_not_configured'  => 'That SSO provider is not configured yet.',
      'sso_no_email'        => 'SSO did not return an email address.',
      'sso_state', 'sso_token', 'sso_provider' => 'SSO sign-in failed. Please try again.',
      default               => 'Login failed: ' . $err,
    }) ?>
  </div>
<?php endif; ?>

<form method="POST" action="/login" class="bg-slate-900/60 border border-slate-800 rounded-xl p-6 backdrop-blur space-y-4">
  <input type="hidden" name="_csrf" value="<?= htmlspecialchars(Csrf::token(), ENT_QUOTES) ?>">
  <div>
    <label class="block text-xs uppercase tracking-widest text-slate-500 mb-1">Email or username</label>
    <input name="username" autofocus required autocomplete="username"
           class="w-full bg-slate-800 border border-slate-700 rounded-lg px-3 py-2 text-sm focus:border-cyan-500 focus:outline-none">
  </div>
  <div>
    <label class="block text-xs uppercase tracking-widest text-slate-500 mb-1">Password</label>
    <input type="password" name="password" required autocomplete="current-password"
           class="w-full bg-slate-800 border border-slate-700 rounded-lg px-3 py-2 text-sm focus:border-cyan-500 focus:outline-none">
  </div>
  <button class="w-full bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold py-2.5 rounded-lg text-sm">
    Sign in
  </button>
</form>

<div id="passkeyError" class="mt-3 hidden px-3 py-2 rounded bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs text-center"></div>
<button type="button" id="passkeyBtn" onclick="signInWithPasskey()"
        class="mt-3 w-full flex items-center justify-center gap-2 bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 font-semibold py-2.5 rounded-lg text-sm">
  <svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M15 7a4 4 0 11-7.999.001A4 4 0 0115 7z"/><path d="M11 11l-7 7v4h4l1-1v-2h2v-2h2l3-3"/></svg>
  Sign in with a passkey
</button>
<script>
(function(){ var b=document.getElementById('passkeyBtn'); if(b && !window.PublicKeyCredential) b.style.display='none'; })();
function b64urlToBuf(s){ s=s.replace(/-/g,'+').replace(/_/g,'/'); var pad=s.length%4; if(pad)s+='='.repeat(4-pad); var bin=atob(s),buf=new Uint8Array(bin.length); for(var i=0;i<bin.length;i++)buf[i]=bin.charCodeAt(i); return buf.buffer; }
function bufToB64url(buf){ var bytes=new Uint8Array(buf),bin=''; for(var i=0;i<bytes.length;i++)bin+=String.fromCharCode(bytes[i]); return btoa(bin).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,''); }
async function signInWithPasskey(){
  var errEl=document.getElementById('passkeyError'); errEl.classList.add('hidden');
  try{
    var username=(document.querySelector('input[name=username]')||{}).value||'';
    var optsRes=await fetch('/api/v1/webauthn/auth/options',{method:'POST',headers:{'Content-Type':'application/json'},credentials:'same-origin',body:JSON.stringify({username:username})});
    if(!optsRes.ok){ throw new Error('Could not start passkey sign-in.'); }
    var opts=await optsRes.json();
    opts.challenge=b64urlToBuf(opts.challenge);
    (opts.allowCredentials||[]).forEach(function(c){ c.id=b64urlToBuf(c.id); });
    var assertion=await navigator.credentials.get({publicKey:opts});
    var payload={ credential:{
      id:assertion.id, rawId:bufToB64url(assertion.rawId), type:assertion.type,
      response:{
        clientDataJSON:bufToB64url(assertion.response.clientDataJSON),
        authenticatorData:bufToB64url(assertion.response.authenticatorData),
        signature:bufToB64url(assertion.response.signature),
        userHandle:assertion.response.userHandle?bufToB64url(assertion.response.userHandle):null
      }
    }};
    var vr=await fetch('/api/v1/webauthn/auth/verify',{method:'POST',headers:{'Content-Type':'application/json'},credentials:'same-origin',body:JSON.stringify(payload)});
    var j=await vr.json();
    if(vr.ok&&j.ok){ window.location=j.redirect||'/dashboard'; }
    else { errEl.textContent='Passkey sign-in failed. Try your password instead.'; errEl.classList.remove('hidden'); }
  }catch(e){ if(e&&e.name==='NotAllowedError')return; errEl.textContent=(e&&e.message)||'Passkey sign-in failed.'; errEl.classList.remove('hidden'); }
}
</script>

<?php if ($anySso): ?>
  <div class="flex items-center gap-3 my-5">
    <div class="flex-1 h-px bg-slate-800"></div>
    <span class="text-[10px] uppercase tracking-widest text-slate-600">or continue with</span>
    <div class="flex-1 h-px bg-slate-800"></div>
  </div>
  <div class="space-y-2">
    <?php if ($sso['google']): ?>
      <a href="/api/auth/sso.php?go=google" class="flex items-center justify-center gap-3 w-full bg-white hover:bg-slate-100 text-slate-800 font-semibold py-2.5 rounded-lg text-sm">
        <svg class="w-4 h-4" viewBox="0 0 24 24"><path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92a5.06 5.06 0 0 1-2.2 3.32v2.77h3.57c2.08-1.92 3.27-4.74 3.27-8.1z"/><path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84A11 11 0 0 0 12 23z"/><path fill="#FBBC05" d="M5.84 14.1a6.6 6.6 0 0 1 0-4.2V7.06H2.18a11 11 0 0 0 0 9.88l3.66-2.84z"/><path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1A11 11 0 0 0 2.18 7.06l3.66 2.84C6.71 7.3 9.14 5.38 12 5.38z"/></svg>
        Sign in with Google
      </a>
    <?php endif; ?>
    <?php if ($sso['microsoft']): ?>
      <a href="/api/auth/sso.php?go=microsoft" class="flex items-center justify-center gap-3 w-full bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 font-semibold py-2.5 rounded-lg text-sm">
        <svg class="w-4 h-4" viewBox="0 0 23 23"><path fill="#f25022" d="M1 1h10v10H1z"/><path fill="#7fba00" d="M12 1h10v10H12z"/><path fill="#00a4ef" d="M1 12h10v10H1z"/><path fill="#ffb900" d="M12 12h10v10H12z"/></svg>
        Sign in with Microsoft
      </a>
    <?php endif; ?>
    <?php if ($sso['okta']): ?>
      <a href="/api/auth/sso.php?go=okta" class="flex items-center justify-center gap-3 w-full bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 font-semibold py-2.5 rounded-lg text-sm">
        <svg class="w-4 h-4" viewBox="0 0 24 24" fill="#007dc1"><path d="M12 5a7 7 0 100 14 7 7 0 000-14zm0 10.5A3.5 3.5 0 1112 8.5a3.5 3.5 0 010 7z"/></svg>
        Sign in with Okta
      </a>
    <?php endif; ?>
  </div>
<?php endif; ?>

<p class="text-[11px] text-slate-500 text-center pt-4">
  Protected by MFA, SSO, RBAC, and audit logging.
</p>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/auth.php';

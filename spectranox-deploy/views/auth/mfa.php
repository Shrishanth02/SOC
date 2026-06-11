<?php
use Spectranox\Core\Csrf;
$pageTitle = 'MFA';
ob_start();
?>
<form method="POST" action="/mfa/verify" class="bg-slate-900/60 border border-slate-800 rounded-xl p-6 space-y-4">
  <input type="hidden" name="_csrf" value="<?= htmlspecialchars(Csrf::token(), ENT_QUOTES) ?>">
  <p class="text-sm text-slate-400">Enter the 6-digit code from your authenticator app.</p>
  <input name="code" inputmode="numeric" maxlength="6" autofocus required pattern="\d{6}"
         class="w-full text-center text-2xl tracking-[0.5em] font-mono bg-slate-800 border border-slate-700 rounded-lg px-3 py-3">
  <button class="w-full bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold py-2.5 rounded-lg text-sm">Verify</button>
</form>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/auth.php';

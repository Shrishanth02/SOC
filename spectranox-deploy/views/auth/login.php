<?php
use Spectranox\Core\{Csrf, Http\View};
$pageTitle = 'Sign in';
ob_start();
?>
<?php $err = $_GET['error'] ?? null; ?>
<?php if ($err): ?>
  <div class="mb-4 px-3 py-2 rounded bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs text-center">
    <?= htmlspecialchars(match ($err) {
      'invalid_credentials' => 'Invalid username or password.',
      'too_many_attempts'   => 'Too many attempts. Try again in 5 min.',
      'csrf_failed'         => 'Session expired. Please retry.',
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
  <p class="text-[11px] text-slate-500 text-center pt-2">
    Protected by MFA, RBAC, audit logging.
  </p>
</form>
<?php
$_content = ob_get_clean();
include BASE_PATH . '/views/layouts/auth.php';

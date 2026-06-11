<?php use Spectranox\Core\Csrf; ?><!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="csrf-token" content="<?= htmlspecialchars(Csrf::token(), ENT_QUOTES) ?>">
<title><?= htmlspecialchars($pageTitle ?? 'Sign in') ?> · Spectranox</title>
<link rel="stylesheet" href="/public/assets/css/app.css">
</head>
<body class="bg-slate-950 text-slate-200 min-h-screen grid place-items-center"
      style="background-image:radial-gradient(ellipse at top, rgba(34,211,238,0.07), transparent 50%),radial-gradient(ellipse at bottom, rgba(168,85,247,0.05), transparent 50%);">
<div class="w-full max-w-sm p-8">
  <div class="flex items-center gap-3 justify-center mb-8">
    <div class="w-10 h-10 rounded-lg bg-gradient-to-br from-cyan-500 to-fuchsia-500 grid place-items-center">
      <svg viewBox="0 0 24 24" class="w-6 h-6 text-slate-950" fill="currentColor"><path d="M12 2L3 6v6c0 5 3.8 9.7 9 10 5.2-.3 9-5 9-10V6l-9-4z"/></svg>
    </div>
    <div>
      <div class="text-xl font-bold text-white tracking-tight">Spectranox</div>
      <div class="text-[10px] text-slate-500 uppercase tracking-widest">Unified SOC Platform</div>
    </div>
  </div>
  <?= $_content ?? '' ?>
</div>
</body>
</html>

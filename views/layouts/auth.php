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
    <img src="/public/assets/logo.ico" alt="Spectranox" class="w-10 h-10 rounded-lg object-contain">

    <div>
      <div class="text-xl font-bold text-white tracking-tight">Spectranox</div>
      <div class="text-[10px] text-slate-500 uppercase tracking-widest">Unified SOC Platform</div>
    </div>
  </div>
  <?= $_content ?? '' ?>
</div>
</body>
</html>

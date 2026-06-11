<?php
use Spectranox\Core\{Auth, Csrf, Tenant};
$user = Auth::user() ?? [];
$tenantId = Tenant::current();
$pageTitle = $pageTitle ?? 'Spectranox';
?><!doctype html>
<html lang="en" class="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="csrf-token" content="<?= htmlspecialchars(Csrf::token(), ENT_QUOTES) ?>">
<title><?= htmlspecialchars($pageTitle) ?> · Spectranox</title>
<link rel="stylesheet" href="/public/assets/css/app.css">
<script src="/public/assets/js/alpine.min.js" defer></script>
<script src="/public/assets/js/chart.min.js" defer></script>
</head>
<body class="bg-slate-950 text-slate-200 antialiased">
<div class="flex min-h-screen">

  <!-- Sidebar -->
  <aside class="w-60 bg-slate-900/80 border-r border-slate-800 flex flex-col">
    <div class="px-5 py-5 border-b border-slate-800">
      <div class="flex items-center gap-3">
        <div class="w-9 h-9 rounded-lg bg-gradient-to-br from-cyan-500 to-fuchsia-500 grid place-items-center">
          <svg viewBox="0 0 24 24" class="w-5 h-5 text-slate-950" fill="currentColor"><path d="M12 2L3 6v6c0 5 3.8 9.7 9 10 5.2-.3 9-5 9-10V6l-9-4z"/></svg>
        </div>
        <div>
          <div class="text-sm font-bold tracking-tight text-white">Spectranox</div>
          <div class="text-[10px] text-slate-500 uppercase tracking-widest">Unified SOC</div>
        </div>
      </div>
    </div>

    <nav class="flex-1 px-3 py-4 space-y-0.5 text-sm overflow-y-auto">
      <?php
      // Primary nav
      $primary = [
        ['/',            'Mission Control', 'M3 12l9-9 9 9v9a2 2 0 01-2 2h-4v-7H9v7H5a2 2 0 01-2-2z'],
        ['/alerts',      'Alerts',          'M12 9v3m0 4h.01M5 19h14a2 2 0 001.7-3l-7-12a2 2 0 00-3.4 0l-7 12a2 2 0 001.7 3z'],
        ['/cases',       'Cases',           'M9 4h6a2 2 0 012 2v2h4v12a2 2 0 01-2 2H5a2 2 0 01-2-2V8h4V6a2 2 0 012-2z'],
        ['/endpoints',   'Endpoints',       'M9 17v-6h13M9 17H4V5a2 2 0 012-2h11a2 2 0 012 2v6'],
        ['/detections',  'Detections',      'M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z'],
        ['/intel',       'Threat Intel',    'M12 8v4l3 2M3 12a9 9 0 1018 0 9 9 0 00-18 0z'],
        ['/network',     'Network Graph',   'M5 3a2 2 0 100 4 2 2 0 000-4zM19 17a2 2 0 100 4 2 2 0 000-4zM19 3a2 2 0 100 4 2 2 0 000-4zM5 17a2 2 0 100 4 2 2 0 000-4zM7 5l10 12M17 5L7 17'],
        ['/reports',     'Reports',         'M9 17v-6h4V7l5 5-5 5v-4z'],
      ];
      // Operations group
      $ops = [
        ['/hunt',        'Threat Hunting',  'M21 21l-4.3-4.3M17 11A6 6 0 1 1 5 11a6 6 0 0 1 12 0z'],
        ['/playbooks',   'Automation',      'M4 6h16M4 12h16M4 18h7'],
        ['/ai',          'AI Copilot',      'M12 8V4m0 16v-4m-4-4H4m16 0h-4M7.05 7.05L4.22 4.22M19.78 19.78l-2.83-2.83M7.05 16.95l-2.83 2.83M19.78 4.22l-2.83 2.83'],
        ['/compliance',  'Compliance',      'M9 12l2 2 4-4m5.5 2A8.38 8.38 0 0112 21a8.5 8.5 0 110-17 8.38 8.38 0 018.5 8.5z'],
      ];
      $current = $_SERVER['REQUEST_URI'] ?? '/';
      $renderItem = function($h, $l, $p) use ($current) {
        $active = $h === '/' ? $current === '/' || $current === '/dashboard'
                             : str_starts_with($current, $h);
        return sprintf(
          '<a href="%s" class="flex items-center gap-3 px-3 py-2 rounded-lg transition %s">'
          .'<svg viewBox="0 0 24 24" class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="%s"/></svg>'
          .'<span>%s</span></a>',
          htmlspecialchars($h), $active ? 'bg-cyan-500/10 text-cyan-300 border border-cyan-500/20' : 'text-slate-400 hover:bg-slate-800 hover:text-white border border-transparent',
          $p, htmlspecialchars($l)
        );
      };
      foreach ($primary as [$h, $l, $p]) echo $renderItem($h, $l, $p);
      ?>

      <div class="pt-4 mt-4 border-t border-slate-800 text-[10px] uppercase tracking-widest text-slate-600 px-3 mb-1">Operations</div>
      <?php foreach ($ops as [$h, $l, $p]) echo $renderItem($h, $l, $p); ?>

      <?php if (in_array(($user['role'] ?? ''), ['tenant_admin','super_admin','auditor'], true)): ?>
        <div class="pt-4 mt-4 border-t border-slate-800 text-[10px] uppercase tracking-widest text-slate-600 px-3 mb-1">Admin</div>
        <a href="/admin/users"     class="flex items-center gap-3 px-3 py-2 rounded-lg text-slate-400 hover:bg-slate-800 hover:text-white"><svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><circle cx="12" cy="7" r="4"/><path d="M5 21v-2a4 4 0 014-4h6a4 4 0 014 4v2"/></svg><span>Users &amp; RBAC</span></a>
        <a href="/admin/api-keys"  class="flex items-center gap-3 px-3 py-2 rounded-lg text-slate-400 hover:bg-slate-800 hover:text-white"><svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M15 7a4 4 0 11-7.999 0A4 4 0 0115 7z"/><path d="M11 11l-7 7v4h4l1-1v-2h2v-2h2l3-3"/></svg><span>API Keys</span></a>
        <a href="/admin/audit"     class="flex items-center gap-3 px-3 py-2 rounded-lg text-slate-400 hover:bg-slate-800 hover:text-white"><svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2"/></svg><span>Audit Log</span></a>
        <a href="/admin/settings"  class="flex items-center gap-3 px-3 py-2 rounded-lg text-slate-400 hover:bg-slate-800 hover:text-white"><svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 11-2.83 2.83l-.06-.06a1.65 1.65 0 00-1.82-.33 1.65 1.65 0 00-1 1.51V21a2 2 0 11-4 0v-.09A1.65 1.65 0 008 19.4a1.65 1.65 0 00-1.82.33l-.06.06a2 2 0 11-2.83-2.83l.06-.06a1.65 1.65 0 00.33-1.82 1.65 1.65 0 00-1.51-1H2a2 2 0 110-4h.09A1.65 1.65 0 003.6 8a1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 112.83-2.83l.06.06a1.65 1.65 0 001.82.33H8a1.65 1.65 0 001-1.51V2a2 2 0 114 0v.09a1.65 1.65 0 001 1.51 1.65 1.65 0 001.82-.33l.06-.06a2 2 0 112.83 2.83l-.06.06a1.65 1.65 0 00-.33 1.82V8a1.65 1.65 0 001.51 1H22a2 2 0 110 4h-.09a1.65 1.65 0 00-1.51 1z"/></svg><span>Settings</span></a>
      <?php endif; ?>
    </nav>

    <div class="px-4 py-4 border-t border-slate-800 text-xs">
      <div class="flex items-center justify-between">
        <div>
          <div class="text-slate-300 font-semibold"><?= htmlspecialchars($user['display_name'] ?? $user['email'] ?? '') ?></div>
          <div class="text-slate-500"><?= htmlspecialchars($user['role'] ?? '') ?></div>
        </div>
        <a href="/logout" title="Sign out" class="text-slate-500 hover:text-red-400">
          <svg viewBox="0 0 24 24" class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2"><path d="M17 16l4-4m0 0l-4-4m4 4H7m6 4v1a3 3 0 01-3 3H6a3 3 0 01-3-3V7a3 3 0 013-3h4a3 3 0 013 3v1"/></svg>
        </a>
      </div>
    </div>
  </aside>

  <!-- Main -->
  <main class="flex-1 flex flex-col min-w-0">
    <header class="h-14 border-b border-slate-800 bg-slate-900/40 px-6 flex items-center justify-between">
      <div class="flex items-center gap-3">
        <h1 class="text-sm text-slate-300 font-semibold"><?= htmlspecialchars($pageTitle) ?></h1>
      </div>
      <div class="flex items-center gap-3">
        <div class="relative">
          <input id="globalSearch" type="text" placeholder="⌘K Search alerts, IPs, hashes…"
                 class="bg-slate-800 border border-slate-700 rounded-lg px-3 py-1.5 text-sm w-80 focus:outline-none focus:border-cyan-500">
        </div>
        <button onclick="window.location.reload()" class="text-slate-400 hover:text-white" title="Refresh">
          <svg viewBox="0 0 24 24" class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 4v6h6M20 20v-6h-6M20 4l-7 7M4 20l7-7"/></svg>
        </button>
      </div>
    </header>

    <div class="flex-1 overflow-auto p-6">
      <?= $_content ?? '' ?>
    </div>
  </main>
</div>

<script>
  window.CSRF = document.querySelector('meta[name="csrf-token"]').content;
  document.addEventListener('keydown', e => { if ((e.metaKey || e.ctrlKey) && e.key === 'k') { e.preventDefault(); document.getElementById('globalSearch')?.focus(); }});
</script>
<script src="/public/assets/js/app.js"></script>
</body>
</html>

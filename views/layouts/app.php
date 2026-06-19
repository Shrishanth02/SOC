<?php
use Spectranox\Core\{Auth, Csrf, Tenant};
$user = Auth::user() ?? [];
$tenantId = Tenant::current();
$pageTitle = $pageTitle ?? 'Spectranox';
$role = $user['role'] ?? '';
// MSSP client viewer: super_admin can switch which client's data the global
// views (dashboard, maps, etc.) show. Home tenant = operator ("self").
$homeTid = $user['tenant_id'] ?? null;
$clients = [];
if ($role === 'super_admin') {
    try { $clients = \Spectranox\Core\DB::all("SELECT id, name FROM tenants WHERE id <> :h ORDER BY created_at", ['h' => (string)$homeTid]); } catch (\Throwable $e) {}
}
$viewingClient = ($tenantId && $tenantId !== $homeTid) ? $tenantId : '';
// Sections visible only to certain roles (everything else is visible to all signed-in users).
$gated = [
  '/playbooks'  => ['responder','engineer','analyst_l3','tenant_admin','super_admin'],
  '/reports'    => ['auditor','engineer','analyst_l3','tenant_admin','super_admin'],
  '/compliance' => ['auditor','tenant_admin','super_admin'],
];
$canSee = fn($h) => !isset($gated[$h]) || in_array($role, $gated[$h], true);
// Per-tenant branding (Task 14). Guarded — defaults to Spectranox.
$brand = ['product_name' => 'Spectranox', 'primary_color' => '#06b6d4', 'logo_url' => '/public/assets/logo.ico'];
if ($tenantId) { try { $brand = \Spectranox\Modules\MSSP\TenantManager::branding($tenantId); } catch (\Throwable $e) {} }
$brandColor = preg_match('/^#[0-9a-fA-F]{6}$/', (string)($brand['primary_color'] ?? '')) ? $brand['primary_color'] : '#06b6d4';
$brandName  = htmlspecialchars((string)($brand['product_name'] ?? 'Spectranox'), ENT_QUOTES);
$brandLogo  = htmlspecialchars((string)($brand['logo_url'] ?? '/public/assets/logo.ico'), ENT_QUOTES);
?><!doctype html>
<html lang="en" class="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="csrf-token" content="<?= htmlspecialchars(Csrf::token(), ENT_QUOTES) ?>">
<link rel="icon" href="/public/assets/logo.ico">
<title><?= htmlspecialchars($pageTitle) ?> · <?= $brandName ?></title>
<link rel="stylesheet" href="/public/assets/css/app.css">
<style>:root{ --brand: <?= $brandColor ?>; }</style>
<script src="/public/assets/js/alpine.min.js" defer></script>
<script src="/public/assets/js/chart.min.js" defer></script>
</head>
<body class="bg-slate-950 text-slate-200 antialiased">
<div class="flex h-screen overflow-hidden">

  <aside class="w-60 shrink-0 bg-slate-900/80 border-r border-slate-800 flex flex-col h-screen">
    <div class="px-5 py-3 border-b border-slate-800 shrink-0">
      <div class="flex items-center gap-3">
        <div class="w-9 h-9 rounded-lg overflow-hidden grid place-items-center shrink-0 bg-slate-800 ring-1" style="--tw-ring-color: var(--brand)">
          <img src="<?= $brandLogo ?>" alt="<?= $brandName ?>" class="w-7 h-7 object-contain" onerror="this.remove()">
        </div>
        <div>
          <div class="text-sm font-bold tracking-tight text-white" style="color: var(--brand)"><?= $brandName ?></div>
          <div class="text-[10px] text-slate-500 uppercase tracking-widest">Security Operations</div>
        </div>
      </div>
    </div>

    <nav id="sidenav" class="flex-1 px-3 py-2 space-y-px text-[13px] overflow-y-auto">
      <?php
      $primary = [
        ['/',            'Dashboard',       'M3 12l9-9 9 9v9a2 2 0 01-2 2h-4v-7H9v7H5a2 2 0 01-2-2z'],
        ['/alerts',      'Alerts',          'M12 9v3m0 4h.01M5 19h14a2 2 0 001.7-3l-7-12a2 2 0 00-3.4 0l-7 12a2 2 0 001.7 3z'],
        ['/cases',       'Cases',           'M9 4h6a2 2 0 012 2v2h4v12a2 2 0 01-2 2H5a2 2 0 01-2-2V8h4V6a2 2 0 012-2z'],
        ['/endpoints',   'Endpoints',       'M9 17v-6h13M9 17H4V5a2 2 0 012-2h11a2 2 0 012 2v6'],
        ['/detections',  'Detections',      'M9 12l2 2 4-4m6 2a9 9 0 11-18 0 9 9 0 0118 0z'],
        ['/owasp',       'OWASP Top 10',    'M12 2l8 4v6c0 5-3.5 8-8 10-4.5-2-8-5-8-10V6z M9 12l2 2 4-4'],
        ['/owasp-api',   'OWASP API Top 10','M12 2l8 4v6c0 5-3.5 8-8 10-4.5-2-8-5-8-10V6z M8.5 11.5h7 M12 8v7'],
        ['/attack',      'ATT&CK Matrix',   'M3 3h18v18H3z M3 9h18 M3 15h18 M9 3v18 M15 3v18'],
        ['/geomap',      'Threat Map',      'M12 3a9 9 0 100 18 9 9 0 000-18z M3 12h18 M12 3c2.6 2.7 2.6 13.3 0 18 M12 3c-2.6 2.7-2.6 13.3 0 18'],
        ['/intel',       'Threat Intel',    'M12 8v4l3 2M3 12a9 9 0 1018 0 9 9 0 00-18 0z'],
        ['/network',     'Network Graph',   'M5 3a2 2 0 100 4 2 2 0 000-4zM19 17a2 2 0 100 4 2 2 0 000-4zM19 3a2 2 0 100 4 2 2 0 000-4zM5 17a2 2 0 100 4 2 2 0 000-4zM7 5l10 12M17 5L7 17'],
        ['/reports',     'Reports',         'M9 17v-6h4V7l5 5-5 5v-4z'],
      ];
      $ops = [
        ['/dashboards',  'Dashboards',      'M3 3h7v9H3z M14 3h7v5h-7z M14 12h7v9h-7z M3 16h7v5H3z'],
        ['/hunt',        'Threat Hunting',  'M21 21l-4.3-4.3M17 11A6 6 0 1 1 5 11a6 6 0 0 1 12 0z'],
        ['/correlation', 'Correlation',     'M5 3a2 2 0 100 4 2 2 0 000-4z M19 17a2 2 0 100 4 2 2 0 000-4z M19 3a2 2 0 100 4 2 2 0 000-4z M7 5h8a2 2 0 012 2v8 M7 6.5l9 9'],
        ['/ueba',        'UEBA Risk',       'M16 7a4 4 0 11-8 0 4 4 0 018 0z M4 21v-1a5 5 0 015-5h6a5 5 0 015 5v1 M12 11v3 M12 16h.01'],
        ['/datalake',    'Data Lake',       'M4 7c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3z M4 7v10c0 1.7 3.6 3 8 3s8-1.3 8-3V7 M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3'],
        ['/attack-surface', 'Attack Surface', 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z M9 12l2 2 4-4'],
        ['/blocklist',   'Blocklist',       'M18.36 6.64A9 9 0 1 1 5.64 19.36 9 9 0 0 1 18.36 6.64z M5.64 5.64l12.72 12.72'],
        ['/playbooks',   'Automation',      'M4 6h16M4 12h16M4 18h7'],
        ['/ai',          'AI Copilot',      'M12 8V4m0 16v-4m-4-4H4m16 0h-4M7.05 7.05L4.22 4.22M19.78 19.78l-2.83-2.83M7.05 16.95l-2.83 2.83M19.78 4.22l-2.83 2.83'],
        ['/compliance',  'Compliance',      'M9 12l2 2 4-4m5.5 2A8.38 8.38 0 0112 21a8.5 8.5 0 110-17 8.38 8.38 0 018.5 8.5z'],
      ];
      $admin = [
        ['/admin/users',    'Users & Roles', 'M16 7a4 4 0 11-8 0 4 4 0 018 0z M4 21v-1a5 5 0 015-5h6a5 5 0 015 5v1'],
        ['/admin/tenants',  'Clients',      'M3 21h18 M5 21V7l7-4 7 4v14 M9 9h.01 M9 13h.01 M9 17h.01 M15 9h.01 M15 13h.01 M15 17h.01'],
        ['/admin/api-keys', 'API Keys',     'M15 7a4 4 0 11-7.999 0A4 4 0 0115 7z M11 11l-7 7v4h4l1-1v-2h2v-2h2l3-3'],
        ['/admin/audit',    'Audit Log',    'M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2 M9 5a2 2 0 002 2h2a2 2 0 002-2 M9 5a2 2 0 012-2h2a2 2 0 012 2'],
        ['/admin/login-history', 'Security Events', 'M12 2l8 4v6c0 5-3.5 8-8 10-4.5-2-8-5-8-10V6z M9 12l2 2 4-4'],
        ['/admin/settings', 'Settings',     'M12 15a3 3 0 100-6 3 3 0 000 6z M19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 11-2.83 2.83l-.06-.06a1.65 1.65 0 00-1.82-.33 1.65 1.65 0 00-1 1.51V21a2 2 0 11-4 0v-.09A1.65 1.65 0 008 19.4a1.65 1.65 0 00-1.82.33l-.06.06a2 2 0 11-2.83-2.83l.06-.06a1.65 1.65 0 00.33-1.82 1.65 1.65 0 00-1.51-1H2a2 2 0 110-4h.09A1.65 1.65 0 003.6 8a1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 112.83-2.83l.06.06a1.65 1.65 0 001.82.33H8a1.65 1.65 0 001-1.51V2a2 2 0 114 0v.09a1.65 1.65 0 001 1.51 1.65 1.65 0 001.82-.33l.06-.06a2 2 0 112.83 2.83l-.06.06a1.65 1.65 0 00-.33 1.82V8a1.65 1.65 0 001.51 1H22a2 2 0 110 4h-.09a1.65 1.65 0 00-1.51 1z'],
      ];
      $current = $_SERVER['REQUEST_URI'] ?? '/';
      $path = parse_url($current, PHP_URL_PATH) ?: $current;
      $renderItem = function($h, $l, $p) use ($path) {
        if ($h === '/') { $active = ($path === '/' || $path === '/dashboard'); }
        else { $active = ($path === $h || str_starts_with($path, $h . '/')); }
        return sprintf(
          '<a href="%s" class="flex items-center gap-3 px-3 py-1 rounded-lg transition %s">'
          .'<svg viewBox="0 0 24 24" class="w-4 h-4 shrink-0" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="%s"/></svg>'
          .'<span>%s</span></a>',
          htmlspecialchars($h), $active ? 'bg-cyan-500/10 text-cyan-300 border border-cyan-500/20' : 'text-slate-400 hover:bg-slate-800 hover:text-white border border-transparent',
          $p, htmlspecialchars($l)
        );
      };
      [$dh, $dl, $dp] = $primary[0];
      echo $renderItem($dh, $dl, $dp);
      if ($role === 'super_admin') {
        echo $renderItem('/fleet', 'Fleet Console', 'M3 3h7v7H3z M14 3h7v7h-7z M14 14h7v7h-7z M3 14h7v7H3z');
      }
      foreach (array_slice($primary, 1) as [$h, $l, $p]) { if ($canSee($h)) echo $renderItem($h, $l, $p); }
      ?>

      <div class="pt-2 mt-2 border-t border-slate-800 text-[10px] uppercase tracking-widest text-slate-600 px-3 mb-1">Operations</div>
      <?php foreach ($ops as [$h, $l, $p]) { if ($canSee($h)) echo $renderItem($h, $l, $p); } ?>

      <?php if (in_array($role, ['tenant_admin','super_admin','auditor'], true)): ?>
        <div class="pt-2 mt-2 border-t border-slate-800 text-[10px] uppercase tracking-widest text-slate-600 px-3 mb-1">Admin</div>
        <?php foreach ($admin as [$h, $l, $p]) echo $renderItem($h, $l, $p); ?>
      <?php endif; ?>
    </nav>

    <div class="px-4 py-2.5 border-t border-slate-800 text-xs shrink-0">
      <div class="flex items-center justify-between">
        <div>
          <div class="text-slate-300 font-semibold truncate"><?= htmlspecialchars($user['display_name'] ?? $user['email'] ?? '') ?></div>
          <div class="text-slate-500"><?= htmlspecialchars($role) ?></div>
        </div>
        <div class="flex items-center gap-2">
          <a href="/security" title="Account security" class="text-slate-500 hover:text-cyan-300">
            <svg viewBox="0 0 24 24" class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2l8 4v6c0 5-3.5 8-8 10-4.5-2-8-5-8-10V6z"/></svg>
          </a>
          <a href="/logout" title="Sign out" class="text-slate-500 hover:text-red-400">
            <svg viewBox="0 0 24 24" class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2"><path d="M17 16l4-4m0 0l-4-4m4 4H7m6 4v1a3 3 0 01-3 3H6a3 3 0 01-3-3V7a3 3 0 013-3h4a3 3 0 013 3v1"/></svg>
          </a>
        </div>
      </div>
    </div>
  </aside>

  <main class="flex-1 flex flex-col min-w-0 h-screen">
    <header class="h-14 shrink-0 border-b border-slate-800 bg-slate-900/40 px-6 flex items-center justify-between">
      <div class="flex items-center gap-2">
        <button onclick="spxBack()" title="Back" class="text-slate-400 hover:text-white p-1 rounded hover:bg-slate-800">
          <svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M15 18l-6-6 6-6"/></svg>
        </button>
        <h1 class="text-sm text-slate-300 font-semibold"><?= htmlspecialchars($pageTitle) ?></h1>
      </div>
      <div class="flex items-center gap-4">
        <!-- SOC notification bell -->
        <div x-data="notifBell()" x-init="init()" class="relative" @keydown.escape.window="open=false">
          <style>[x-cloak]{display:none!important}</style>
          <button @click="open=!open" class="relative text-slate-400 hover:text-cyan-300 p-1.5 rounded hover:bg-slate-800" title="Notifications">
            <svg class="w-5 h-5" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M15 17h5l-1.4-1.4A2 2 0 0118 14.2V11a6 6 0 10-12 0v3.2a2 2 0 01-.6 1.4L4 17h5m6 0v1a3 3 0 11-6 0v-1m6 0H9"/></svg>
            <span x-show="unread>0" x-text="unread>99?'99+':unread" class="absolute -top-0.5 -right-0.5 min-w-[16px] h-4 px-1 grid place-items-center rounded-full bg-rose-500 text-white text-[9px] font-bold"></span>
          </button>
          <div x-show="open" x-cloak @click.outside="open=false" style="position:fixed;top:56px;right:12px;width:384px;max-width:calc(100vw - 24px);max-height:70vh;overflow:auto;z-index:60;" class="overflow-auto bg-slate-900 border border-slate-700 rounded-xl shadow-2xl text-sm">
            <div class="flex items-center justify-between px-4 py-2.5 border-b border-slate-800 sticky top-0 bg-slate-900">
              <div class="font-semibold text-white">Notifications <span class="text-slate-500" x-show="unread>0" x-text="'('+unread+')'"></span></div>
              <div class="flex items-center gap-2">
                <button @click="ackAll()" x-show="unread>0" class="text-[10px] px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-300">Mark all read</button>
                <button @click="clearAll()" x-show="items.length>0" class="text-[10px] px-2 py-0.5 rounded bg-slate-800 hover:bg-rose-500/20 hover:text-rose-300 text-slate-300" title="Remove all notifications from this panel (alerts are not deleted)">Clear all</button>
                <button @click="prefsOpen=!prefsOpen" class="text-slate-400 hover:text-cyan-300" title="Settings"><svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M12 15a3 3 0 100-6 3 3 0 000 6z M19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 11-2.83 2.83l-.06-.06a1.65 1.65 0 00-1.82-.33 1.65 1.65 0 00-1 1.51V21a2 2 0 11-4 0v-.09A1.65 1.65 0 008 19.4a1.65 1.65 0 00-1.82.33l-.06.06a2 2 0 11-2.83-2.83l.06-.06a1.65 1.65 0 00.33-1.82 1.65 1.65 0 00-1.51-1H2a2 2 0 110-4h.09A1.65 1.65 0 003.6 8a1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 112.83-2.83l.06.06a1.65 1.65 0 001.82.33H8a1.65 1.65 0 001-1.51V2a2 2 0 114 0v.09a1.65 1.65 0 001 1.51 1.65 1.65 0 001.82-.33l.06-.06a2 2 0 112.83 2.83l-.06.06a1.65 1.65 0 00-.33 1.82V8a1.65 1.65 0 001.51 1H22a2 2 0 110 4h-.09a1.65 1.65 0 00-1.51 1z"/></svg></button>
              </div>
            </div>
            <div x-show="prefsOpen" class="px-4 py-3 border-b border-slate-800 space-y-2 bg-slate-950/40">
              <div class="text-[10px] uppercase tracking-widest text-slate-500">Preferences</div>
              <label class="flex items-center justify-between gap-3"><span class="text-slate-300">Critical alert sound</span><input type="checkbox" x-model="prefs.sound_critical" @change="savePrefs()"></label>
              <label class="flex items-center justify-between gap-3"><span class="text-slate-300">High alert sound</span><input type="checkbox" x-model="prefs.sound_high" @change="savePrefs()"></label>
              <label class="flex items-center justify-between gap-3"><span class="text-slate-300">Browser notifications</span><input type="checkbox" x-model="prefs.browser" @change="toggleBrowser()"></label>
              <label class="flex items-center justify-between gap-3"><span class="text-slate-300">Email notifications</span><input type="checkbox" x-model="prefs.email" @change="savePrefs()"></label>
              <div x-show="browserDenied" class="text-[10px] text-amber-400">Browser permission denied — enable it in your browser&#39;s site settings.</div>
              <div class="pt-1">
                <button @click="testEmail()" :disabled="testing" class="text-[10px] px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 disabled:opacity-50" x-text="testing ? 'Sending…' : 'Send test email'"></button>
                <div x-show="testMsg" class="text-[10px] mt-1" :class="testOk ? 'text-emerald-400' : 'text-rose-400'" x-text="testMsg"></div>
              </div>
            </div>
            <template x-for="n in items" :key="n.id">
              <div class="px-4 py-2.5 border-b border-slate-800/60 hover:bg-slate-800/40 cursor-pointer flex gap-2" :class="n.status==='unread'?'bg-cyan-500/5':''" @click="openAlert(n)">
                <span class="mt-1 w-1.5 h-1.5 rounded-full shrink-0" :class="sevDot(n.severity)"></span>
                <div class="min-w-0 flex-1">
                  <div class="flex items-center gap-2">
                    <span class="text-[9px] font-bold uppercase px-1 rounded" :class="sevBadge(n.severity)" x-text="n.severity"></span>
                    <span x-show="n.client" class="text-[10px] text-fuchsia-400 font-semibold" x-text="n.client"></span>
                    <span x-show="n.cnt>1" class="text-[10px] text-slate-400" x-text="'×'+n.cnt"></span>
                    <span class="text-[10px] text-slate-500 ml-auto" x-text="ago(n.created_at)"></span>
                  </div>
                  <div class="text-slate-200 truncate" x-text="n.title"></div>
                  <div class="text-[11px] text-slate-500 truncate" x-text="n.body"></div>
                </div>
                <button @click.stop="ack(n)" x-show="n.status==='unread'" class="text-[9px] px-1.5 py-0.5 self-start rounded bg-slate-800 hover:bg-slate-700 text-slate-300">Ack</button>
              </div>
            </template>
            <div x-show="items.length===0" class="px-4 py-8 text-center text-slate-600">No notifications.</div>
          </div>
        </div>
        <?php if ($role === 'super_admin' && $clients): ?>
        <label class="hidden md:inline-flex items-center gap-2 text-[11px] text-slate-400">
          <span class="uppercase tracking-widest text-[9px] text-slate-500">Viewing</span>
          <select onchange="spxSwitchTenant(this.value)"
                  class="bg-slate-800 border <?= $viewingClient ? 'border-cyan-600/60 text-cyan-200' : 'border-slate-700 text-slate-300' ?> rounded-lg px-2 py-1 text-xs max-w-[180px]">
            <option value="self" <?= $viewingClient===''?'selected':'' ?>>Operator (all-admin)</option>
            <?php foreach ($clients as $c): ?>
              <option value="<?= htmlspecialchars((string)$c['id'], ENT_QUOTES) ?>" <?= $viewingClient===$c['id']?'selected':'' ?>><?= htmlspecialchars((string)$c['name']) ?></option>
            <?php endforeach; ?>
          </select>
        </label>
        <?php endif; ?>
        <div class="flex flex-col items-end leading-none">
          <span id="clkTime" class="font-mono text-sm text-slate-200 tabular-nums">--:--:--</span>
          <span id="clkDate" class="text-[10px] text-slate-500 mt-0.5"></span>
        </div>
        <span class="hidden md:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-slate-800/70 border border-slate-700 text-[11px] text-slate-300">
          <span class="w-1.5 h-1.5 rounded-full bg-emerald-400"></span><?= htmlspecialchars($role ?: 'session') ?>
        </span>
        <div class="relative hidden sm:block">
          <svg class="w-4 h-4 absolute left-3 top-1/2 -translate-y-1/2 text-slate-500 pointer-events-none" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path d="M21 21l-4.3-4.3M17 11A6 6 0 1 1 5 11a6 6 0 0 1 12 0z"/></svg>
          <input id="globalSearch" type="text" placeholder="Search alerts…"
                 onkeydown="if(event.key==='Enter'&&this.value.trim()){window.location='/alerts?q='+encodeURIComponent(this.value.trim());}"
                 class="bg-slate-800 border border-slate-700 rounded-lg pl-9 pr-3 py-1.5 text-sm w-56 text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 focus:w-72 transition-all">
        </div>
      </div>
    </header>

    <div class="flex-1 overflow-y-auto p-6">
      <?= $_content ?? '' ?>
    </div>
  </main>
</div>

<script>
  (function(){ var n=document.getElementById('sidenav'); if(!n)return; var k='spx_nav_scroll';
    var s=sessionStorage.getItem(k); if(s)n.scrollTop=parseInt(s,10)||0;
    n.addEventListener('scroll', function(){ sessionStorage.setItem(k, n.scrollTop); }); })();
  (function(){ function tick(){ var d=new Date(), t=document.getElementById('clkTime'), dt=document.getElementById('clkDate'); if(t)t.textContent=d.toLocaleTimeString([], {hour12:false}); if(dt)dt.textContent=d.toLocaleDateString([], {weekday:'short', day:'2-digit', month:'short'}); } tick(); setInterval(tick,1000); })();
</script>
<script>
  (function() {
    const original = window.fetch;
    window.fetch = function(input, init = {}) {
      if (init.signal) return original.call(this, input, init);
      const ctrl = new AbortController(); const ms = init.timeout || 8000;
      const timer = setTimeout(() => ctrl.abort(), ms);
      return original.call(this, input, { ...init, signal: ctrl.signal })
        .finally(() => clearTimeout(timer))
        .catch(err => { if (err.name === 'AbortError') console.warn('Fetch timed out:', input); throw err; });
    };
  })();
</script>
<script>
  window.CSRF = document.querySelector('meta[name="csrf-token"]').content;
  document.addEventListener('keydown', e => { if ((e.metaKey || e.ctrlKey) && e.key === 'k') { e.preventDefault(); document.getElementById('globalSearch')?.focus(); }});
  // Deterministic "Back": go to the logical parent section, never the browser's
  // arbitrary previous entry (which jumped to unrelated sections / random scroll).
  function spxBack(){
    var parts = location.pathname.replace(/\/+$/,'').split('/').filter(Boolean);
    if (parts.length >= 2) { location.assign('/' + parts.slice(0, -1).join('/')); return; } // /alerts/{id} -> /alerts
    if (parts.length === 1 && parts[0] !== 'dashboard') { location.assign('/dashboard'); return; }
    location.assign('/');
  }
  window.spxBack = spxBack;
  // MSSP client viewer — switch which client's data the views show, then reload.
  window.spxSwitchTenant = async function(tenant){
    try {
      await fetch('/api/v1/admin/switch-tenant', { method:'POST', headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF}, credentials:'same-origin', body: JSON.stringify({ tenant }) });
    } catch(e) {}
    location.reload();
  };
</script>
<script>
function notifBell(){
  return {
    items: [], unread: 0, open:false, prefsOpen:false, browserDenied:false,
    prefs: {sound_critical:true, sound_high:false, browser:false, email:false},
    seen: new Set(), soundUntil: 0, started: false,
    testing: false, testMsg: '', testOk: false,
    async init(){ await this.poll(); setInterval(()=>this.poll(), 15000); },
    async poll(){
      try{
        const r = await fetch('/api/v1/notifications?limit=50', {credentials:'same-origin'});
        if(!r.ok) return;
        const j = await r.json();
        this.unread = j.unread || 0;
        this.items = j.notifications || [];
        if(j.prefs && Object.keys(j.prefs).length){
          this.prefs = {sound_critical:!!j.prefs.sound_critical, sound_high:!!j.prefs.sound_high, browser:!!j.prefs.browser, email:!!j.prefs.email};
        }
        const fresh = this.items.filter(n => n.status==='unread' && !this.seen.has(n.id));
        this.items.forEach(n => this.seen.add(n.id));
        if(this.started) this.handleFresh(fresh);   // skip the very first load
        this.started = true;
      }catch(e){}
    },
    handleFresh(fresh){
      if(!fresh.length) return;
      if(this.prefs.browser && ('Notification' in window) && Notification.permission==='granted'){
        const n = fresh[0];
        try{ const b = new Notification('['+n.severity+'] '+n.title, {body:n.body||'', tag:n.id});
          b.onclick = ()=>{ window.focus(); if(n.alert_id) location.assign('/alerts/'+n.alert_id); }; }catch(e){}
      }
      const crit = fresh.some(n=>n.severity==='CRITICAL'), high = fresh.some(n=>n.severity==='HIGH');
      const want = (crit && this.prefs.sound_critical) || (high && this.prefs.sound_high);
      const now = Date.now();
      if(want && now > this.soundUntil){ this.beep(crit?2:1); this.soundUntil = now + 10000; } // 10s cooldown
    },
    beep(tones){ try{
      const Ctx = window.AudioContext || window.webkitAudioContext; if(!Ctx) return;
      const ctx = new Ctx(); const seq = tones>1 ? [880,660] : [660];
      seq.forEach((f,i)=>{ const o=ctx.createOscillator(), g=ctx.createGain(); o.type='sine'; o.frequency.value=f;
        o.connect(g); g.connect(ctx.destination); const t=ctx.currentTime + i*0.18;
        g.gain.setValueAtTime(0.0001,t); g.gain.exponentialRampToValueAtTime(0.15,t+0.02); g.gain.exponentialRampToValueAtTime(0.0001,t+0.16);
        o.start(t); o.stop(t+0.17); });
      setTimeout(()=>{ try{ctx.close();}catch(e){} }, 700);
    }catch(e){} },
    openAlert(n){ if(n.alert_id) location.assign('/alerts/'+n.alert_id); },
    async ack(n){ try{ await fetch('/api/v1/notifications/'+encodeURIComponent(n.id)+'/ack',{method:'POST',headers:{'x-csrf-token':window.CSRF},credentials:'same-origin'}); }catch(e){} n.status='acknowledged'; this.unread=Math.max(0,this.unread-1); },
    async ackAll(){ try{ await fetch('/api/v1/notifications/ack-all',{method:'POST',headers:{'x-csrf-token':window.CSRF},credentials:'same-origin'}); }catch(e){} this.items.forEach(n=>n.status='acknowledged'); this.unread=0; },
    async clearAll(){ if(!confirm('Clear all notifications from this panel?\n\nThis only empties the notification feed — the underlying alerts are NOT deleted and remain on the Alerts page.')) return; try{ await fetch('/api/v1/notifications/clear',{method:'POST',headers:{'x-csrf-token':window.CSRF},credentials:'same-origin'}); }catch(e){} this.items=[]; this.unread=0; this.seen=new Set(); },
    async savePrefs(){ try{ await fetch('/api/v1/notifications/prefs',{method:'POST',headers:{'Content-Type':'application/json','x-csrf-token':window.CSRF},credentials:'same-origin',body:JSON.stringify({sound_critical:this.prefs.sound_critical?1:0, sound_high:this.prefs.sound_high?1:0, browser:this.prefs.browser?1:0, email:this.prefs.email?1:0})}); }catch(e){} },
    async testEmail(){ this.testing=true; this.testMsg=''; try{ const r=await fetch('/api/v1/notifications/test-email',{method:'POST',headers:{'x-csrf-token':window.CSRF},credentials:'same-origin'}); const j=await r.json().catch(()=>({})); this.testOk=!!j.ok; this.testMsg = j.ok ? ('PASS — sent to '+(j.to||'your email')) : ('FAIL — '+(j.error||r.status)); }catch(e){ this.testOk=false; this.testMsg='FAIL — '+e; } this.testing=false; },
    async toggleBrowser(){
      if(this.prefs.browser && ('Notification' in window)){
        if(Notification.permission==='default'){ const p = await Notification.requestPermission(); if(p!=='granted'){ this.prefs.browser=false; this.browserDenied=(p==='denied'); } }
        else if(Notification.permission==='denied'){ this.prefs.browser=false; this.browserDenied=true; }
      } else if(this.prefs.browser){ this.prefs.browser=false; this.browserDenied=true; }
      this.savePrefs();
    },
    sevDot(s){ return {CRITICAL:'bg-rose-500',HIGH:'bg-amber-500',MEDIUM:'bg-yellow-500',LOW:'bg-sky-500',INFO:'bg-slate-500'}[s]||'bg-slate-500'; },
    sevBadge(s){ return {CRITICAL:'bg-rose-500/20 text-rose-300',HIGH:'bg-amber-500/20 text-amber-300',MEDIUM:'bg-yellow-500/20 text-yellow-300',LOW:'bg-sky-500/20 text-sky-300',INFO:'bg-slate-600 text-slate-300'}[s]||'bg-slate-600 text-slate-300'; },
    ago(ts){ if(!ts) return ''; const d=Math.floor((Date.now()-new Date(ts.replace(' ','T')+'Z').getTime())/1000); if(d<0)return 'now'; if(d<60)return d+'s'; if(d<3600)return Math.floor(d/60)+'m'; if(d<86400)return Math.floor(d/3600)+'h'; return Math.floor(d/86400)+'d'; },
  };
}
</script>
<script src="/public/assets/js/app.js"></script>
</body>
</html>

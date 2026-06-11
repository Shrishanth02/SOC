/**
 * Spectranox shared client utilities.
 * Page-specific Alpine components live inline in each view.
 */
(function () {
  'use strict';

  // attach CSRF header to all fetch() calls from same origin
  const _fetch = window.fetch;
  window.fetch = function (input, init) {
    init = init || {};
    init.credentials = init.credentials || 'same-origin';
    init.headers = new Headers(init.headers || {});
    if (window.CSRF && !init.headers.has('x-csrf-token')) {
      init.headers.set('x-csrf-token', window.CSRF);
    }
    return _fetch(input, init);
  };

  // Notification helper
  window.toast = function (msg, kind) {
    const el = document.createElement('div');
    el.style.cssText = 'position:fixed;bottom:1rem;right:1rem;background:#1e293b;border:1px solid #334155;color:#e2e8f0;padding:.75rem 1rem;border-radius:.5rem;font-size:.875rem;z-index:9999;box-shadow:0 10px 25px rgba(0,0,0,.4)';
    if (kind === 'error') { el.style.borderColor = '#f43f5e'; el.style.color = '#fecaca'; }
    if (kind === 'ok')    { el.style.borderColor = '#10b981'; el.style.color = '#a7f3d0'; }
    el.textContent = msg;
    document.body.appendChild(el);
    setTimeout(() => el.remove(), 4000);
  };

  // global keyboard hint
  document.addEventListener('keydown', e => {
    if (e.key === 'g' && !e.ctrlKey && !e.metaKey && !e.altKey && document.activeElement.tagName !== 'INPUT' && document.activeElement.tagName !== 'TEXTAREA') {
      // press 'g' then a letter for go-to
      window._goPending = true;
      setTimeout(() => window._goPending = false, 800);
    } else if (window._goPending) {
      const target = {d:'/dashboard', a:'/alerts', c:'/cases', h:'/hunt', i:'/intel', r:'/detections', p:'/playbooks', s:'/assets'}[e.key];
      if (target) { window.location = target; window._goPending = false; }
    }
  });
})();

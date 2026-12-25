// Lexi service worker (Sprint 1). CACHE is a placeholder - lexi/panel.py
// replaces it at serve time with a content hash of sw.js, index.html and
// manifest.json, like the Jobs/CRM PWAs. Network-first; offline shell
// only, actions are never queued offline.
const CACHE = 'auto';
const OFFLINE_ASSETS = ['/lexi/', '/lexi/index.html', '/lexi/manifest.json',
                        '/lexi/portrait.png', '/lexi/icon-192.png',
                        '/lexi/icon-512.png',
                        '/lexi/stage.js?v=live5', '/lexi/stage.js',
                          '/lexi/media/lexi-stage-base.jpg',
                          '/lexi/media/lexi-home-pose.jpg',
                          '/lexi/media/lexi-keyshapes-v3.jpg',
                          '/lexi/media/lexi-keyshapes.jpg'];

self.addEventListener('install', e => {
  // Cache each asset independently (2026-12-20): cache.addAll is
  // atomic -- one 404 (e.g. a renamed atlas) killed the whole
  // offline shell, home-pose picture included, leaving a black
  // stage offline. A missing asset must never take the rest down.
  e.waitUntil(caches.open(CACHE).then(c => Promise.all(
    OFFLINE_ASSETS.map(u => c.add(u).catch(function () {})))));
  self.skipWaiting();
});

self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(keys =>
    Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k)))
  ));
  self.clients.claim();
});

self.addEventListener('fetch', e => {
  var req = e.request, url = new URL(req.url);
  if (url.origin !== self.location.origin || req.headers.has('range') ||
      req.destination === 'video' || req.destination === 'audio') return;
  e.respondWith(
    fetch(e.request).then(function (res) {
      if (e.request.method === 'GET' && res.status === 200) {
        var resClone = res.clone();
        caches.open(CACHE).then(function (c) { c.put(e.request, resClone); })
          .catch(function () {});
      }
      return res;
    }).catch(function () {
      return caches.match(e.request, {ignoreSearch: true})
        .then(function (cached) {
        if (cached) return cached;
        if (e.request.url.includes('/lexi-api')) {
          return new Response(
            JSON.stringify({ ok: false, error: 'Offline - no network connection' }),
            { headers: { 'Content-Type': 'application/json' } }
          );
        }
        return new Response('Offline', { status: 503 });
      });
    })
  );
});

// CRM app service worker (2026-12-06). Same rules as /jobs/sw.js:
// CACHE's value is a placeholder - the server (ai_prowler_mcp.py's
// _patch_sw_cache_version()) replaces it at serve time with a content hash of
// this file, index.html and manifest.json, so any change gives a new value.
const CACHE = 'auto';
const OFFLINE_ASSETS = ['/crm/', '/crm/index.html', '/crm/manifest.json'];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(OFFLINE_ASSETS)));
  self.skipWaiting();
});

self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(keys =>
    Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k)))
  ));
  self.clients.claim();
});

// Network-first for everything (code and data always fresh online); the cache
// is only used when there is no network. Only GET requests are ever cached.
// Left alone (the browser handles them itself): other websites (e.g. a sign-up page video hosted
// elsewhere), video/audio and any "Range" (part of a file) request. Passing those through here broke
// video playback on the sign-up page ("data source error").
self.addEventListener('fetch', e => {
  var req = e.request, url = new URL(req.url);
  if (url.origin !== self.location.origin || req.headers.has('range') ||
      req.destination === 'video' || req.destination === 'audio') return;
  e.respondWith(
    fetch(e.request).then(function (res) {
      if (e.request.method === 'GET' && res.status === 200) {
        var resClone = res.clone();
        caches.open(CACHE).then(function (c) { c.put(e.request, resClone); }).catch(function () {});
      }
      return res;
    }).catch(function () {
      return caches.match(e.request).then(function (cached) {
        if (cached) return cached;
        if (e.request.url.includes('/pwa-api')) {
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

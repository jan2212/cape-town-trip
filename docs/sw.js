// Offline support. Encrypted files never change (their name does), so they are cache-first.
// Everything else is network-first with a short timeout, falling back to the cache.
const PREFIX = 'cpt-trip-';
const CACHE = PREFIX + 'v1';
const SHELL = ['./', 'index.html', 'auth.json', 'assets/styles.css', 'assets/app.js', 'assets/icon-180.png', 'assets/leaflet/leaflet.js', 'assets/leaflet/leaflet.css', 'manifest.webmanifest', 'data/bundle.json'];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', (e) => {
  // Other sites share this origin on GitHub Pages, so only ever delete our own old caches.
  e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k.startsWith(PREFIX) && k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});

const timeout = (ms) => new Promise((_, no) => setTimeout(() => no(new Error('timeout')), ms));

self.addEventListener('fetch', (e) => {
  const req = e.request; const url = new URL(req.url);
  if (req.method !== 'GET') return;
  const ours = url.origin === location.origin;
  // Only our own files and the web font are cached. Google sign-in, Apps Script and map tiles go straight to the network.
  if (!ours && !/^fonts\.(googleapis|gstatic)\.com$/.test(url.hostname)) return;
  e.respondWith((async () => {
    const cache = await caches.open(CACHE);
    if (ours && url.pathname.includes('/data/f/')) {
      const hit = await cache.match(req);
      if (hit) return hit;
      const res = await fetch(req);
      if (res.ok) await cache.put(req, res.clone());
      return res;
    }
    try {
      const res = await Promise.race([fetch(req), timeout(5000)]);
      if (res.ok || res.type === 'opaque') cache.put(req, res.clone());
      return res;
    } catch (err) {
      const hit = (await cache.match(req, { ignoreSearch: true })) || (req.mode === 'navigate' && await cache.match('index.html'));
      if (hit) return hit;
      throw err;
    }
  })());
});

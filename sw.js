/* ΑΞΥΠ service worker (έκδοση 2.1): αποθηκεύει μόνο τα αρχεία της εφαρμογής. Τα δεδομένα τα διαχειρίζεται το app.js.
 * Δίκτυο πρώτα χωρίς την cache του browser (cache:'no-cache'), ώστε κάθε νέα έκδοση να φτάνει με την πρώτη σύνδεση.
 * Χωρίς σύνδεση: τα αποθηκευμένα αρχεία της εφαρμογής (και τα δεδομένα από το app.js). */
const VERSION = '2.1.0';
const SHELL = 'axyp-shell-' + VERSION;
const FILES = ['./', 'index.html', 'style.css', 'app.js', 'manifest.webmanifest',
  'icons/icon-192.png', 'icons/icon-512.png', 'icons/maskable-512.png', 'icons/apple-touch-icon.png', 'icons/favicon-32.png'];
self.addEventListener('install', e => {
  e.waitUntil(caches.open(SHELL).then(c => c.addAll(FILES.map(f => new Request(f, {cache:'reload'})))).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k.startsWith('axyp-shell-') && k !== SHELL).map(k => caches.delete(k))))
    .then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET' || url.origin !== location.origin) return;
  if (url.pathname.includes('/data/') || url.pathname.endsWith('/version.json')) return;   // δεδομένα & έκδοση: πάντα από το δίκτυο
  const net = new Request(url.href, {cache:'no-cache', credentials:'same-origin'});
  e.respondWith(fetch(net).then(r => {
    if (r.ok && r.type === 'basic') { const cp = r.clone(); caches.open(SHELL).then(c => c.put(url.href, cp)); }
    return r;
  }).catch(() => caches.match(e.request, {ignoreSearch:true})
    .then(m => m || (e.request.mode === 'navigate' ? caches.match('index.html') : undefined))
    .then(m => m || Response.error())));
});

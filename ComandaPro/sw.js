const C = 'comandapro-v35';
const FILES = ['./', './index.html', './cocina.html', './sala.html', './almacen.html', './appcc.html', './manifest.json', './icon.svg', './icon-192.png', './icon-512.png', './img/jardin.jpg', './img/huerta.jpg'];
self.addEventListener('install', e => {
  e.waitUntil(caches.open(C).then(c => c.addAll(FILES)).then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(k => Promise.all(k.filter(x => x !== C).map(x => caches.delete(x)))).then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  // Solo gestiona archivos de la propia app; no toca Firebase ni otros servidores
  if (e.request.method !== 'GET' || u.origin !== location.origin || u.pathname.endsWith('/reservas.html') || u.pathname.indexOf('/.netlify/') === 0) return;
  e.respondWith(
    fetch(e.request).then(r => {
      const copy = r.clone();
      caches.open(C).then(c => c.put(e.request, copy));
      return r;
    }).catch(() => caches.match(e.request).then(r => r || caches.match('./index.html')))
  );
});

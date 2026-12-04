// App « Commandes » : marche sans réseau + rappels sur l'iPhone.
const CACHE = "commandes-v3";
const PHOTOS = "photos-v3";
const SHELL = ["/", "/index.html", "/manifest.json", "/icon-180.png", "/icon-512.png"];

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE && k !== PHOTOS).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});

self.addEventListener("fetch", (e) => {
  const req = e.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  // Photos : toujours les mêmes pour une même adresse → gardées dans le téléphone.
  if (url.pathname.startsWith("/api/photo/")) {
    e.respondWith(caches.open(PHOTOS).then(async (c) => {
      const hit = await c.match(req);
      if (hit) return hit;
      const r = await fetch(req.url, { cache: "reload", credentials: "same-origin" });
      const t = r.headers.get("content-type") || "";
      if (r.ok && t.startsWith("image/")) c.put(req, r.clone());
      return r;
    }));
    return;
  }
  if (url.pathname.startsWith("/api/")) return; // données : toujours en direct
  // L'app : d'abord Internet (pour avoir la dernière version), sinon la copie du téléphone.
  e.respondWith(fetch(req).then((r) => {
    if (r.ok) { const copy = r.clone(); caches.open(CACHE).then((c) => c.put(req.mode === "navigate" ? "/index.html" : req, copy)); }
    return r;
  }).catch(async () => (await caches.match(req.mode === "navigate" ? "/index.html" : req)) || (await caches.match("/index.html")) || Response.error()));
});

self.addEventListener("push", (e) => {
  e.waitUntil((async () => {
    let m = { title: "Commandes", body: "Ouvre l'app pour voir ton rappel." };
    try {
      const sub = await self.registration.pushManager.getSubscription();
      const r = await fetch("/api/push/last?ep=" + encodeURIComponent(sub ? sub.endpoint : ""), { cache: "no-store" });
      if (r.ok) m = await r.json();
    } catch (err) {}
    await self.registration.showNotification(m.title || "Commandes", { body: m.body || "", icon: "/icon-180.png", badge: "/icon-180.png", tag: "commandes", data: { url: "/" } });
  })());
});

self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  e.waitUntil(self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((cs) => {
    for (const c of cs) { if ("focus" in c) return c.focus(); }
    return self.clients.openWindow("/");
  }));
});

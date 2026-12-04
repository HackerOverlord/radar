// Service worker: makes Radar installable and shows the last-loaded pages when offline.
const CACHE = "radar-v6";
const SHELL = ["/static/style.css", "/static/app.js", "/static/icon.svg", "/static/icon-192.png"];

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys().then((keys) =>
    Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});

function offlinePage() {
  const html = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Radar isn't running</title>
<body style="margin:0;background:#0b0f14;color:#e6edf3;font:16px/1.5 system-ui,sans-serif;display:grid;place-items:center;min-height:100vh">
<div style="max-width:440px;padding:24px;text-align:center">
<div style="font-size:48px">📡</div>
<h1 style="font-size:1.3rem">Can't reach Radar</h1>
<p style="color:#8b98a9">The Radar app on your computer isn't running, or this device can't reach it.</p>
<ul style="text-align:left;color:#b8c4d2">
<li><b>On the computer:</b> start <b>Radar.exe</b> (check the tray icon next to the clock).</li>
<li><b>On your phone:</b> make sure Tailscale is connected and the computer is on and awake.</li>
</ul>
<p><button onclick="location.reload()" style="background:#2a8f84;color:#fff;border:0;border-radius:9px;padding:10px 18px;font:inherit;font-weight:600;cursor:pointer">Try again</button></p>
<p id="auto" style="color:#8b98a9;font-size:.85rem">Checking again automatically…</p>
</div>
<script>
// Keep checking quietly (e.g. while the laptop wakes up) and reload as soon as Radar answers.
let tries = 0;
const check = async () => {
  tries++;
  try {
    const r = await fetch("/healthz", { cache: "no-store" });
    if (r.ok) { location.reload(); return; }
  } catch (_) {}
  document.getElementById("auto").textContent = "Still can't reach Radar. Checking again automatically (" + tries + ")…";
  setTimeout(check, tries < 20 ? 3000 : 15000);   // every 3 s for the first minute, then every 15 s
};
setTimeout(check, 3000);
</script></body>`;
  return new Response(html, { status: 503, headers: { "Content-Type": "text/html; charset=utf-8" } });
}

self.addEventListener("fetch", (e) => {
  const req = e.request;
  const url = new URL(req.url);
  if (req.method !== "GET" || url.origin !== location.origin) return;
  if (url.pathname.startsWith("/api/") || url.pathname.startsWith("/push/") || url.pathname === "/healthz"
      || url.pathname.endsWith(".zip")) return; // always live, never cached

  if (url.pathname.startsWith("/static/")) {
    // Static files: use the network when online (so updates show), the cache when offline
    e.respondWith(fetch(req).then((res) => {
      if (res.ok) { const copy = res.clone(); caches.open(CACHE).then((c) => c.put(req, copy)); }
      return res;
    }).catch(() => caches.match(req, { ignoreSearch: true })));
    return;
  }
  // Pages: network first, fall back to the cached copy, and if there's none, explain what's wrong
  e.respondWith(
    fetch(req).then((res) => {
      if (res.ok && res.type === "basic" && !res.redirected) {
        const copy = res.clone();
        caches.open(CACHE).then((c) => c.put(req, copy));
      }
      return res;
    }).catch(async () => (await caches.match(req)) || offlinePage())
  );
});

// --- Push notifications ---------------------------------------------------------------------------
self.addEventListener("push", (e) => {
  let data = {};
  try { data = e.data ? e.data.json() : {}; } catch (_) { data = { title: "Radar", body: e.data && e.data.text() }; }
  const title = data.title || "Radar";
  e.waitUntil(self.registration.showNotification(title, {
    body: data.body || "",
    icon: "/static/icon-192.png",
    badge: "/static/icon-192.png",
    tag: data.tag || undefined,          // same story -> replaces the old notification instead of stacking
    renotify: Boolean(data.tag),
    requireInteraction: (data.severity || 0) >= 9,
    data: { url: data.url || "/" },
  }));
});

self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  const target = new URL((e.notification.data && e.notification.data.url) || "/", self.location.origin);
  if (target.origin !== self.location.origin) return;  // only ever open Radar's own pages
  e.waitUntil(clients.matchAll({ type: "window", includeUncontrolled: true }).then((wins) => {
    for (const w of wins) {
      if (new URL(w.url).origin === target.origin && "focus" in w) { w.navigate(target.href); return w.focus(); }
    }
    return clients.openWindow(target.href);
  }));
});

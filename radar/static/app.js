// Radar front-end: star toggles, auto-submit filters, "N new stories" polling, PWA registration.
(function () {
  const csrf = document.querySelector('meta[name="csrf-token"]')?.content || "";

  document.querySelectorAll(".js-autosubmit").forEach((el) =>
    el.addEventListener("change", () => el.form.submit()));

  // Star buttons (one listener for the whole page, so cards added by the live feed work too)
  document.addEventListener("click", async (e) => {
    const btn = e.target.closest(".js-star");
    if (!btn) return;
    e.preventDefault();
    try {
      const r = await fetch(`/item/${btn.dataset.id}/star`, {
        method: "POST", headers: { "X-CSRF-Token": csrf }, credentials: "same-origin",
      });
      if (r.ok) btn.classList.toggle("on", (await r.json()).starred);
    } catch (_) { /* offline */ }
  });

  // Opening a story marks it read. Remember that in this tab, so a list restored from the browser's
  // memory (Back button, mouse back, Alt+Left) fades it right away instead of only after a refresh.
  try {
    const opened = document.querySelector("[data-opened-id]");
    if (opened) {
      const ids = JSON.parse(sessionStorage.getItem("radar:opened") || "[]");
      if (!ids.includes(opened.dataset.openedId)) ids.push(opened.dataset.openedId);
      sessionStorage.setItem("radar:opened", JSON.stringify(ids.slice(-300)));
    }
  } catch (_) { /* storage blocked */ }
  const fadeOpened = () => {
    try {
      JSON.parse(sessionStorage.getItem("radar:opened") || "[]").forEach((id) =>
        document.querySelector(`[data-card-id="${id}"]`)?.classList.add("is-read"));
    } catch (_) { /* storage blocked */ }
  };

  // Live feed: new stories appear at the top by themselves. If you've scrolled down, the page is
  // shifted by the same amount so what you're reading doesn't move.
  const live = document.getElementById("live-feed");
  const list = document.querySelector("ul.cards");
  if (live && list) {
    let busy = false;
    const pull = async () => {
      if (document.hidden || busy) return;
      busy = true;
      try {
        const params = new URLSearchParams({ since: live.dataset.since || "", view: live.dataset.view || "all",
                                             sev: live.dataset.sev || "0",
                                             top: list.querySelector("[data-card-id]")?.dataset.cardId || "" });
        const r = await fetch(`/api/new-cards?${params}`, { credentials: "same-origin" });
        if (!r.ok) return;
        const data = await r.json();
        const onPage = new Set([...list.querySelectorAll("[data-card-id]")].map((el) => Number(el.dataset.cardId)));
        if (!data.ids.some((id) => !onPage.has(id))) return;
        const tpl = document.createElement("template");
        tpl.innerHTML = data.html;
        const cards = [...tpl.content.querySelectorAll("li.card")]
          .filter((li) => !onPage.has(Number(li.dataset.cardId)));
        const before = document.documentElement.scrollHeight;
        const y = window.scrollY;
        cards.forEach((li) => {   // a story that moved up (major update) replaces its old card
          if (li.dataset.clusterId) list.querySelector(`[data-cluster-id="${li.dataset.clusterId}"]`)?.remove();
          li.classList.add("is-new");
        });
        list.prepend(...cards);
        document.querySelector("p.empty")?.remove();
        // Edge/Chrome keep your place by themselves (scroll anchoring); only shift if the browser didn't
        if (y > 80 && Math.abs(window.scrollY - y) < 1) {
          window.scrollTo(0, y + document.documentElement.scrollHeight - before);
        }
        live.dataset.since = data.newest;
        fadeOpened();
        const n = cards.length;
        if (document.hasFocus()) return;
        document.title = `(${n}) Radar`;   // a hint in the taskbar if you're in another window
      } catch (_) { /* offline */ } finally { busy = false; }
    };
    setInterval(pull, 45 * 1000);
    document.addEventListener("visibilitychange", pull);
    window.addEventListener("focus", () => { document.title = "Radar"; });
    window.addEventListener("pageshow", pull);
  }

  // "17m ago" labels: keep them current while the page stays open (same wording as the server)
  const agoText = (iso) => {
    const s = (Date.now() - Date.parse(iso)) / 1000;
    if (Number.isNaN(s)) return null;
    if (s < 3600) return `${Math.max(1, Math.floor(s / 60))}m ago`;
    if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
    return `${Math.floor(s / 86400)}d ago`;
  };
  const refreshTimes = () => {
    document.querySelectorAll("time.js-ago").forEach((t) => {
      const text = agoText(t.getAttribute("datetime"));
      if (text && t.textContent !== text) t.textContent = text;
    });
  };
  setInterval(refreshTimes, 30 * 1000);
  document.addEventListener("visibilitychange", () => { if (!document.hidden) refreshTimes(); });
  window.addEventListener("pageshow", refreshTimes);

  // Cards still showing "–" get their score as soon as the AI has scored them (no reload needed)
  const refreshScores = async () => {
    // Unscored ("–") and "first look" scores (waiting for the council's review, which may change them)
    const pending = [...document.querySelectorAll("[data-sev-id]")].filter((el) => el.textContent.trim() === "–"
      || document.querySelector(`[data-stage-id="${el.dataset.sevId}"]`));
    if (!pending.length || document.hidden) return;
    try {
      const r = await fetch(`/api/scores?ids=${pending.map((el) => el.dataset.sevId).join(",")}`,
                            { credentials: "same-origin" });
      if (!r.ok) return;
      const scores = await r.json();
      pending.forEach((el) => {
        const s = scores[el.dataset.sevId];
        if (!s) return;
        el.textContent = s.severity;
        el.className = `sev ${s.cls}${el.classList.contains("big") ? " big" : ""}`;
        el.title = s.title;
        const cat = document.querySelector(`[data-cat-id="${el.dataset.sevId}"]`);
        if (cat) { cat.textContent = s.category; cat.className = `chip cat-${s.category}`; }
        const stage = document.querySelector(`[data-stage-id="${el.dataset.sevId}"]`);
        if (stage && s.stage === "final") {
          // Reviewed: the story page says "final"; feed cards simply drop the "first look" label
          if (el.classList.contains("big")) {
            stage.textContent = "final"; stage.classList.add("final"); stage.removeAttribute("data-stage-id");
            stage.title = "Reviewed: this is the final score (a major new development can still update it)";
          } else { stage.remove(); }
        } else if (!stage && s.stage === "first look" && !el.classList.contains("big")) {
          const chip = document.createElement("span");
          chip.className = "chip score-stage"; chip.dataset.stageId = el.dataset.sevId; chip.textContent = "first look";
          chip.title = "First score from one AI model. The council of models will review it shortly and may change it.";
          el.after(chip);
        }
      });
    } catch (_) { /* offline */ }
  };
  if (document.querySelector("[data-sev-id]")) {
    setInterval(refreshScores, 30 * 1000);
    document.addEventListener("visibilitychange", refreshScores);
  }

  // "← Back" to the list you came from: go back in history (instant, keeps your scroll position)
  // instead of loading the whole list again. Radar sends no referrer, so each page remembers the
  // previous page in this tab's sessionStorage.
  const here = location.pathname + location.search;
  let prevPage = null;
  window.addEventListener("pageshow", () => {
    try {
      const last = sessionStorage.getItem("radar:last");
      if (last !== here) prevPage = last;   // a bfcache restore keeps the earlier value
      sessionStorage.setItem("radar:last", here);
    } catch (_) { /* storage blocked: Back just loads the page */ }
  });
  document.querySelectorAll(".js-back").forEach((a) => a.addEventListener("click", (e) => {
    try {
      const target = new URL(a.href, location.href);
      if (prevPage && prevPage === target.pathname + target.search && history.length > 1) {
        e.preventDefault();
        history.back();
      }
    } catch (_) { /* fall back to the normal link */ }
  }));

  // Coming back to a list restored from the browser's memory: bring scores and the banner up to date
  // (also restored from the browser's cache: that copy can be minutes old)
  window.addEventListener("pageshow", (e) => {
    fadeOpened();
    refreshScores();
    if (e.persisted || performance.getEntriesByType("navigation")[0]?.type === "back_forward") {
      document.dispatchEvent(new Event("visibilitychange"));
    }
  });

  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/sw.js").catch(() => {});
  }

  // ---- Notifications page ----
  const pushBox = document.getElementById("push-box");
  if (pushBox) {
    const status = document.getElementById("push-status");
    const enableBtn = document.getElementById("push-enable");
    const disableBtn = document.getElementById("push-disable");
    const settingsBtn = document.getElementById("push-settings");   // desktop app only
    settingsBtn?.addEventListener("click", async () => {
      const r = await fetch("/desktop/browser-settings", { method: "POST", credentials: "same-origin",
                                                          headers: { "X-CSRF-Token": csrf } });
      if (!r.ok || !(await r.json()).ok) say("Couldn't open the settings. Use the Win + R command instead.");
    });
    const say = (t) => { status.textContent = t; };
    const b64ToBytes = (b64) => {
      const pad = "=".repeat((4 - (b64.length % 4)) % 4);
      const raw = atob((b64 + pad).replace(/-/g, "+").replace(/_/g, "/"));
      return Uint8Array.from([...raw].map((c) => c.charCodeAt(0)));
    };
    const isIOS = /iPhone|iPad/.test(navigator.userAgent);
    const standalone = window.matchMedia("(display-mode: standalone)").matches || navigator.standalone;
    const supported = "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;

    const refresh = async () => {
      if (!window.isSecureContext) { say("❌ Notifications need a secure (https://) address. See the setup steps below."); return; }
      if (!supported) {
        say(isIOS && !standalone ? "📱 On iPhone: tap Share → Add to Home Screen, open Radar from the home screen, then come back here."
                                 : "❌ This browser doesn't support push notifications.");
        return;
      }
      const reg = await navigator.serviceWorker.ready;
      const sub = await reg.pushManager.getSubscription();
      if (sub) {
        say("✅ Notifications are ON for this device.");
        enableBtn.hidden = true; disableBtn.hidden = false;
        document.querySelectorAll(`[data-endpoint="${CSS.escape(sub.endpoint)}"]`).forEach((el) => el.classList.add("this-device"));
      } else {
        const blocked = Notification.permission === "denied";
        // Desktop app, and this PC already gets alerts through your everyday browser: that's the normal
        // setup (it keeps alerting even when Radar's window is closed), so don't call it an error.
        const pcLabel = pushBox.dataset.pcLabel;
        if (settingsBtn && pcLabel) {
          say(`✅ This PC gets alerts through your everyday browser (“${pcLabel}” below), even when Radar's `
              + "window is closed. Radar's own window doesn't need its own notifications, so there's nothing to do here.");
          enableBtn.hidden = true; disableBtn.hidden = true; settingsBtn.hidden = true;
          return;
        }
        say(blocked
          ? (settingsBtn ? "🚫 Notifications are blocked for Radar's window. Click the button below, set Radar's "
              + "address (127.0.0.1) to Allow, close that window, then press Ctrl+Shift+R here."
            : "🚫 Notifications are blocked for this site. Allow them in your browser's site settings, then reload.")
          : "Notifications are OFF for this device.");
        enableBtn.hidden = blocked; disableBtn.hidden = true;
        if (settingsBtn) settingsBtn.hidden = !blocked;
      }
    };

    // Never sit greyed out forever: say which step is slow, and give up with a clear message
    const step = (label, promise, secs) => {
      say(label);
      return Promise.race([promise, new Promise((_, no) => setTimeout(() =>
        no(new Error(`"${label.replace(/…$/, "")}" took over ${secs} s. Press Ctrl+Shift+R and try again.`)), secs * 1000))]);
    };
    enableBtn.addEventListener("click", async () => {
      try {
        enableBtn.disabled = true;
        // Edge can ask "quietly" with a bell in the address bar, which Radar's window doesn't have, so
        // the question never shows. Don't wait forever: explain how to allow it by hand.
        const perm = Notification.permission === "granted" ? "granted" : await step(
          "Waiting for you to allow notifications…", Notification.requestPermission(), 20).catch(() => {
            throw new Error("Edge didn't show the permission question. "
              + (settingsBtn ? "Click \"Open Radar's notification settings\" below, allow 127.0.0.1, "
                 : "Allow notifications for this site in the browser's site settings, ")
              + "then press Ctrl+Shift+R and click Enable again.");
          });
        if (perm !== "granted") { say("Permission not granted."); return; }
        const keyResp = await fetch("/push/key", { credentials: "same-origin" });
        const { key, error } = await keyResp.json();
        if (!keyResp.ok || !key) throw new Error(error || "Radar couldn't provide a notification key");
        const reg = await step("Starting Radar's background helper…", navigator.serviceWorker.ready, 15);
        const sub = await step("Connecting to the browser's push service…",
          reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: b64ToBytes(key) }), 30);
        say("Saving this device…");
        const r = await fetch("/push/subscribe", {
          method: "POST", credentials: "same-origin",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
          body: JSON.stringify({ subscription: sub.toJSON() }),
        });
        if (!r.ok) throw new Error("server said " + r.status);
        location.reload();
      } catch (err) {
        say("Couldn't turn on notifications: " + err.message);
        if (settingsBtn) settingsBtn.hidden = false;
      }
      finally { enableBtn.disabled = false; }
    });

    disableBtn.addEventListener("click", async () => {
      const reg = await navigator.serviceWorker.ready;
      const sub = await reg.pushManager.getSubscription();
      if (sub) {
        await fetch("/push/unsubscribe", {
          method: "POST", credentials: "same-origin",
          headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
          body: JSON.stringify({ endpoint: sub.endpoint }),
        });
        await sub.unsubscribe();
      }
      location.reload();
    });
    refresh();
  }
})();


// --- Phone: say so when Radar has stopped ----------------------------------------------------------
// On the phone, Radar stops itself a few minutes after you leave (to save battery). Android doesn't let
// Radar close the app window it was shown in, so instead of a stale page that looks alive, the window
// says Radar has stopped, and reloads by itself as soon as Radar is running again.
(() => {
  if (document.body.dataset.phone !== "1") return;
  let down = 0, shown = null, timer = null, firstCheck = true;
  const show = () => {
    if (shown) return;
    shown = document.createElement("div");
    shown.className = "stopped-overlay";
    shown.setAttribute("role", "alertdialog");
    shown.innerHTML = '<div class="stopped-box"><h2>Radar has stopped</h2>'
      + "<p>It closes itself a few minutes after you leave, to save battery.</p>"
      + "<p>Tap the <b>Radar</b> widget on your home screen to start it again. This page reloads by itself once it's running.</p>"
      + "<p class=\"src\">What's behind this message is an old saved copy of the page, so its scores and grouping may be out of date. You can also just close this window.</p></div>";
    document.body.appendChild(shown);
  };
  const check = async () => {
    try {
      const r = await fetch("/healthz", { cache: "no-store" });
      if (!r.ok) throw new Error(String(r.status));
      if (shown) { location.reload(); return; }
      down = 0;
    } catch (_) {
      down += 1;
      // Right after opening: Radar not answering means this is an old saved copy of the page, so say so
      // at once. Later on, wait for two misses in a row so a single hiccup doesn't flash it.
      if (firstCheck || down >= 2) show();
    } finally {
      firstCheck = false;
    }
  };
  const loop = () => {
    clearTimeout(timer);
    if (document.visibilityState !== "visible") return;   // nothing runs while the window is in the background
    check().finally(() => { timer = setTimeout(loop, shown ? 5000 : 20000); });
  };
  document.addEventListener("visibilitychange", () => { down = 0; firstCheck = true; loop(); });
  window.addEventListener("pageshow", () => { down = 0; firstCheck = true; loop(); });
  loop();
})();

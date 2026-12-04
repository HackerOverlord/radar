// Radar voice recap: setup (topics, time window, voice) and the narrated slideshow.
// Speech uses the browser's built-in voices (in Edge that includes Microsoft's natural online voices).
(function () {
  const setup = document.getElementById("recap-setup");
  if (!setup) return;
  const $ = (id) => document.getElementById(id);
  const csrf = document.querySelector('meta[name="csrf-token"]')?.content || "";
  const synth = window.speechSynthesis;
  const store = {
    get(k) { try { return localStorage.getItem(k); } catch (_) { return null; } },
    set(k, v) { try { localStorage.setItem(k, v); } catch (_) { /* private mode */ } },
  };

  // ---------- time window: slider steps + presets ----------
  const STEPS = [15, 30, 45, 60, 90, 120, 180, 240, 360, 480, 720, 960, 1440, 2160, 2880, 4320];
  const maxMin = parseInt(setup.dataset.max, 10) || 4320;
  const sinceLast = setup.dataset.sinceLast === "" ? null : parseInt(setup.dataset.sinceLast, 10);
  const slider = $("window");
  let minutes = parseInt(slider.dataset.initial, 10) || 120;

  const label = (m) => {
    if (m < 60) return `last ${m} min`;
    const h = Math.floor(m / 60), r = m % 60;
    if (m >= 1440 && m % 1440 === 0) return m === 1440 ? "last 24 hours" : `last ${m / 1440} days`;
    return `last ${h} h${r ? ` ${r} min` : ""}`;
  };
  const nearest = (m) => STEPS.reduce((best, s, i) => Math.abs(s - m) < Math.abs(STEPS[best] - m) ? i : best, 0);
  const setMinutes = (m, fromSlider) => {
    minutes = Math.max(5, Math.min(maxMin, Math.round(m)));
    if (!fromSlider) slider.value = nearest(minutes);
    $("window-label").textContent = label(minutes);
    highlight((b) => !!b.dataset.min && parseInt(b.dataset.min, 10) === minutes);
  };
  // Exactly one time button is highlighted (or none, when the slider is on a custom value).
  // Always pass true/false: classList.toggle(name, undefined) would FLIP the class instead.
  function highlight(isOn) {
    document.querySelectorAll(".hud-presets .hud-btn").forEach((b) => b.classList.toggle("on", Boolean(isOn(b))));
  }
  slider.addEventListener("input", () => setMinutes(STEPS[slider.value], true));
  document.querySelectorAll(".hud-presets .hud-btn").forEach((b) => b.addEventListener("click", () => {
    if (b.dataset.min) return setMinutes(parseInt(b.dataset.min, 10));
    if (b.dataset.preset === "today") {
      const now = new Date(), midnight = new Date(now); midnight.setHours(0, 0, 0, 0);
      setMinutes(Math.max(15, (now - midnight) / 60000));
      $("window-label").textContent = "today";
      highlight((x) => x === b);
    } else if (b.dataset.preset === "since" && sinceLast !== null) {
      setMinutes(Math.max(5, sinceLast));
      $("window-label").textContent = `since last recap (${label(minutes).replace("last ", "")})`;
      highlight((x) => x === b);
    }
  }));
  setMinutes(minutes);

  // ---------- voices ----------
  const voiceSel = $("voice"), rate = $("rate");
  rate.value = store.get("recap.rate") || "1.1";
  const showRate = () => { $("rate-val").textContent = `${parseFloat(rate.value).toFixed(2)}×`; };
  // Changing speed mid-recap: say the current sentence again at the new speed
  rate.addEventListener("input", () => { store.set("recap.rate", rate.value); showRate(); respeak(); });
  showRate();

  let voices = [];
  const score = (v) => (/natural|online|neural/i.test(v.name) ? 0 : 10) + (/en-GB/i.test(v.lang) ? 0 : /en-CA/i.test(v.lang) ? 1 : 2);
  const loadVoices = () => {
    if (!synth) { voiceSel.innerHTML = "<option>Voice not supported in this browser</option>"; return; }
    voices = synth.getVoices().filter((v) => /^en/i.test(v.lang)).sort((a, b) => score(a) - score(b) || a.name.localeCompare(b.name));
    if (!voices.length) return;
    const saved = store.get("recap.voice");
    voiceSel.innerHTML = "";
    voices.forEach((v, i) => {
      const o = document.createElement("option");
      o.value = v.name;
      o.textContent = `${v.name.replace(/^Microsoft /, "").replace(/ - English.*$/, "")} (${v.lang})${/natural|online/i.test(v.name) ? " ★" : ""}`;
      if (saved ? v.name === saved : i === 0) o.selected = true;
      voiceSel.appendChild(o);
    });
  };
  if (synth) { loadVoices(); synth.addEventListener?.("voiceschanged", loadVoices); }
  setTimeout(() => { if (synth && !voices.length) voiceSel.innerHTML = "<option>Default voice</option>"; }, 2500);
  voiceSel.addEventListener("change", () => store.set("recap.voice", voiceSel.value));
  const voice = () => voices.find((v) => v.name === voiceSel.value) || null;

  // ---------- speech out ----------
  // Text is spoken sentence by sentence (long single utterances get cut off in some browsers). The
  // story narration remembers which sentence it reached, so after a question it resumes right there.
  // Text goes to the voice in natural chunks of 2-3 sentences (up to ~240 characters). One sentence at a
  // time made the voice restart its intonation and pause after every sentence, which sounds robotic;
  // much longer chunks get cut off by some browsers.
  const sentences = (text) => (String(text).match(/[^.!?]+[.!?]+["')\]]*|[^.!?]+$/g) || [text]).map((x) => x.trim()).filter(Boolean);
  const split = (text) => {
    const out = [];
    for (const sentence of sentences(text)) {
      const last = out[out.length - 1];
      if (last && last.length + sentence.length + 1 <= 240 && (last.match(/[.!?]/g) || []).length < 3) {
        out[out.length - 1] = `${last} ${sentence}`;
      } else out.push(sentence);
    }
    return out;
  };
  let speakToken = 0;
  let slideSpeech = null;   // {parts, i, onDone} for the story currently being narrated

  function caption(who, text) {
    const c = $("st-caption");
    if (!c) return;
    c.replaceChildren();
    if (who) { const b = document.createElement("span"); b.className = "who"; b.textContent = `${who}:`; c.appendChild(b); }
    c.appendChild(document.createTextNode(who ? ` ${String(text).trim()}` : text));
  }

  let current = null;   // what is being spoken right now: {state, who}
  function speakParts(state, who) {
    const token = ++speakToken;
    current = { state, who };
    if (!synth) {  // no speech available: show the words and give time to read them
      const rest = state.parts.slice(state.i).join(" ");
      caption(who, rest);
      setTimeout(() => { if (token === speakToken) { state.i = state.parts.length; state.onDone(); } },
        Math.max(3000, rest.length * 55));
      return;
    }
    synth.cancel();
    const next = () => {
      if (token !== speakToken) return;
      if (state.i >= state.parts.length) { setSpeaking(false); state.onDone(); return; }
      const sentence = state.parts[state.i];
      const u = new SpeechSynthesisUtterance(sentence);
      const v = voice(); if (v) { u.voice = v; u.lang = v.lang; }
      u.rate = parseFloat(rate.value) || 1;
      u.onstart = () => { caption(who, sentence); setSpeaking(true); };
      u.onend = () => { if (token === speakToken) { state.i++; next(); } };
      // If the voice fails, show the sentence and pause long enough to read it (never race ahead)
      u.onerror = () => {
        if (token !== speakToken) return;
        caption(who, sentence);
        setTimeout(() => { if (token === speakToken) { state.i++; next(); } }, Math.max(1500, sentence.length * 55));
      };
      synth.speak(u);
    };
    next();
  }
  let respeakTimer = null;
  function respeak() {
    clearTimeout(respeakTimer);
    respeakTimer = setTimeout(() => {   // wait until the slider stops moving
      if (!synth || !synth.speaking || !current || current.state.i >= current.state.parts.length) return;
      speakParts(current.state, current.who);   // same sentence again, new speed
    }, 250);
  }
  function speak(text, onDone, who) { speakParts({ parts: split(text), i: 0, onDone }, who); }
  function stopSpeaking() { speakToken++; if (synth) synth.cancel(); setSpeaking(false); }
  function setSpeaking(on) { document.getElementById("stage")?.classList.toggle("speaking", on); }

  $("voice-test").addEventListener("click", () =>
    speak("Radar online. This is how your recap will sound.", () => {}));

  // ---------- build + present ----------
  const stage = $("stage");
  let deck = null, pos = -1, paused = false, clockTimer = null;

  // One recap at a time. While one is being prepared, more clicks are ignored (they used to start a
  // second one that restarted the screen when it finished), and ✕ Cancel / closing the screen stops it.
  let building = null;   // AbortController of the recap being prepared
  function setBusy(on, text) {
    $("recap-go").disabled = on;
    document.querySelectorAll(".js-story-go").forEach((b) => { b.disabled = on; });
    $("recap-cancel").hidden = !on;
    if (text !== undefined) $("recap-status").textContent = text;
    stage.classList.toggle("building", on);
  }
  function cancelBuild(quiet) {
    if (!building) return false;
    building.abort();
    building = null;
    stopSpeaking();
    setBusy(false, quiet ? "" : "Cancelled.");
    if (!stage.hidden && !quiet) caption("", "Cancelled.");
    return true;
  }
  async function build(url, body, waitText, waitSpeech) {
    if (building) return;   // already preparing one: ignore the extra click
    building = new AbortController();
    const mine = building;
    setBusy(true, waitText);
    if (!stage.hidden) caption("", waitText);
    if (synth) speak(waitSpeech, () => {});   // speech needs a user gesture in some browsers
    try {
      const r = await fetch(url, {
        method: "POST", credentials: "same-origin", signal: mine.signal,
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify(body),
      });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const result = await r.json();
      if (building !== mine) return;   // cancelled while the answer was on its way
      deck = result;
      building = null;
      setBusy(false, deck.note || "");
      present();
      loadPast();   // it's now in "Past recaps"
    } catch (err) {
      if (err.name === "AbortError" || building !== mine) return;   // cancelled: already handled
      building = null;
      setBusy(false, err.message === "Failed to fetch" || err.name === "TypeError"
        ? "Couldn't reach Radar. Check that the Radar icon is in the tray (it may have been restarting), then try again."
        : `Couldn't build the recap (${err.message}).`);
    }
  }
  $("recap-cancel").addEventListener("click", () => cancelBuild(false));

  // ---- Past recaps: replay word for word (the saved recap is played again; no AI, no tokens) ----
  const pastPanel = $("past-panel"), pastList = $("past-list");
  const agoShort = (iso) => {
    const m = (Date.now() - Date.parse(iso)) / 60000;
    return m < 60 ? `${Math.max(1, Math.floor(m))}m ago` : m < 1440 ? `${Math.floor(m / 60)}h ago` : `${Math.floor(m / 1440)}d ago`;
  };
  function renderPast(list) {
    pastPanel.hidden = !list.length;
    $("past-count").textContent = list.length;
    pastList.replaceChildren(...list.map((r) => {
      const li = document.createElement("li"); li.dataset.id = r.id;
      const main = document.createElement("div"); main.className = "past-main";
      const b = document.createElement("b"); b.textContent = (r.kind === "story" ? "🎧 " : "") + r.label;
      const meta = document.createElement("span"); meta.className = "src";
      const t = document.createElement("time"); t.className = "js-ago"; t.dateTime = r.created; t.textContent = agoShort(r.created);
      meta.append(t, ` · ${r.window || ""}`);
      main.append(b, meta);
      const play = document.createElement("button"); play.type = "button"; play.className = "hud-btn small js-replay";
      play.dataset.id = r.id; play.textContent = "▶ Replay";
      const del = document.createElement("button"); del.type = "button"; del.className = "hud-btn small js-past-del";
      del.dataset.id = r.id; del.title = "Delete this recap"; del.textContent = "✕";
      li.append(main, play, del);
      return li;
    }));
  }
  async function loadPast() {
    try {
      const r = await fetch("/recap/past", { credentials: "same-origin" });
      if (r.ok) renderPast((await r.json()).recaps || []);
    } catch (_) { /* offline: keep the list as it is */ }
  }
  pastList?.addEventListener("click", async (e) => {
    const play = e.target.closest(".js-replay"), del = e.target.closest(".js-past-del");
    if (play) {
      if (building) return;   // a recap is being prepared: let it finish (or Cancel it) first
      try {
        const r = await fetch(`/recap/past/${play.dataset.id}`, { credentials: "same-origin" });
        if (!r.ok) throw new Error(r.status === 404 ? "That recap was deleted." : `HTTP ${r.status}`);
        deck = await r.json();
        $("recap-status").textContent = "";
        if (synth) speak("Replaying.", () => {});   // unlocks speech in some browsers
        present();
      } catch (err) { $("recap-status").textContent = `Couldn't replay it: ${err.message}`; }
    } else if (del) {
      try {
        await fetch(`/recap/past/${del.dataset.id}/delete`, { method: "POST", credentials: "same-origin",
                                                              headers: { "X-CSRF-Token": csrf } });
        loadPast();
      } catch (_) { $("recap-status").textContent = "Couldn't delete it right now."; }
    }
  });
  $("st-cancel").addEventListener("click", () => cancelBuild(false));   // inside the recap screen

  $("recap-go").addEventListener("click", () => {
    const topics = [...document.querySelectorAll('input[name="topic"]:checked')].map((c) => c.value);
    if (!topics.length) { $("recap-status").textContent = "Pick at least one topic."; return; }
    build("/recap/build", { topics, minutes, limit: parseInt($("limit").value, 10),
                            include_unconfirmed: $("include-unconfirmed").checked },
          "Scanning stories and writing your recap… (this can take up to a minute)", "Scanning.");
  });

  function present() {
    stage.hidden = false;
    document.body.classList.add("stage-open");
    $("st-window").textContent = deck.replay
      ? `REPLAY · ${new Date(deck.saved_at).toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" })} · ${deck.window} · questions use today's news`
      : `RECAP · ${deck.window}`;
    paused = false; $("st-play").textContent = "⏸";
    qa = [];
    const tick = () => { $("st-clock").textContent = new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }); };
    tick(); clearInterval(clockTimer); clockTimer = setInterval(tick, 15000);
    deck.slides.forEach((s) => { const im = new Image(); im.src = `/recap/img/${s.id}`; }); // warm the picture cache
    go(-1);
  }

  const total = () => deck.slides.length;
  const currentSlide = () => (deck && pos >= 0 && pos < total() ? deck.slides[pos] : null);

  function narrate(text, onDone) {
    slideSpeech = { parts: split(text), i: 0, onDone };
    if (!paused) speakParts(slideSpeech, "");
  }

  function go(i) {
    stopSpeaking();
    pos = Math.max(-1, Math.min(total(), i));
    const intro = pos === -1, outro = pos === total();
    $("st-intro").hidden = !(intro || outro);
    $("st-slide").hidden = intro || outro;
    $("st-count").textContent = intro ? "BRIEFING" : outro ? "END" : `${pos + 1} / ${total()}`;
    showNotCovered(outro);
    if (intro || outro) {
      const text = intro ? deck.intro : deck.outro;
      $("st-intro-text").textContent = text;
      narrate(text, () => { if (intro && total()) go(0); else finish(); });
      return;
    }
    const s = deck.slides[pos];
    const sev = s.severity;
    $("st-sev").textContent = sev === null || sev === undefined ? "–" : sev;
    $("st-sev").className = "sev " + (sev === null || sev === undefined ? "sev-none"
      : sev >= 9 ? "sev-crit" : sev >= 7 ? "sev-high" : sev >= 4 ? "sev-med" : "sev-low");
    $("st-cat").textContent = s.category;
    $("st-cat").className = `chip cat-${s.category}`;
    $("st-follow").hidden = !s.followup;
    $("st-follow").textContent = s.update_note ? "↻ major update" : "↻ update";
    $("st-unconf").hidden = !s.unconfirmed;
    $("st-src").textContent = s.source || "";
    $("st-title").textContent = s.title;
    const lis = (arr) => (arr || []).map((p) => { const li = document.createElement("li"); li.textContent = p; return li; });
    const diff = s.diff && s.diff.new && s.diff.new.length ? s.diff : null;
    $("st-diff").hidden = !diff;
    $("st-before").replaceChildren(...lis(diff ? diff.before : []));
    $("st-new").replaceChildren(...lis(diff ? diff.new : []));
    $("st-points").replaceChildren(...lis(diff ? [] : s.points));   // the comparison replaces the generic points
    const open = $("st-open");
    if (s.url && /^https?:\/\//.test(s.url)) { open.href = s.url; open.hidden = false; } else open.hidden = true;
    const img = $("st-img"), card = $("st-card");
    $("st-card-cat").textContent = s.category.toUpperCase();
    card.className = `slide-card cat-${s.category}`;
    img.hidden = true; card.hidden = false;
    img.onload = () => { if (deck.slides[pos] === s) { img.hidden = false; card.hidden = true; } };
    img.onerror = () => { img.hidden = true; card.hidden = false; };
    img.src = `/recap/img/${s.id}`;
    $("st-frame").classList.remove("sweep"); void $("st-frame").offsetWidth; $("st-frame").classList.add("sweep");
    narrate(s.narration, () => setTimeout(() => !paused && go(pos + 1), 700));
  }

  // End screen: the stories this recap didn't go over, grouped by topic, each with its picture
  // (straight from the database and the article pages: no AI tokens)
  const TOPIC_NAMES = { "ai-security": "AI security", ai: "AI developments", vuln: "Vulnerabilities",
    kev: "Exploited in the wild (KEV)", breach: "Breaches", malware: "Malware", threat: "Threats & attacks",
    policy: "Policy & law", security: "Security", other: "Other" };
  const TOPIC_ICONS = { "ai-security": "🛡", ai: "🤖", vuln: "🩹", kev: "🔥", breach: "🔓", malware: "🦠",
    threat: "🎯", policy: "⚖", security: "🔐", other: "📰" };
  function showNotCovered(show) {
    const rest = (deck && deck.not_covered) || [];
    $("st-rest").hidden = !show || !rest.length;
    if (!show || !rest.length) return;
    $("st-rest-n").textContent = `· ${rest.length}`;
    const groups = new Map();   // keeps the order stories come in: most important topic first
    rest.forEach((r) => {
      const cat = r.category || "other";
      if (!groups.has(cat)) groups.set(cat, []);
      groups.get(cat).push(r);
    });
    const blocks = [];
    groups.forEach((items, cat) => {
      const h = document.createElement("h4");
      h.className = "rest-topic";
      h.textContent = `${TOPIC_ICONS[cat] || "📰"} ${TOPIC_NAMES[cat] || cat} · ${items.length}`;
      const ul = document.createElement("ul");
      ul.append(...items.map((r) => {
        const li = document.createElement("li");
        const thumb = document.createElement("div");
        thumb.className = `rest-thumb cat-${cat}`;
        const icon = document.createElement("span");
        icon.textContent = TOPIC_ICONS[cat] || "📰";   // under the picture; shows if there's no picture
        const img = document.createElement("img");
        img.alt = ""; img.loading = "lazy"; img.decoding = "async";   // only fetched when scrolled into view
        img.onerror = () => img.remove();
        img.src = `/recap/img/${r.id}`;
        thumb.append(icon, img);
        const body = document.createElement("div");
        body.className = "rest-body";
        const a = document.createElement("a");
        a.href = `/item/${r.id}`; a.textContent = r.title;
        const meta = document.createElement("span");
        meta.className = "src";
        const sev = document.createElement("span");
        const v = r.severity;
        sev.className = "sev " + (v === null || v === undefined ? "sev-none"
          : v >= 9 ? "sev-crit" : v >= 7 ? "sev-high" : v >= 4 ? "sev-med" : "sev-low");
        sev.textContent = v === null || v === undefined ? "–" : v;
        meta.append(sev, ` ${r.source}${r.why === "unconfirmed" ? " · ⚠ unconfirmed" : ""}`);
        body.append(a, meta);
        const hear = document.createElement("button");
        hear.type = "button"; hear.className = "hud-btn small"; hear.textContent = "🎧"; hear.title = "Recap this story";
        hear.addEventListener("click", () => { caption("", "Reading up on that story…"); recapStory(r.id); });
        li.append(thumb, body, hear);
        return li;
      }));
      blocks.push(h, ul);
    });
    $("st-rest-list").replaceChildren(...blocks);
  }

  function finish() { setSpeaking(false); caption("", "Done. Ask a question, go back, or close."); }

  function pause(note) {
    paused = true; $("st-play").textContent = "▶";
    stopSpeaking(); stopListening();
    if (note) caption("", note);
  }
  function resume() {
    paused = false; $("st-play").textContent = "⏸";
    if (slideSpeech && slideSpeech.i < slideSpeech.parts.length) speakParts(slideSpeech, "");  // pick up mid-story
    else if (pos >= total()) finish();
    else go(pos + 1);
  }

  function close() {
    cancelBuild(true);
    stopSpeaking(); stopListening(); clearInterval(clockTimer);
    stage.hidden = true; document.body.classList.remove("stage-open");
  }

  // ---------- questions: speech in (Edge/Chrome speech recognition) or typed ----------
  const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
  let rec = null, qa = [];
  if (!SR) { $("st-ask").hidden = true; $("st-q").placeholder = "Type a question about this story"; }

  function setMode(mode) {
    stage.classList.toggle("listening", mode === "listening");
    stage.classList.toggle("thinking", mode === "thinking");
  }

  function listen(onText, onNothing, continuous) {
    if (!SR) { $("st-q").focus(); return; }
    stopListening();
    stopSpeaking();
    const r = new SR();
    rec = r;
    r.lang = navigator.language || "en-US";
    r.interimResults = true;
    r.continuous = !!continuous;
    let final = "", blocked = false;
    // Safety net: if the mic never hears anything (no mic, muted, wrong device), don't hang on "Listening…"
    let quiet = setTimeout(() => { try { r.stop(); } catch (_) { /* ignore */ } }, continuous ? 30000 : 8000);
    r.onresult = (e) => {
      clearTimeout(quiet);
      quiet = setTimeout(() => { try { r.stop(); } catch (_) { /* ignore */ } }, continuous ? 30000 : 4000);
      let interim = "";
      for (let i = e.resultIndex; i < e.results.length; i++) {
        if (e.results[i].isFinal) final += e.results[i][0].transcript; else interim += e.results[i][0].transcript;
      }
      caption("You", ` ${(final + interim).trim() || "…"}`);
    };
    r.onerror = (e) => {
      if (e.error === "not-allowed" || e.error === "service-not-allowed") {
        blocked = true;
        caption("", "The microphone is blocked. Allow it from the 🔒 icon (Microphone → Allow), or type your question below.");
      }
    };
    r.onend = () => {
      clearTimeout(quiet);
      if (rec === r) rec = null;
      setMode("");
      const t = final.trim();
      if (t) onText(t); else if (!blocked && onNothing) onNothing();
    };
    setMode("listening");
    caption("", "Listening…");
    try { r.start(); } catch (_) { setMode(""); rec = null; }
  }
  function stopListening() { if (rec) { try { rec.stop(); } catch (_) { /* already stopped */ } } }

  function command(text) {
    const t = text.toLowerCase().replace(/[^a-z ]/g, "").replace(/\s+/g, " ").trim().replace(/ please$/, "");
    if (/^(continue|keep going|go on|resume|carry on|play|yes|yeah|yep|sure|ok|okay|go ahead|yes please)$/.test(t)) return "continue";
    if (/^(skip|next|next story|skip it|skip this|skip this one|move on)$/.test(t)) return "next";
    if (/^(go back|back|previous|previous story|last story)$/.test(t)) return "prev";
    if (/^(repeat|repeat that|say that again|again|start this one again)$/.test(t)) return "repeat";
    if (/^(open|open it|open the article|open article|show me the article)$/.test(t)) return "open";
    if (/^(stop|close|exit|quit|end|stop the recap|stop the podcast)$/.test(t)) return "stop";
    if (/^(no|nope|no thanks|pause|wait|hold on|not yet)$/.test(t)) return "hold";
    return null;
  }

  function run(cmd) {
    if (cmd === "continue") return resume();
    if (cmd === "next") { paused = false; $("st-play").textContent = "⏸"; return go(pos + 1); }
    if (cmd === "prev") { paused = false; $("st-play").textContent = "⏸"; return go(pos - 1); }
    if (cmd === "repeat") { paused = false; $("st-play").textContent = "⏸"; return go(pos); }
    if (cmd === "open") {
      const s = currentSlide();
      if (s && /^https?:\/\//.test(s.url || "")) window.open(s.url, "_blank", "noopener,noreferrer");
      return pause("Paused. The article opened in a new window. Press ▶ or say continue.");
    }
    if (cmd === "stop") return close();
    return pause("Paused. Press ▶ or say continue when you're ready.");
  }

  async function handle(text, spoken) {
    const cmd = command(text);
    if (cmd) return run(cmd);
    pause();
    setMode("thinking");
    caption("You", ` ${text}`);
    const s = currentSlide();
    let ans;
    try {
      const r = await fetch("/recap/ask", {
        method: "POST", credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
        body: JSON.stringify({ question: text, current: s ? s.id : null, ids: deck.slides.map((x) => x.id), history: qa.slice(-4) }),
      });
      ans = r.ok ? await r.json() : { answer: "Sorry, I couldn't get an answer from Radar." };
    } catch (_) {
      ans = { answer: "Sorry, I couldn't reach Radar to answer that." };
    }
    setMode("");
    qa.push({ q: text, a: ans.answer });
    const more = pos >= total() ? " Anything else?" : " Want me to continue?";
    speak(ans.answer + more, () => {
      if (spoken && SR) listen((t) => handle(t, true), () => caption("", "Paused. Press ▶ to continue, or ✋ to ask something else."));
      else caption("", "Paused. Press ▶ to continue, or ask something else.");
    }, "Radar");
  }

  function startAsk(continuous) {
    pause();
    listen((t) => handle(t, true), () => caption("", "I didn't catch that. Tap ✋ to try again, or press ▶ to continue."), continuous);
  }

  $("st-ask").addEventListener("click", () => { if (rec) stopListening(); else startAsk(false); });
  $("st-askform").addEventListener("submit", (e) => {
    e.preventDefault();
    const q = $("st-q").value.trim();
    if (!q) return;
    $("st-q").value = "";
    handle(q, false);
  });

  $("st-prev").addEventListener("click", () => run("prev"));
  $("st-next").addEventListener("click", () => run("next"));
  $("st-close").addEventListener("click", close);
  $("st-play").addEventListener("click", () => { if (paused) resume(); else pause(); });

  // ---------- one story: from its page ("Recap this story") or found by title/keywords ----------
  function recapStory(id) {
    build("/recap/story", { id }, "Reading the full story and its other sources… (this can take up to a minute)",
          "Reading up on it.");
  }
  document.querySelectorAll(".js-story-go").forEach((b) =>
    b.addEventListener("click", () => recapStory(parseInt(b.dataset.id, 10))));

  const findStatus = (t) => { $("find-status").textContent = t; };
  let found = [];
  function pickWord(text) {
    const t = text.toLowerCase().replace(/[^a-z0-9 ]/g, " ").replace(/\s+/g, " ").trim();
    if (/\b(none|neither|no|nope|not those|none of (these|those|them)|wrong)\b/.test(t)) return "none";
    if (/\b(1|one|first|top)\b/.test(t)) return 0;
    if (/\b(2|two|second|middle)\b/.test(t)) return 1;
    if (/\b(3|three|third|last)\b/.test(t)) return 2;
    if (/\b(yes|yeah|yep|that one|correct|right)\b/.test(t) && found.length === 1) return 0;
    return null;
  }
  function choose(i) {
    const m = found[i];
    if (!m) return;
    findStatus(`Recapping: ${m.title}`);
    recapStory(m.id);
  }
  function askWhich(spoken) {
    const n = found.length;
    const lines = found.map((m, i) => `${["One", "Two", "Three"][i]}: ${m.title}, from ${m.source}.`).join(" ");
    const q = n === 1 ? `I found one match. ${lines} Is that the one?` : `I found ${n} matches. ${lines} Which one, or none of these?`;
    findStatus(n === 1 ? "Is this the story you mean?" : "Which one did you mean?");
    if (!spoken || !synth) return;   // typed search: just tap the right one
    speak(q, () => {
      if (!SR) return;
      hear((t) => {
        const pick = pickWord(t);
        if (pick === "none") { findStatus("Okay. Try different words."); speak("Okay. Try different words.", () => {}); }
        else if (pick === null) findStatus(`I heard "${t}". Tap the right story, or say one, two or three.`);
        else choose(pick);
      });
    });
  }
  async function findStory(q, spoken) {
    if (!q.trim()) return;
    findStatus("Searching Radar's stories…");
    $("find-results").replaceChildren();
    try {
      const r = await fetch(`/recap/find?q=${encodeURIComponent(q)}`, { credentials: "same-origin" });
      found = r.ok ? (await r.json()).matches : [];
    } catch (_) { found = []; }
    if (!found.length) {
      findStatus("I couldn't find that in Radar's stories. Try other words, or a name or company from the headline.");
      if (spoken && synth) speak("I couldn't find that. Try other words.", () => {});
      return;
    }
    $("find-results").replaceChildren(...found.map((m, i) => {
      const li = document.createElement("li");
      const n = document.createElement("span"); n.className = "n"; n.textContent = `${i + 1}`;
      const t = document.createElement("div"); t.className = "t";
      const b = document.createElement("b"); b.textContent = m.title;
      const meta = document.createElement("span");
      meta.textContent = `${m.source}${m.articles > 1 ? ` · ${m.articles} articles` : ""}${m.unconfirmed ? " · ⚠ unconfirmed" : ""}`;
      t.append(b, meta);
      const go = document.createElement("button"); go.type = "button"; go.className = "hud-btn"; go.textContent = "▶ This one";
      go.addEventListener("click", () => choose(i));
      li.append(n, t, go);
      return li;
    }));
    askWhich(spoken);
  }
  // one-shot speech recognition for the setup page (the player has its own)
  function hear(onText) {
    if (!SR) return;
    const r = new SR();
    r.lang = navigator.language || "en-US";
    r.interimResults = false;
    $("find-form").closest(".hud-panel").classList.add("listening");
    findStatus("Listening…");
    let said = "";
    const quiet = setTimeout(() => { try { r.stop(); } catch (_) { /* ignore */ } }, 8000);
    r.onresult = (e) => { said = Array.from(e.results).map((x) => x[0].transcript).join(" "); };
    r.onerror = (e) => {
      if (e.error === "not-allowed" || e.error === "service-not-allowed") findStatus("The microphone is blocked. Allow it from the 🔒 icon, or type instead.");
    };
    r.onend = () => {
      clearTimeout(quiet);
      $("find-form").closest(".hud-panel").classList.remove("listening");
      if (said.trim()) onText(said.trim()); else if ($("find-status").textContent === "Listening…") findStatus("I didn't catch that. Try again or type it.");
    };
    try { r.start(); } catch (_) { /* already listening */ }
  }
  $("find-form").addEventListener("submit", (e) => { e.preventDefault(); findStory($("find-q").value, false); });
  if (!SR) $("find-mic").hidden = true;
  $("find-mic").addEventListener("click", () => hear((t) => { $("find-q").value = t; findStory(t, true); }));

  // Keys: tap Space = pause/play, HOLD Space = talk (release to send), arrows = back/next, Esc = close
  let spaceTimer = null, spaceHeld = false;
  document.addEventListener("keydown", (e) => {
    if (stage.hidden || e.target.closest?.("input, textarea, select")) return;
    if (e.code === "Space") {
      e.preventDefault();
      if (e.repeat || spaceTimer) return;
      spaceTimer = setTimeout(() => { spaceHeld = true; startAsk(true); }, 350);
    } else if (e.key === "Escape") close();
    else if (e.key === "-" || e.key === "_" || e.key === "+" || e.key === "=") {
      const step = e.key === "-" || e.key === "_" ? -0.1 : 0.1;
      rate.value = Math.min(2, Math.max(0.8, parseFloat(rate.value) + step)).toFixed(2);
      rate.dispatchEvent(new Event("input"));
    }
    else if (e.key === "ArrowRight") run("next");
    else if (e.key === "ArrowLeft") run("prev");
  });
  document.addEventListener("keyup", (e) => {
    if (stage.hidden || e.code !== "Space" || e.target.closest?.("input, textarea, select")) return;
    e.preventDefault();
    clearTimeout(spaceTimer); spaceTimer = null;
    if (spaceHeld) { spaceHeld = false; stopListening(); }   // release: send what was said
    else if (paused) resume(); else pause();
  });
})();

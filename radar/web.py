"""Flask web app: mobile + desktop UI (installable PWA), password login, JSON API.

    flask --app radar.web run --debug          # development
    gunicorn -w 2 -b 0.0.0.0:8000 radar.web:app  # production
"""
import hmac
import json
import os
import secrets
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

from markupsafe import Markup, escape
from flask import (Flask, Response, abort, flash, g, jsonify, redirect, render_template,
                   render_template_string, send_file,
                   request, send_from_directory, session, url_for)

from . import config, db, sandbox, stories
from .pipeline import run_cycle

STATIC = Path(__file__).parent / "static"


def _secret_key():
    if config.SECRET_KEY:
        return config.SECRET_KEY
    path = Path(config.DB_PATH).parent / "secret_key"
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        path.write_text(secrets.token_hex(32))
        os.chmod(path, 0o600)
    return path.read_text().strip()


app = Flask(__name__)
app.config.update(
    SECRET_KEY=_secret_key(),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=config.COOKIE_SECURE,
    PERMANENT_SESSION_LIFETIME=60 * 60 * 24 * 30,
)
db.init()
try:  # one-time story repair also runs when the website starts, not only in the worker
    stories.repair_v2(lambda m: print(m, flush=True))
    stories.recheck_social_v3(lambda m: print(m, flush=True))
    stories.regroup_v4(lambda m: print(m, flush=True))
    stories.feed_order_v5(lambda m: print(m, flush=True))
except Exception as exc:  # never block the website from starting
    print(f"story repair skipped: {exc}", flush=True)

# --- optional: run the hourly worker inside the web process (single-service hosts) ---
if os.environ.get("RUN_WORKER_IN_WEB") == "1" and os.environ.get("RADAR_WORKER_STARTED") != "1":
    os.environ["RADAR_WORKER_STARTED"] = "1"
    from .worker import make_scheduler
    make_scheduler(background=True).start()


# --- security helpers ------------------------------------------------------------
_attempts = defaultdict(deque)


def _rate_limited(ip, limit=5, window=900):
    q = _attempts[ip]
    now = time.time()
    while q and now - q[0] > window:
        q.popleft()
    return len(q) >= limit


def auth_enabled():
    return bool(config.APP_PASSWORD)


# Headers a proxy adds when it passes on someone else's request. Tailscale Serve (HTTPS for your phone)
# connects to Radar from this PC, so without checking these a phone would look like the PC itself.
PROXY_HEADERS = ("Tailscale-User-Login", "Tailscale-User-Name", "X-Forwarded-For", "X-Real-IP", "Forwarded")


def from_this_pc():
    """True only for a request made directly on the computer Radar runs on (not passed on by a proxy)."""
    return request.remote_addr in ("127.0.0.1", "::1") and not any(request.headers.get(h) for h in PROXY_HEADERS)


WEAK_PASSWORDS = {"change-me", "changeme", "change_me", "password", "radar", "admin", "letmein", "123456"}


def password_problem():
    """Why the login password isn't good enough to put Radar where other devices can reach it (or None)."""
    pw = config.APP_PASSWORD or ""
    if not pw:
        return "no APP_PASSWORD is set"
    if pw.lower() in WEAK_PASSWORDS or pw.lower().startswith("change"):
        return "APP_PASSWORD is still a placeholder"
    if len(pw) < 12:
        return "APP_PASSWORD is shorter than 12 characters"
    return None


@app.before_request
def require_password_when_reachable():
    """Your own PC can use Radar without a password. Anything else (a phone over Tailscale, a server
    on the internet) only gets in once a real password is set, so nobody can stumble on an open Radar
    and use your AI keys."""
    if from_this_pc() or request.path.startswith("/static/"):
        return None
    problem = password_problem()
    if problem:
        return Response(
            f"Radar is locked: {problem}. Set a strong APP_PASSWORD (12+ characters) in .env and restart "
            "Radar. Radar only works without a password on the computer it runs on.",
            status=503, mimetype="text/plain")
    return None


def login_required(view):
    @wraps(view)
    def wrapper(*a, **kw):
        if auth_enabled() and not session.get("auth"):
            if request.path.startswith("/api/"):
                return jsonify(error="login required"), 401
            return redirect(url_for("login", next=request.path))
        return view(*a, **kw)
    return wrapper


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


# When someone last used Radar (any page or API call except static files and health checks). Phone mode
# (radar/server.py with RADAR_IDLE_STOP_MINUTES) shuts Radar down after a quiet spell to save battery.
LAST_USED = [time.monotonic()]


@app.before_request
def _start_timer():
    g._t0 = time.perf_counter()
    if not request.path.startswith(("/static/", "/healthz", "/sw.js", "/manifest")):
        LAST_USED[0] = time.monotonic()


@app.after_request
def _log_slow(resp):
    # Any page that takes over a second is written to radar.log, so slowness can be traced to a cause
    took = time.perf_counter() - getattr(g, "_t0", time.perf_counter())
    if took > 1.0 and not request.path.startswith(("/recap/", "/static/")):   # recaps wait on the AI by design
        import logging
        logging.getLogger("radar").warning("slow page %s %s took %.1fs", request.method, request.path, took)
    return resp


@app.before_request
def check_csrf():
    if request.method == "POST" and request.endpoint not in ("login", "api_refresh"):
        sent = request.form.get("csrf") or request.headers.get("X-CSRF-Token", "")
        if not sent or not hmac.compare_digest(sent, session.get("csrf", "")):
            abort(400, "CSRF token missing or invalid")


@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(self), geolocation=()"
    if config.COOKIE_SECURE:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000"
    return resp


def _asset_version():
    """Changes whenever a static file changes, so browsers and the offline cache fetch the new copy."""
    return str(int(max((f.stat().st_mtime for f in STATIC.iterdir() if f.is_file()), default=0)))


@app.context_processor
def inject():
    back = session.get("last_list") or "/"
    if not back.startswith("/") or back.startswith("//"):
        back = "/"
    return {"csrf_token": csrf_token, "auth_enabled": auth_enabled(), "asset_v": _asset_version(), "back_url": back,
            "phone_mode": phone_mode()}


def phone_mode():
    """Radar running on the phone itself (Termux). Only that phone can reach it, and there are no alerts."""
    return os.environ.get("RADAR_PHONE") == "1"


# --- template filters --------------------------------------------------------------
def ago_text(iso):
    try:
        dt = datetime.fromisoformat(iso)
        s = (datetime.now(timezone.utc) - dt).total_seconds()
    except (TypeError, ValueError):
        return ""
    if s < 3600:
        return f"{max(1, int(s // 60))}m ago"
    if s < 86400:
        return f"{int(s // 3600)}h ago"
    return f"{int(s // 86400)}d ago"


@app.template_filter("ago")
def ago(iso):
    """'17m ago', wrapped in a <time> tag that carries the real timestamp so the page can keep the
    wording current while it stays open (app.js updates it every 30 s)."""
    text = ago_text(iso)
    if not text:
        return ""
    try:
        dt = datetime.fromisoformat(iso).astimezone(timezone.utc)
    except (TypeError, ValueError):
        return text
    return Markup(f'<time class="js-ago" datetime="{dt.isoformat()}">{escape(text)}</time>')


@app.template_filter("sevclass")
def sevclass(sev):
    if sev is None:
        return "sev-none"
    return "sev-crit" if sev >= 9 else "sev-high" if sev >= 7 else "sev-med" if sev >= 4 else "sev-low"


@app.template_filter("sevlabel")
def sevlabel(sev):
    if sev is None:
        return "Unrated"
    return "Critical" if sev >= 9 else "High" if sev >= 7 else "Moderate" if sev >= 4 else "Low"


@app.get("/severity")
@login_required
def severity_guide():
    from . import council
    return render_template("severity.html", rubric=council.SEVERITY_RUBRIC)


def score_stage(it):
    """'first look' while a story's score waits for the council's review, 'final' once it's done.
    None when unscored or keyword-guessed (those show their own "score pending" chip)."""
    if not it or it.get("severity") is None or it.get("scored_by") == "keywords":
        return None
    return "final" if (it.get("analysed") or 0) >= 2 else "first look"


app.jinja_env.filters["scorestage"] = score_stage


@app.template_filter("followup")
def followup(item):
    return stories.is_followup(item)


@app.template_filter("sourcelist")
def sourcelist(raw):
    """'Agent team · SecurityWeek||BleepingComputer' -> ['SecurityWeek', 'BleepingComputer']"""
    out = []
    for s in (raw or "").split("||"):
        s = s.replace("Agent team · ", "").strip()
        if s and s not in out:
            out.append(s)
    return out


@app.template_filter("modelname")
def modelname(spec):
    return spec.split(":", 1)[-1].split("/")[-1]


# --- auth routes -------------------------------------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if not auth_enabled():
        return redirect(url_for("index"))
    if request.method == "POST":
        ip = request.headers.get("X-Forwarded-For", request.remote_addr or "?").split(",")[0].strip()
        if _rate_limited(ip):
            flash("Too many attempts. Try again in 15 minutes.")
            return render_template("login.html"), 429
        if hmac.compare_digest(request.form.get("password", "").encode(), config.APP_PASSWORD.encode()):
            session.clear()
            session.permanent = True
            session["auth"] = True
            nxt = request.args.get("next", "/")
            return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else "/")
        _attempts[ip].append(time.time())
        flash("Wrong password.")
    return render_template("login.html")


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# --- pages -------------------------------------------------------------------------
def team_status():
    from . import agents, budget, llm
    if not config.AGENTS_ENABLED:
        return None
    specs = list(dict.fromkeys([*config.AGENT_MODELS, config.TRIAGE_MODEL, *config.COUNCIL_MODELS,
                                *config.SHARED_MODELS, *config.FALLBACK_MODELS,
                                *config.BACKUP_MODELS, config.RECAP_MODEL]))
    row = db.connect().execute("SELECT value FROM kv WHERE key = 'heartbeat'").fetchone()
    last_any = row[0] if row else None
    from . import search
    yt = None
    if os.environ.get("YOUTUBE_API_KEY"):
        yt = {"left": max(0, int(search.youtube_quota_left() // search.YT_SEARCH_COST)),
              "cap": config.YOUTUBE_DAILY_UNITS // search.YT_SEARCH_COST, "channels": len(config.YOUTUBE_CHANNELS)}
    from . import accounts
    trusted = sorted(accounts.label(a) for a in accounts.trusted_set())
    return {"last": agents.last_sweep(), "running": agents.sweeping(), "count": config.AGENT_COUNT, "worker_seen": last_any, "youtube": yt,
            "trusted": trusted,
            "budgets": [b for b in budget.status(specs) if llm.is_configured(b["spec"])],
            "resets_in_h": round(budget.seconds_to_midnight() / 3600, 1), "tz": config.TIMEZONE}


def feed_key(item):
    """Where a card sits in the feed: the same value list_items sorts by."""
    return item.get("feed_at") or item.get("first_reported") or item.get("published") or ""


VIEWS = [("all", "All"), ("ai-security", "AI Security"), ("ai", "AI"),
         ("security", "Cyber"), ("advisories", "Advisories"), ("kits", "🧪 Kits"), ("starred", "★ Saved")]


@app.get("/")
@login_required
def index():
    view = request.args.get("view", "all")
    if view not in dict(VIEWS):
        view = "all"
    q = (request.args.get("q") or "").strip()[:100]
    sev = request.args.get("sev", type=int) or 0
    page = max(1, request.args.get("page", type=int) or 1)
    # Searching looks across every tab unless you tick "only this tab"
    in_tab = request.args.get("in_tab") == "1"
    list_view = view if (not q or in_tab) else "all"
    items = db.list_items(view="all" if list_view == "starred" else list_view, q=q or None, min_severity=sev,
                          starred=view == "starred" and (in_tab or not q), limit=40, offset=(page - 1) * 40)
    # Remember this list (tab, search, filter, page) so "Back" returns here instead of resetting to All
    session["last_list"] = request.full_path.rstrip("?")
    from .find import explain
    return render_template("index.html", items=items, view=view, views=VIEWS, q=q, sev=sev, page=page,
                           in_tab=in_tab, q_explained=explain(q) if q else "",
                           briefing=db.latest_briefing() if page == 1 and not q else None,
                           stats=db.stats(), last_run=db.last_run(), team=team_status(),
                           newest_key=(feed_key(items[0]) if items else "") if page == 1 and not q and view != "starred" else None)


@app.get("/item/<int:item_id>")
@login_required
def item(item_id):
    it = db.get_item(item_id) or abort(404)
    if not it["read"]:
        db.update_item(item_id, read=1)
    try:
        db.record_view(it)
    except Exception:
        pass  # history is a convenience; never block opening a story
    from . import availability
    availability.check_in_background(it)  # is the original still online? (once a day, in the background)
    source_gone = availability.status(it) == "gone"
    cves = sandbox.find_cves(f"{it['title']} {it.get('content') or ''}")
    related = []
    if cves and it["kind"] == "news":
        conn = db.connect()
        for cve in cves[:5]:
            row = conn.execute("SELECT id, title FROM items WHERE kind='advisory' AND extra LIKE ?",
                               (f'%"{cve}"%',)).fetchone()
            if row:
                related.append(dict(row))
    return render_template("item.html", it=it, opinions=db.opinions_for(item_id), cves=cves, related=related,
                           thread=stories.thread(it), sources=stories.sources(it), source_gone=source_gone)


@app.get("/item/<int:item_id>/kit.zip")
@login_required
def kit(item_id):
    it = db.get_item(item_id) or abort(404)
    try:
        name, data = sandbox.build_kit(it)
    except ValueError as exc:
        abort(400, str(exc))
    return Response(data, mimetype="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@app.post("/item/<int:item_id>/coverage")
@login_required
def find_coverage(item_id):
    from . import search
    it = db.get_item(item_id) or abort(404)
    n = stories.find_coverage(it, [lambda q: search.google_news(q, window="30d"), search.bing_news], loose=True)
    flash(f"Found {n} more outlet(s) covering this story." if n else
          "No other outlets found yet. It may be exclusive to this outlet, or too new to have follow-up coverage.")
    return redirect(url_for("item", item_id=item_id))


@app.post("/item/<int:item_id>/split")
@login_required
def split_story(item_id):
    """'Not the same story': undo the AI duplicate check's merge for this article."""
    from . import dedupe
    if not dedupe.split(item_id):
        abort(404)
    flash("Done: this article is its own story again, and Radar won't group it automatically.")
    return redirect(url_for("item", item_id=item_id))


@app.post("/item/<int:item_id>/star")
@login_required
def star(item_id):
    it = db.get_item(item_id) or abort(404)
    # Unsaving starts a grace period before the 45-day cleanup can remove an old story (see db.prune)
    db.update_item(item_id, starred=0, unstarred_at=db.now_iso()) if it["starred"] else \
        db.update_item(item_id, starred=1, unstarred_at=None)
    if request.headers.get("X-CSRF-Token"):
        return jsonify(starred=not it["starred"])
    return redirect(request.referrer or url_for("item", item_id=item_id))


@app.post("/refresh")
@login_required
def refresh():
    team = request.form.get("what") == "agents"
    if team:
        from . import agents
        if agents.sweeping():
            flash("A sweep is already running. Its stories appear in the feed as soon as it finishes.")
            nxt = request.form.get("next") or ""
            return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("index"))
    parts = ("agents",) if team else ("feeds", "advisories", "kev", "agencies")
    threading.Thread(target=run_cycle, args=(parts,), kwargs={"force": team}, daemon=True).start()
    flash("Agent team dispatched — results in a few minutes." if team
          else "Refresh started — new stories appear in a minute or two.")
    nxt = request.form.get("next") or ""
    # Stay on the page you pressed Refresh on (only local paths, never another site)
    return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("index"))


@app.get("/team")
@login_required
def team():
    return render_template("team.html", team=team_status())


# --- voice recap --------------------------------------------------------------------------------
@app.get("/recap")
@login_required
def recap_page():
    from . import recap
    last = recap.last_recap()
    story = None
    if request.args.get("story", "").isdigit():
        story = db.get_item(int(request.args["story"]))
    return render_template("recap.html", topics=recap.TOPICS, prefs=recap.prefs(), story=story,
                           since_last=int((time.time() - last) / 60) if last else None,
                           max_minutes=recap.MAX_MINUTES, model=(recap.models() or [None])[0],
                           past=recap.past())


@app.post("/recap/build")
@login_required
def recap_build():
    from . import recap
    body = request.get_json(silent=True) or {}
    valid = {t for t, _ in recap.TOPICS}
    topics = [t for t in body.get("topics") or [] if t in valid] or ["ai-security", "ai", "advisories"]
    try:
        minutes = max(5, min(recap.MAX_MINUTES, int(body.get("minutes") or 120)))
        limit = max(3, min(30, int(body.get("limit") or config.RECAP_MAX_STORIES)))
    except (TypeError, ValueError):
        abort(400)
    include_unconfirmed = body.get("include_unconfirmed", True) is not False
    result = recap.build(topics, minutes, limit, include_unconfirmed=include_unconfirmed)
    recap.save_prefs(topics, minutes, limit, include_unconfirmed)
    result["saved_id"] = recap.save_past(result, "recap", topics)   # for "Past recaps" (replay, no AI)
    return jsonify(result)


@app.post("/recap/story")
@login_required
def recap_story():
    from . import recap
    body = request.get_json(silent=True) or {}
    try:
        item_id = int(body.get("id"))
    except (TypeError, ValueError):
        abort(400)
    result = recap.build_story(item_id)
    if result is None:
        abort(404)
    result["saved_id"] = recap.save_past(result, "story")
    return jsonify(result)


@app.get("/recap/past")
@login_required
def recap_past_list():
    from . import recap
    return jsonify(recaps=recap.past())


@app.get("/recap/past/<int:rid>")
@login_required
def recap_past_get(rid):
    from . import recap
    deck = recap.get_past(rid)
    if deck is None:
        abort(404)
    return jsonify(deck)


@app.post("/recap/past/<int:rid>/delete")
@login_required
def recap_past_delete(rid):
    from . import recap
    recap.delete_past(rid)
    return jsonify(ok=True)


@app.get("/recap/find")
@login_required
def recap_find():
    from . import recap
    return jsonify({"matches": recap.find(request.args.get("q", ""))})


@app.post("/recap/ask")
@login_required
def recap_ask():
    """A question asked during a recap (typed or spoken). Answers come only from Radar's stories."""
    from . import recap
    body = request.get_json(silent=True) or {}
    question = str(body.get("question") or "").strip()[:500]
    if not question:
        abort(400)
    try:
        current = int(body["current"]) if body.get("current") is not None else None
        ids = [int(i) for i in (body.get("ids") or [])][:30]
    except (TypeError, ValueError):
        abort(400)
    history = [h for h in (body.get("history") or []) if isinstance(h, dict)][-4:]
    return jsonify(recap.ask(question, current, ids, history))


@app.get("/recap/img/<int:item_id>")
@login_required
def recap_image(item_id):
    from . import recap
    path = recap.image_for(item_id)
    if not path:
        return ("", 404)
    resp = send_file(path, max_age=7 * 86400)
    resp.headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
    return resp


# --- push notifications ---------------------------------------------------------------------------
@app.get("/notifications")
@login_required
def notifications():
    from . import webpush
    webpush.init()
    secure = request.is_secure or request.host.split(":")[0] in ("localhost", "127.0.0.1") \
        or request.headers.get("X-Forwarded-Proto") == "https"
    devices = webpush.devices()
    # A PC already registered through your everyday browser (Radar's window has its own profile)
    pc_label = next((d["label"] for d in devices if "windows" in (d.get("label") or "").lower()), "")
    from . import phonealert
    return render_template("notifications.html", devices=devices, cats=webpush.ALL_CATEGORIES,
                           secure=secure, tz=config.TIMEZONE, pc_label=pc_label,
                           phone_alert=phonealert.status(), phone_alert_min=phonealert.min_severity(),
                           phone_settings=phonealert.settings(),
                           phone_alert_hours=phonealert.fresh_hours(),
                           desktop_app=bool(os.environ.get("RADAR_DESKTOP"))
                           and from_this_pc())


@app.get("/push/key")
@login_required
def push_key():
    from . import webpush
    try:
        return jsonify(key=webpush.public_key())
    except ImportError:   # phone (Termux) install leaves out the push libraries
        return jsonify(error="Alerts aren't available when Radar runs on the phone itself."), 501


@app.post("/desktop/browser-settings")
@login_required
def desktop_browser_settings():
    """Desktop app only, and only from this PC: open the notification settings of Radar's window."""
    if not os.environ.get("RADAR_DESKTOP") or not from_this_pc():
        abort(404)
    from . import desktop
    return jsonify(ok=desktop.open_browser_settings())


@app.post("/push/subscribe")
@login_required
def push_subscribe():
    from . import webpush
    data = request.get_json(silent=True) or {}
    webpush.init()
    try:
        sub_id = webpush.subscribe(data.get("subscription") or {}, request.headers.get("User-Agent", ""))
    except ValueError:
        return jsonify(error="invalid subscription"), 400
    return jsonify(ok=True, id=sub_id)


@app.post("/push/unsubscribe")
@login_required
def push_unsubscribe():
    from . import webpush
    data = request.get_json(silent=True)
    if data is not None:
        webpush.unsubscribe(endpoint=data.get("endpoint"))
        return jsonify(ok=True)
    webpush.unsubscribe(sub_id=request.form.get("id", type=int))
    flash("Device removed.")
    return redirect(url_for("notifications"))


@app.post("/push/settings/<int:sub_id>")
@login_required
def push_settings(sub_id):
    from . import webpush
    webpush.update_settings(sub_id, request.form.get("min_severity", 8, type=int),
                            request.form.getlist("categories"), request.form.get("quiet_hours"),
                            request.form.get("include_unconfirmed"))
    flash("Notification settings saved.")
    return redirect(url_for("notifications"))


@app.post("/phone/alert-settings")
@login_required
def phone_alert_settings():
    """The phone's own alert settings (Radar running on the phone)."""
    from . import phonealert
    phonealert.save_settings(request.form.get("min_severity", 8, type=int), request.form.getlist("categories"),
                             request.form.get("quiet_hours"), request.form.get("include_unconfirmed"))
    flash("Alert settings saved. They apply from the next check.")
    return redirect(url_for("notifications"))


@app.post("/push/test")
@login_required
def push_test():
    from . import webpush
    sent = 0
    for d in webpush.devices():
        sent += int(webpush.send_one(d, {"title": "✅ Radar test notification",
                                          "body": "Notifications are working on this device.",
                                          "url": "/notifications", "tag": "radar-test", "severity": 0}))
    flash(f"Test sent to {sent} device(s)." if sent else
          "Couldn't deliver the test. Check the device list below for the error.")
    return redirect(url_for("notifications"))


@app.post("/phone/test-alert")
@login_required
def phone_test_alert():
    from . import phonealert
    ok = phonealert.notify("✅ Radar test alert", "Alerts are working on this phone.", tag="radar-test")
    flash("Test alert sent: check your notifications." if ok else
          "Couldn't show the alert. " + phonealert.status()[1])
    return redirect(url_for("notifications"))


@app.get("/history")
@login_required
def history():
    q = (request.args.get("q") or "").strip()[:100]
    return render_template("history.html", rows=db.list_history(q or None), q=q, config_days=config.RETENTION_DAYS)


@app.post("/history/clear")
@login_required
def history_clear():
    db.clear_history()
    flash("History cleared.")
    return redirect(url_for("history"))


@app.get("/health")
@login_required
def health_page():
    from . import budget, health
    try:
        jobs = sorted(budget.jobs_today().items(), key=lambda kv: -kv[1].get("calls", 0))
    except Exception:  # never let the usage table break the Health page
        jobs = []
    waiting = db.connect().execute("SELECT COUNT(*) FROM items WHERE analysed = 0").fetchone()[0]
    batches = -(-waiting // max(1, config.TRIAGE_BATCH))
    return render_template("health.html", h=health.summary(), jobs=jobs, config_reserve=config.RECAP_RESERVE,
                           waiting=waiting, waiting_minutes=max(1, round(batches * 0.75)))


@app.get("/runs")
@login_required
def runs():
    rows = db.connect().execute("SELECT * FROM runs ORDER BY id DESC LIMIT 20").fetchall()
    return render_template("runs.html", runs=[dict(r) for r in rows])


# --- API -----------------------------------------------------------------------------
@app.get("/api/new-count")
@login_required
def api_new_count():
    # Count STORIES that would now sit above the top card you're looking at, using the same rules as
    # the feed (same tab and severity filter, one per thread, ordered by when they went on top).
    # Counting new article ids instead promised stories that then landed far down the page.
    # Only grouped stories count: an article that hasn't been grouped yet may still turn out to be a
    # repeat of a story you've seen (folded into its card), and then the banner would promise a story
    # that isn't there when you tap it. Unscored stories DO count: the feed already shows them ("–"),
    # and scoring can take a while when the AI is busy.
    since = (request.args.get("since") or "").replace(" ", "+")   # an unencoded "+" arrives as a space
    view = request.args.get("view", "all")
    if view not in dict(VIEWS) or view == "starred":
        view = "all"
    top = db.list_items(view=view, min_severity=request.args.get("sev", type=int) or 0, limit=30)
    first = request.args.get("top", type=int)
    if first:
        # Everything the feed now shows above the card at the top of your screen. Comparing positions
        # (not timestamps) keeps working even if a source sent an odd or future date.
        ids = [i["id"] for i in top]
        above = top[:ids.index(first)] if first in ids else top
        fresh = [i for i in above if i.get("cluster_id") is not None]
    else:
        fresh = [i for i in top if feed_key(i) > since and i.get("cluster_id") is not None]
    return jsonify(new=len(fresh), ids=[i["id"] for i in fresh], titles=[i["title"] for i in fresh[:5]])


@app.get("/api/new-cards")
@login_required
def api_new_cards():
    """The live feed: cards for stories that now belong above the newest card on screen, rendered
    exactly like the feed renders them (newest first)."""
    since = (request.args.get("since") or "").replace(" ", "+")   # an unencoded "+" arrives as a space
    view = request.args.get("view", "all")
    if view not in dict(VIEWS) or view == "starred":
        view = "all"
    top = db.list_items(view=view, min_severity=request.args.get("sev", type=int) or 0, limit=30)
    first = request.args.get("top", type=int)
    if first:
        # Everything the feed now shows above the card at the top of your screen. Comparing positions
        # (not timestamps) keeps working even if a source sent an odd or future date.
        ids = [i["id"] for i in top]
        above = top[:ids.index(first)] if first in ids else top
        fresh = [i for i in above if i.get("cluster_id") is not None]
    else:
        fresh = [i for i in top if feed_key(i) > since and i.get("cluster_id") is not None]
    html = render_template_string('{% for it in items %}{% include "_card.html" %}{% endfor %}', items=fresh)
    return jsonify(ids=[i["id"] for i in fresh], html=html, newest=feed_key(fresh[0]) if fresh else since)


@app.get("/api/scores")
@login_required
def api_scores():
    """Current scores for cards already on screen, so a "–" turns into its score without reloading."""
    ids = [int(x) for x in (request.args.get("ids") or "").split(",") if x.strip().isdigit()][:100]
    if not ids:
        return jsonify({})
    rows = db.connect().execute(f"SELECT id, severity, severity_why, category, analysed, scored_by FROM items "
                                f"WHERE id IN ({','.join('?' * len(ids))}) AND severity IS NOT NULL", ids).fetchall()
    return jsonify({str(r["id"]): {"severity": r["severity"], "cls": sevclass(r["severity"]),
                                   "title": sevlabel(r["severity"]) + (f": {r['severity_why']}" if r["severity_why"] else ""),
                                   "category": r["category"] or "other", "stage": score_stage(dict(r)),
                                   "why": r["severity_why"] or ""} for r in rows})


@app.get("/api/items")
@login_required
def api_items():
    items = db.list_items(view=request.args.get("view", "all"), q=request.args.get("q"),
                          min_severity=request.args.get("sev", type=int) or 0, limit=50)
    keep = ("id", "kind", "source", "title", "url", "published", "category", "severity", "summary", "tags")
    return jsonify([{k: i.get(k) for k in keep} for i in items])


@app.post("/api/refresh")
def api_refresh():
    """For an external scheduler: curl -X POST -H "Authorization: Bearer $REFRESH_TOKEN" .../api/refresh"""
    sent = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
    if not config.REFRESH_TOKEN or not hmac.compare_digest(sent, config.REFRESH_TOKEN):
        return jsonify(error="unauthorized"), 401
    threading.Thread(target=run_cycle, daemon=True).start()
    return jsonify(status="started"), 202


@app.get("/healthz")
def healthz():
    return jsonify(ok=True, last_run=(db.last_run() or {}).get("finished"))


# PWA files must be served from the root so the service worker controls every page
@app.get("/manifest.webmanifest")
def manifest():
    """The app name your phone shows when you install Radar. Opened through Tailscale (your PC's Radar
    from another device) it's "Radar PC", so it can sit next to the phone's own Radar without confusion."""
    with open(os.path.join(STATIC, "manifest.webmanifest"), encoding="utf-8") as f:
        data = json.load(f)
    host = (request.headers.get("X-Forwarded-Host") or request.host or "").split(":")[0].lower()
    via_tailscale = host.endswith(".ts.net") or bool(request.headers.get("Tailscale-User-Login"))
    if via_tailscale and os.environ.get("RADAR_PHONE") != "1":
        data["name"], data["short_name"] = "Radar PC — AI & Cyber News", "Radar PC"
    resp = jsonify(data)
    resp.mimetype = "application/manifest+json"
    return resp


@app.get("/sw.js")
def service_worker():
    resp = send_from_directory(STATIC, "sw.js", mimetype="application/javascript")
    resp.headers["Cache-Control"] = "no-cache"
    return resp

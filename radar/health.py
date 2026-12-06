"""Health page data: records how each source, tool and model is doing, and summarises it.

Design rule: nothing in this file may ever break Radar. Every recording function swallows its own
errors (a failed health write just means one missing data point), and every summary section is built
separately so one broken section shows "unavailable" instead of taking the page down.
"""
import os
import difflib
import re
import time
from datetime import datetime, timedelta, timezone

from . import budget, config, db

SCHEMA = """
CREATE TABLE IF NOT EXISTS source_status (
    name       TEXT PRIMARY KEY,   -- "feed:Dark Reading", "tool:reddit", "ghsa:pip", "kev"
    last_ok    TEXT,
    last_fail  TEXT,
    last_error TEXT,
    fails_in_row INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS errors (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    at      TEXT NOT NULL,
    message TEXT NOT NULL
);
"""
ERROR_RE = re.compile(r"\b(FAIL|ERROR|error|failed|timed out)\b")


def init():
    try:
        with db.tx() as c:
            c.executescript(SCHEMA)
    except Exception:
        pass


# --- recording (all fail-safe) ------------------------------------------------------------
def _day_key(name):
    return f"health:{budget.today()}:{name}"


def count(name, n=1):
    try:
        with db.tx() as c:
            c.execute("INSERT INTO kv (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET "
                      "value = CAST(value AS REAL) + excluded.value", (_day_key(name), n))
    except Exception:
        pass


def source_ok(name):
    try:
        with db.tx() as c:
            c.execute("INSERT INTO source_status (name, last_ok, fails_in_row) VALUES (?, ?, 0) "
                      "ON CONFLICT(name) DO UPDATE SET last_ok = excluded.last_ok, fails_in_row = 0",
                      (name, db.now_iso()))
        count(f"ok:{name}")
    except Exception:
        pass


def source_fail(name, error):
    try:
        with db.tx() as c:
            c.execute("INSERT INTO source_status (name, last_fail, last_error, fails_in_row) VALUES (?, ?, ?, 1) "
                      "ON CONFLICT(name) DO UPDATE SET last_fail = excluded.last_fail, "
                      "last_error = excluded.last_error, fails_in_row = fails_in_row + 1",
                      (name, db.now_iso(), re.sub(r"((?:api_?)?key|token)=[^&\s]+", r"\1=[hidden]", str(error), flags=re.I)[:200]))
        count(f"fail:{name}")
    except Exception:
        pass


def error(message):
    try:
        with db.tx() as c:
            c.execute("INSERT INTO errors (at, message) VALUES (?, ?)", (db.now_iso(), str(message)[:400]))
            c.execute("DELETE FROM errors WHERE id NOT IN (SELECT id FROM errors ORDER BY id DESC LIMIT 300)")
    except Exception:
        pass


def maybe_error(log_line):
    """Called for every log line: keep the ones that report a problem."""
    if ERROR_RE.search(log_line) and "0 failed" not in log_line:
        error(re.sub(r"^\d\d:\d\d:\d\d\s+", "", log_line).strip())  # drop the log's own UTC timestamp


# --- summary -----------------------------------------------------------------------------------
def _ago_hours(iso):
    try:
        return (datetime.now(timezone.utc) - datetime.fromisoformat(iso)).total_seconds() / 3600
    except (TypeError, ValueError):
        return None


def _today_counts(prefix):
    rows = db.connect().execute("SELECT key, value FROM kv WHERE key LIKE ?",
                                (f"health:{budget.today()}:{prefix}%",)).fetchall()
    return {r["key"].split(":", 2)[2][len(prefix):]: int(float(r["value"])) for r in rows}


def _section(fn):
    try:
        return {"ok": True, **fn()}
    except Exception as exc:
        return {"ok": False, "error": f"{exc.__class__.__name__}: {str(exc)[:150]}"}


def _worker():
    row = db.connect().execute("SELECT value FROM kv WHERE key = 'heartbeat'").fetchone()
    hb = row[0] if row else None
    mins = (_ago_hours(hb) or 0) * 60 if hb else None
    return {"heartbeat": hb, "minutes": None if mins is None else round(mins),
            "status": "red" if mins is None or mins > 15 else "yellow" if mins > 6 else "green"}


def _sources():
    rows = [dict(r) for r in db.connect().execute("SELECT * FROM source_status ORDER BY name").fetchall()]
    # Only show tools that are switched on (a disabled tool's last error would otherwise linger forever)
    enabled_tools = set(config.AGENT_SEARCH_TOOLS) | ({"mastodon"} if config.MASTODON_TAGS else set())
    enabled_feeds = {f["name"] for f in config.FEEDS} | {f"YouTube · {h.lstrip('@')}" for h in config.YOUTUBE_CHANNELS}
    rows = [r for r in rows if (r["name"].split(":", 1)[1] in enabled_tools if r["name"].startswith("tool:")
                                else r["name"].split(":", 1)[1] in enabled_feeds if r["name"].startswith("feed:")
                                else True)]
    oks, fails = _today_counts("ok:"), _today_counts("fail:")
    feeds, tools = [], []
    for r in rows:
        last_ok_h = _ago_hours(r["last_ok"]) if r["last_ok"] else None
        failing = r["fails_in_row"] > 0
        # Red only after repeated failures with no success for 3h+; one bad attempt is just yellow
        if failing and r["fails_in_row"] >= 3 and (last_ok_h is None or last_ok_h > 3):
            status = "red"
        elif failing:
            status = "yellow"
        else:
            status = "green"
        entry = {**r, "status": status, "ok_today": oks.get(r["name"], 0), "fail_today": fails.get(r["name"], 0),
                 "last_ok_h": None if last_ok_h is None else round(last_ok_h, 1),
                 "last_ok_text": None if last_ok_h is None else ("just now" if last_ok_h < 0.05 else
                                 f"{round(last_ok_h * 60)} min ago" if last_ok_h < 1 else f"{round(last_ok_h, 1)}h ago"),
                 "label": r["name"].split(":", 1)[-1]}
        (tools if r["name"].startswith("tool:") else feeds).append(entry)
    order = {"red": 0, "yellow": 1, "green": 2}
    feeds.sort(key=lambda x: (order[x["status"]], x["name"]))
    tools.sort(key=lambda x: (order[x["status"]], x["name"]))
    return {"feeds": feeds, "tools": tools,
            "red": sum(1 for x in feeds + tools if x["status"] == "red"),
            "yellow": sum(1 for x in feeds + tools if x["status"] == "yellow")}


def _agents():
    c = _today_counts("team:")
    return {"sweeps": c.get("sweeps", 0), "filed": c.get("filed", 0), "confirmed": c.get("confirmed", 0),
            "unconfirmed": c.get("unconfirmed", 0), "rejected": c.get("rejected", 0)}


def _models():
    from . import llm
    specs = list(dict.fromkeys([*config.AGENT_MODELS, config.TRIAGE_MODEL, *config.COUNCIL_MODELS,
                                *config.SHARED_MODELS, *config.FALLBACK_MODELS,
                                *config.BACKUP_MODELS, config.RECAP_MODEL]))
    errs = _today_counts("llmerr:")
    out = []
    for b in budget.status(specs):
        if not llm.is_configured(b["spec"]):
            continue
        # On track = usage isn't running far ahead of the clock (or, for rolling windows, isn't nearly full)
        used_up = (not b["unlimited"]) and (b["pct"] >= 98 or (b["parked"] and "daily" in (b["parked_reason"] or "")))
        if b["rolling"]:
            ahead = (not b["unlimited"]) and not used_up and b["pct"] >= 85
        else:
            ahead = (not b["unlimited"]) and not used_up and b["pct"] > min(100, b["window_pct"] + 15) and b["pct"] >= 50
        status = "yellow" if used_up or b["parked"] or ahead or errs.get(b["spec"], 0) >= 5 else "green"
        out.append({**b, "errors_today": errs.get(b["spec"], 0), "status": status, "running_ahead": ahead,
                    "used_up": used_up})
    pending = db.connect().execute(
        "SELECT COUNT(*) FROM items WHERE scored_by = 'keywords' AND fetched >= ?",
        ((datetime.now(timezone.utc) - timedelta(days=3)).isoformat(),)).fetchone()[0]
    # Old .env lines that keep the big-capacity provider out of the main jobs
    outdated = []
    if any(llm.is_configured(sp) for sp in specs if budget.is_bulk(sp)):
        for var in ("TRIAGE_MODEL", "COUNCIL_MODELS", "AGENT_MODELS"):
            val = os.environ.get(var)
            if val and not any(budget.is_bulk(x.strip()) for x in val.split(",") if x.strip()):
                outdated.append(var)
    return {"models": out, "none": not out, "score_pending": pending, "outdated_env": outdated,
            "used_up": [x["spec"] for x in out if x["used_up"]],
            "all_used_up": bool(out) and all(x["used_up"] or x["parked"] for x in out if not x["unlimited"])
                           and not any(x["unlimited"] for x in out)}


def _quality():
    since = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    rows = [dict(r) for r in db.connect().execute(
        "SELECT id, title, cluster_id, source FROM items WHERE fetched >= ? AND kind = 'news' "
        "AND (relevance IS NULL OR relevance >= 3) ORDER BY id DESC LIMIT 400", (since,)).fetchall()]
    total = db.connect().execute("SELECT COUNT(*) FROM items WHERE fetched >= ? AND kind = 'news' "
                                 "AND (relevance IS NULL OR relevance >= 3)", (since,)).fetchone()[0]
    threads = db.connect().execute(
        "SELECT COUNT(*) FROM (SELECT cluster_id FROM items WHERE fetched >= ? AND cluster_id IS NOT NULL "
        "GROUP BY cluster_id HAVING COUNT(*) > 1)", (since,)).fetchone()[0]
    from .stories import entities, norm
    dupes, seen_pairs = [], set()
    normed = [(r, norm(r["title"]), entities(r["title"].removeprefix("[unconfirmed] "))) for r in rows]
    for i, (a, na, ea) in enumerate(normed):
        for b, nb, eb in normed[i + 1:]:
            if a["cluster_id"] and a["cluster_id"] == b["cluster_id"]:
                continue
            if a["source"] == b["source"]:
                continue  # same outlet = different posts with similar headline patterns, not duplicates
            if not (ea & eb):
                continue  # no shared product/company/person name ("Chrome" vs "AI agents"): different stories
            sm = difflib.SequenceMatcher(None, na, nb)
            if sm.real_quick_ratio() < 0.65 or sm.quick_ratio() < 0.65:
                continue
            if sm.ratio() >= 0.65 and (a["title"], b["title"]) not in seen_pairs:
                seen_pairs.add((a["title"], b["title"]))
                dupes.append({"a": a, "b": b, "score": round(sm.ratio(), 2)})
        if len(dupes) >= 15:
            break
    unconf = sum(1 for r in rows if r["title"].startswith("[unconfirmed]"))
    return {"stories_24h": total, "threads_24h": threads, "possible_dupes": dupes, "unconfirmed_24h": unconf}


def _errors():
    rows = [dict(r) for r in db.connect().execute("SELECT * FROM errors ORDER BY id DESC LIMIT 15").fetchall()]
    since = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    last_hour = db.connect().execute("SELECT COUNT(*) FROM errors WHERE at >= ?", (since,)).fetchone()[0]
    return {"recent": rows, "last_hour": last_hour}


def summary():
    init()
    started = time.time()
    data = {
        "worker": _section(_worker),
        "sources": _section(_sources),
        "agents": _section(_agents),
        "models": _section(_models),
        "quality": _section(_quality),
        "errors": _section(_errors),
    }
    # Overall light + plain-language reasons
    reasons, level = [], "green"

    def bump(to, why):
        nonlocal level
        reasons.append(why)
        if to == "red" or (to == "yellow" and level == "green"):
            level = to

    w = data["worker"]
    if w["ok"] and w["status"] != "green":
        bump(w["status"], "Background worker hasn't checked in for "
             + (f"{w['minutes']} min" if w["minutes"] is not None else "a while") + " (stopped, or PC asleep)")
    s = data["sources"]
    if s["ok"] and s["red"]:
        bump("yellow", f"{s['red']} source(s) failing repeatedly (3+ times in a row, nothing working for 3+ hours)")
    m = data["models"]
    if m["ok"]:
        if m["none"]:
            bump("yellow", "No AI models configured — running on keyword rules")
        if m["all_used_up"]:
            bump("red", "Every AI model is out of budget for today. Running on keyword rules until midnight")
        elif m["used_up"]:
            bump("yellow", f"{len(m['used_up'])} AI model(s) used up for today, others are covering "
                           f"({', '.join(s.split(':', 1)[1] for s in m['used_up'])})")
    e = data["errors"]
    if e["ok"] and e["last_hour"] >= 10:
        bump("yellow", f"{e['last_hour']} errors in the last hour")
    for name, sec in data.items():
        if not sec["ok"]:
            bump("yellow", f"Health section '{name}' couldn't be read")
    data["overall"] = {"level": level, "reasons": reasons or ["Everything looks normal."],
                       "built_ms": round((time.time() - started) * 1000)}
    return data

"""Daily AI budget: spreads free-tier limits across the day, the way each provider actually counts them.

Providers don't all count a "day" the same way, so Radar models each one:

* Groq: a ROLLING 24 hours. Tokens used at 9 p.m. yesterday still count at 8 a.m. today.
* Gemini: resets at midnight Pacific time (3 a.m. in Toronto).
* Everything else: Radar's own allowance, reset at local midnight (TIMEZONE).

Usage is stored in hourly buckets, so any of those windows can be added up. On top of that, Radar
trusts the provider over its own arithmetic: when a provider reports usage (Groq's request headers,
or the numbers inside a "daily limit reached" error), Radar corrects its counters and learns the real
limit. That keeps the bars on the Team and Health pages matching what the provider will allow.

Spending rules (per model):
* 'high'   = scores (triage, full council on important stories): may use the whole allowance
* 'medium' = write-ups, briefings, recaps: paced, with a head start (WRITEUP_HEADSTART)
* 'low'    = agent team: paced, and kept out of the RESERVE_FRACTION share
For calendar windows, "paced" follows the clock. For rolling windows there is no clock to follow,
so pacing limits bursts instead: no more than a few hours' worth of allowance in any 2 hours.
"""
import json
import re
import time
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from . import config, db

BUCKET = "budget:h:"  # budget:h:<YYYY-MM-DDTHH UTC>:<spec>:tokens|calls
BURST_HOURS = 2


def _tz(name=None):
    return ZoneInfo(name or config.TIMEZONE)


def today():
    return datetime.now(_tz()).date().isoformat()


def day_fraction():
    """Share of the local day that has passed (local TIMEZONE)."""
    now = datetime.now(_tz())
    midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
    return (now - midnight).total_seconds() / 86400


def _fraction_in(tz_name):
    now = datetime.now(_tz(tz_name))
    midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
    return (now - midnight).total_seconds() / 86400


def seconds_to_midnight():
    now = datetime.now(_tz())
    nxt = (now + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    return (nxt - now).total_seconds()


# --- how each provider counts a day ---------------------------------------------------------------
def window(spec):
    """'rolling' or 'midnight:<tz>'"""
    provider = spec.partition(":")[0]
    w = config.PROVIDERS.get(provider, {}).get("window")
    return w or f"midnight:{config.TIMEZONE}"


def _window_tz(spec):
    w = window(spec)
    return w.split(":", 1)[1] if w.startswith("midnight:") else None


def window_fraction(spec):
    """Share of the provider's day that has passed, or None for rolling windows."""
    tz = _window_tz(spec)
    if tz is None:
        return None
    return day_fraction() if tz == config.TIMEZONE else _fraction_in(tz)


def window_start(spec):
    """UTC datetime from which usage counts against today's limit."""
    tz = _window_tz(spec)
    now = datetime.now(timezone.utc)
    if tz is None:
        return now - timedelta(hours=24)
    local = datetime.now(_tz(tz))
    return local.replace(hour=0, minute=0, second=0, microsecond=0).astimezone(timezone.utc)


def resets_at(spec):
    """Human text for when the allowance comes back."""
    tz = _window_tz(spec)
    if tz is None:
        return "rolling 24 h: usage frees up 24 h after it happened"
    local_reset = (datetime.now(_tz(tz)) + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    t = local_reset.astimezone(_tz())
    when = t.strftime("%I %p").lstrip("0") if t.minute == 0 else t.strftime("%I:%M %p").lstrip("0")
    return f"resets at {when} your time" if tz != config.TIMEZONE else "resets at midnight"


def seconds_to_reset(spec):
    """Seconds until the provider's window refills (None for rolling windows)."""
    tz = _window_tz(spec)
    if tz is None:
        return None
    now = datetime.now(_tz(tz))
    nxt = (now + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    return (nxt - now).total_seconds()


# --- storage -------------------------------------------------------------------------------------
def _get(key, default=0.0):
    row = db.connect().execute("SELECT value FROM kv WHERE key = ?", (key,)).fetchone()
    try:
        return float(row[0]) if row else default
    except ValueError:
        return default


def _get_str(key):
    row = db.connect().execute("SELECT value FROM kv WHERE key = ?", (key,)).fetchone()
    return row[0] if row else None


def _add(key, amount):
    with db.tx() as c:
        c.execute("INSERT INTO kv (key, value) VALUES (?, ?) "
                  "ON CONFLICT(key) DO UPDATE SET value = CAST(value AS REAL) + excluded.value", (key, amount))


def _set(key, value):
    with db.tx() as c:
        c.execute("INSERT INTO kv (key, value) VALUES (?, ?) "
                  "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, value))


def _hour(dt=None):
    return (dt or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H")


def _k(spec, what, day=None):  # kept for park/learned keys
    return f"budget:{day or today()}:{spec}:{what}"


def _usage_since(spec, since):
    """(tokens, calls) recorded for spec in hourly buckets at or after `since` (UTC)."""
    first = _hour(since)
    rows = db.connect().execute(
        "SELECT key, value FROM kv WHERE key >= ? AND key < ?", (BUCKET + first, BUCKET + "~")).fetchall()
    tokens = calls = 0.0
    suffix_t, suffix_c = f":{spec}:tokens", f":{spec}:calls"
    for key, value in rows:
        try:
            if key.endswith(suffix_t):
                tokens += float(value)
            elif key.endswith(suffix_c):
                calls += float(value)
        except ValueError:
            continue
    return tokens, calls


_migrated = False


def used(spec):
    """(tokens, calls) counted against the provider's current window."""
    global _migrated
    if not _migrated:
        _migrated = True
        migrate_daily_counters()
    return _usage_since(spec, window_start(spec))


def _recent(spec, hours=BURST_HOURS):
    return _usage_since(spec, datetime.now(timezone.utc) - timedelta(hours=hours - 1))


def parked_until(spec):
    return _get(f"budget:park:{spec}")


# --- limits (configured, then corrected by what the provider tells us) ------------------------------
def unlimited(spec):
    return spec.startswith("ollama:") or spec in config.UNLIMITED_MODELS


def learned(spec):
    raw = _get_str(f"budget:learned:{spec}")
    try:
        return json.loads(raw) if raw else {}
    except ValueError:
        return {}


def limits(spec):
    tokens, calls = config.DEFAULT_DAILY_TOKENS, config.DEFAULT_DAILY_CALLS
    provider = spec.partition(":")[0]
    if provider in config.PROVIDER_BUDGETS:
        tokens, calls = config.PROVIDER_BUDGETS[provider]
    if spec in config.MODEL_BUDGETS:
        tokens, calls = config.MODEL_BUDGETS[spec]
    real = learned(spec)  # never plan beyond what the provider actually allows (keep 3% margin)
    if real.get("tokens"):
        tokens = min(tokens, int(real["tokens"] * 0.97))
    if real.get("calls"):
        calls = min(calls, int(real["calls"] * 0.97))
    return tokens, calls


def _learn(spec, kind, value):
    real = learned(spec)
    if real.get(kind) != int(value):
        real[kind] = int(value)
        _set(f"budget:learned:{spec}", json.dumps(real))


def _correct(spec, kind, provider_used):
    """Provider says we've used more than we counted (e.g. usage from before midnight in a rolling
    window, or from another app with the same key): add the difference to the current hour."""
    ours = used(spec)[0 if kind == "tokens" else 1]
    if provider_used > ours:
        _add(f"{BUCKET}{_hour()}:{spec}:{kind}", provider_used - ours)
        return True
    return False


def sync_from_error(spec, text):
    """Read real limit/usage out of a provider's 'daily limit reached' message."""
    text = text or ""
    synced = False
    # Groq: "... on tokens per day (TPD): Limit 200000, Used 199856, Requested 1563 ..."
    for kind, limit, use in re.findall(r"(tokens|requests) per day \((?:TPD|RPD)\):\s*Limit (\d+),\s*Used (\d+)", text, re.I):
        k = "tokens" if kind.lower() == "tokens" else "calls"
        _learn(spec, k, int(limit))
        _correct(spec, k, int(use))
        synced = True
    # Gemini: per-day request quota with its value
    if re.search(r"PerDay", text) and (m := re.search(r'quota_?[vV]alue"?\s*[:=]\s*"?(\d+)', text)):
        _learn(spec, "calls", int(m.group(1)))
        _correct(spec, "calls", int(m.group(1)))
        synced = True
    if synced:
        _set(f"budget:synced:{spec}", str(time.time()))
    return synced


def note_headers(spec, headers):
    """Learn from provider rate-limit headers. Groq's *-requests headers are per DAY: use them to keep
    the call counter exactly in step with Groq's own count."""
    provider = spec.partition(":")[0]
    rem_req = headers.get("x-ratelimit-remaining-requests")
    lim_req = headers.get("x-ratelimit-limit-requests")
    if config.PROVIDERS.get(provider, {}).get("daily_request_headers") and \
            str(lim_req or "").isdigit() and str(rem_req or "").isdigit():
        _learn(spec, "calls", int(lim_req))
        if _correct(spec, "calls", int(lim_req) - int(rem_req)):
            _set(f"budget:synced:{spec}", str(time.time()))
    if rem_req is not None and re.fullmatch(r"\d+", str(rem_req)) and int(rem_req) == 0:
        park(spec, _parse_reset(headers.get("x-ratelimit-reset-requests")) or seconds_to_midnight(),
             "provider reports 0 requests left today")


def _parse_reset(value):
    """'2m59.56s' / '7.66s' / '1h2m' -> seconds"""
    if not value:
        return None
    total = 0.0
    for num, unit in re.findall(r"([\d.]+)(ms|h|m|s)", str(value)):
        total += float(num) * {"h": 3600, "m": 60, "s": 1, "ms": 0.001}[unit]
    return total or None


# --- pacing --------------------------------------------------------------------------------------
def writeup_cap(spec=None):
    """Share of a model's allowance write-ups may have used by now (e.g. noon -> 80%)."""
    frac = window_fraction(spec) if spec else day_fraction()
    return 1.0 if frac is None else min(1.0, frac + config.WRITEUP_HEADSTART)


def agent_cap(spec=None):
    frac = window_fraction(spec) if spec else day_fraction()
    pace = 1.0 if frac is None else min(1.0, frac + config.PACE_SLACK)
    return (1 - config.RESERVE_FRACTION) * pace


def _cap(spec, priority):
    if priority == "recap":   # your own recaps and questions: may use everything
        return 1.0
    if priority == "high":
        cap = 1.0
    elif priority == "medium":
        cap = writeup_cap(spec)
    else:
        cap = agent_cap(spec)
    if spec == config.RECAP_MODEL:  # keep a share of the recap model free for you
        cap *= (1 - config.RECAP_RESERVE)
    return cap


def _burst_ok(spec, priority, est_tokens, tok_limit, call_limit):
    """Rolling windows: don't spend more than a few hours' worth in any 2 hours."""
    if priority in ("high", "recap") or window_fraction(spec) is not None:
        return True
    share = (1 - config.RESERVE_FRACTION) if priority == "low" else 1.0
    factor = 3.0 if priority == "low" else 4.0  # up to 3-4x the steady hourly rate
    allowed = share * BURST_HOURS / 24 * factor
    tok, calls = _recent(spec)
    return tok + est_tokens <= tok_limit * allowed and calls + 1 <= max(2, call_limit * allowed)


def allow(spec, est_tokens, priority="low"):
    """May this model be called now?"""
    if parked_until(spec) > time.time():
        return False
    if unlimited(spec):
        return True
    tok_limit, call_limit = limits(spec)
    tok_used, calls_used = used(spec)
    cap = _cap(spec, priority)
    return (tok_used + est_tokens <= tok_limit * cap and calls_used + 1 <= call_limit * cap
            and _burst_ok(spec, priority, est_tokens, tok_limit, call_limit))


def pressure(spec, priority="low"):
    """How close a model is to what it may use right now (0 = idle, 1+ = can't take more)."""
    if parked_until(spec) > time.time():
        return 9.0
    if unlimited(spec):
        return 0.0
    tok_limit, call_limit = limits(spec)
    tok_used, calls_used = used(spec)
    cap = max(0.01, _cap(spec, priority))
    return max(tok_used / max(1, tok_limit), calls_used / max(1, call_limit)) / cap


def is_bulk(spec):
    return bool(config.PROVIDERS.get(spec.partition(":")[0], {}).get("bulk"))


def rank(specs, priority="low"):
    """Share the load. Models with plenty of room go before nearly-full ones, and for background work
    the big-capacity ("bulk") provider goes first, so the small daily pools (Groq tokens, Gemini
    requests) are saved for quality work and backup. For your own recaps/questions the configured
    order is kept (the recap model first)."""
    def key(item):
        i, spec = item
        p = pressure(spec, priority)
        room = 2 if p >= 1 else 1 if p >= 0.75 else 0
        bulk_first = 0 if (priority != "recap" and is_bulk(spec)) else 1
        return (room, bulk_first, i)
    return [s for _, s in sorted(enumerate(specs), key=key)]


# --- recording -----------------------------------------------------------------------------------
_agent_tokens = 0.0  # running total of agent-team (low-priority) tokens; never resets


def record(spec, tokens, priority="high", job="other"):
    global _agent_tokens
    hour = _hour()
    _add(f"{BUCKET}{hour}:{spec}:tokens", float(tokens))
    _add(f"{BUCKET}{hour}:{spec}:calls", 1.0)
    _add(f"usage:{today()}:{job}:calls", 1.0)
    _add(f"usage:{today()}:{job}:tokens", float(tokens))
    if is_bulk(spec):
        _add(f"usage:{today()}:{job}:bulk", 1.0)
    if priority == "low":
        _agent_tokens += float(tokens)


def agent_tokens():
    """Monotonic counter, so a sweep that runs across midnight still reports a correct cost."""
    return _agent_tokens


def note_error(spec, text):
    _set(f"budget:lasterr:{spec}", f"{time.strftime('%H:%M')} {str(text)[:240]}")


def jobs_today():
    """Calls and tokens per job today, e.g. {'agents': {'calls': 412, 'tokens': 1.6e6, 'bulk': 390}}"""
    prefix = f"usage:{today()}:"
    out = {}
    for key, value in db.connect().execute("SELECT key, value FROM kv WHERE key >= ? AND key < ?",
                                           (prefix, prefix + "~")).fetchall():
        job, _, what = key[len(prefix):].rpartition(":")
        try:
            out.setdefault(job, {"calls": 0, "tokens": 0, "bulk": 0})[what] = float(value)
        except ValueError:
            continue
    return out


def outlook(spec):
    """Where this model is heading today at the current pace: (projected % of its limit, text)."""
    if unlimited(spec):
        return None, ""
    tok_limit, call_limit = limits(spec)
    frac = window_fraction(spec)
    if frac is None:  # rolling: last 6 hours' pace, scaled to 24 hours
        tok, calls = _usage_since(spec, datetime.now(timezone.utc) - timedelta(hours=5))
        pct = 100 * max(tok / tok_limit, calls / call_limit) * 4
        if pct >= 100:
            return round(pct), f"busy: at the last 6 hours' pace it would need {round(pct)}% of its daily limit"
        return round(pct), "on track"
    if frac < 0.08:
        return None, "too early in its day to tell"
    tok, calls = used(spec)
    pct = 100 * max(tok / tok_limit, calls / call_limit) / frac
    if pct >= 100:
        share_now = max(tok / tok_limit, calls / call_limit)
        if share_now >= 1:
            return round(pct), "used up for today"
        hours_left = (1 - share_now) / (share_now / (frac * 24)) if share_now else 99
        when = datetime.now(_tz()) + timedelta(hours=hours_left)
        return round(pct), f"at this pace, runs out around {when.strftime('%I %p').lstrip('0')}"
    return round(pct), "on track"


def park(spec, seconds, reason=""):
    """Stop using a model for a while (provider said rate limited / quota gone)."""
    until = time.time() + min(seconds, 26 * 3600)
    _set(f"budget:park:{spec}", until)
    if reason:
        _set(f"budget:park_reason:{spec}", reason[:200])


def cleanup():
    """Drop hourly buckets older than 2 days and old per-day keys (called from the pruning job)."""
    oldest = _hour(datetime.now(timezone.utc) - timedelta(hours=50))
    with db.tx() as c:
        c.execute("DELETE FROM kv WHERE key >= ? AND key < ?", (BUCKET, BUCKET + oldest))
        c.execute("DELETE FROM kv WHERE key LIKE 'budget:____-__-__:%'")  # pre-v2 daily counters
        c.execute("DELETE FROM kv WHERE key LIKE 'yt:%' AND key NOT LIKE ?", (f"yt:{today()}:%",))
        c.execute("DELETE FROM kv WHERE key LIKE 'usage:%' AND key < ?",
                  (f"usage:{(datetime.now(_tz()) - timedelta(days=7)).date().isoformat()}",))


def migrate_daily_counters():
    """One-time: carry today's old-style daily counters into the current hour so the bars don't drop
    to zero after the update."""
    if _get_str("budget_v2"):
        return
    rows = db.connect().execute("SELECT key, value FROM kv WHERE key LIKE ?", (f"budget:{today()}:%",)).fetchall()
    hour = _hour()
    for key, value in rows:
        rest = key[len(f"budget:{today()}:"):]
        spec, _, what = rest.rpartition(":")
        if what in ("tokens", "calls") and spec:
            try:
                _add(f"{BUCKET}{hour}:{spec}:{what}", float(value))
            except ValueError:
                pass
    _set("budget_v2", "1")


def status(specs):
    out = []
    for spec in dict.fromkeys(specs):
        tok_used, calls_used = used(spec)
        tok_limit, call_limit = limits(spec)
        parked = parked_until(spec) > time.time()
        tpct = 100 * tok_used / max(1, tok_limit)
        cpct = 100 * calls_used / max(1, call_limit)
        frac = window_fraction(spec)
        synced = _get(f"budget:synced:{spec}")
        out.append({
            "spec": spec,
            "unlimited": unlimited(spec),
            "tokens_used": int(tok_used), "tokens_limit": tok_limit,
            "calls_used": int(calls_used), "calls_limit": call_limit,
            "pct": 0 if unlimited(spec) else min(100, round(max(tpct, cpct))),
            "binding": "calls" if cpct > tpct else "tokens",
            "rolling": frac is None,
            "window_pct": None if frac is None else round(100 * frac),
            "resets": resets_at(spec),
            "pace_pct": round(100 * agent_cap(spec)),
            "writeup_pct": round(100 * writeup_cap(spec)),
            "synced_ago_min": round((time.time() - synced) / 60) if synced else None,
            "learned": learned(spec),
            "parked": parked,
            "bulk": is_bulk(spec),
            "recap_model": spec == config.RECAP_MODEL,
            "outlook_pct": outlook(spec)[0],
            "outlook": outlook(spec)[1],
            "last_error": _get_str(f"budget:lasterr:{spec}"),
            "parked_reason": _get_str(f"budget:park_reason:{spec}") if parked else None,
        })
    return out

"""Alerts when Radar runs on the phone itself (Termux).

Web Push needs a server that's always on, so on the phone Radar posts a normal Android notification
instead, through the free Termux:API add-on (`termux-notification`). It only works while Radar is
running: once the smart stop switches Radar off, nothing is watching the news.
"""
import logging
import os
import shutil
import subprocess
from datetime import datetime, timedelta, timezone

from . import config

log = logging.getLogger("radar")
_disabled_reason = None   # set when Termux:API turns out to be missing, so we don't keep waiting on it


def enabled():
    return os.environ.get("RADAR_PHONE") == "1"


def min_severity():
    try:
        return int(os.environ.get("RADAR_PHONE_ALERT_MIN", config.ALERT_MIN_SEVERITY))
    except ValueError:
        return 8


def fresh_hours():
    """Only alert for stories first reported this recently. After a day with Radar closed, the catch-up
    finds old big stories too: those go to the top of the feed instead of buzzing the phone."""
    try:
        return float(os.environ.get("RADAR_PHONE_ALERT_HOURS", "6"))
    except ValueError:
        return 6.0


def status():
    """(ok, message) for the 🔔 page."""
    if _disabled_reason:
        return False, _disabled_reason
    if not shutil.which("termux-notification"):
        return False, ("The termux-api package isn't installed. In Termux run: pkg install termux-api "
                       "(and install the Termux:API app from F-Droid).")
    return True, "Ready"


def is_fresh(item, now=None):
    when = item.get("first_reported") or item.get("published")
    if not when:
        return True
    try:
        t = datetime.fromisoformat(str(when).replace("Z", "+00:00"))
    except ValueError:
        return True
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone.utc)
    return (now or datetime.now(timezone.utc)) - t <= timedelta(hours=fresh_hours())


def notify(title, body, item_id=None, tag="radar"):
    """Post one Android notification. Returns True if Termux:API accepted it."""
    global _disabled_reason
    exe = shutil.which("termux-notification")
    if not exe or _disabled_reason:
        return False
    port = os.environ.get("RADAR_PORT", "5000")
    link = f"http://127.0.0.1:{port}/item/{item_id}" if item_id else f"http://127.0.0.1:{port}/"
    args = [exe, "--id", tag, "--group", "radar", "--title", title[:160], "--content", (body or "")[:400],
            "--priority", "high", "--vibrate", "250,120,250",
            "--action", f"termux-open-url {link}"]
    try:
        r = subprocess.run(args, timeout=15, capture_output=True, text=True)
        return r.returncode == 0
    except subprocess.TimeoutExpired:
        # termux-notification waits forever when the Termux:API *app* isn't installed
        _disabled_reason = ("Termux:API didn't answer. Install the Termux:API app from F-Droid, allow its "
                            "notifications, then restart Radar.")
        log.warning("phone alerts off: %s", _disabled_reason)
        return False
    except OSError as e:
        log.warning("phone alert failed: %s", e)
        return False


def wants(item):
    return enabled() and (item.get("severity") or 0) >= min_severity() and is_fresh(item)


def send_item(item):
    sev = item.get("severity") or 0
    icon = "🔴" if sev >= 9 else "🟠"
    body = item.get("severity_why") or item.get("summary") or (item.get("content") or "")[:300]
    return notify(f"{icon} [{sev}/10] {item.get('title') or 'Radar alert'}", body, item.get("id"),
                  tag=f"radar-{item.get('id')}")

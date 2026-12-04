"""Is the original article still online?

When you open a story, Radar checks the original link in the background (at most once a day per story).
If the publisher has taken it down (HTTP 404 / 410), Radar stops showing the article's own text and
shows a short note plus other sources instead. Radar never stores copies of articles.

Only a clear "not found" / "gone" counts as taken down. Timeouts, paywalls (401/403) and server
errors are treated as "couldn't check", so a flaky site never hides a real story.
"""
import threading
from datetime import datetime, timedelta, timezone

import requests

from . import db
from .search import UA, is_public_url

RECHECK_HOURS = 24
_running = set()
_lock = threading.Lock()


def status(item):
    ex = item.get("extra") if isinstance(item.get("extra"), dict) else {}
    return ex.get("source_status")  # "ok" | "gone" | None (unknown / not checked)


def _due(item):
    ex = item.get("extra") if isinstance(item.get("extra"), dict) else {}
    checked = ex.get("source_checked")
    try:
        return not checked or datetime.now(timezone.utc) - datetime.fromisoformat(checked) > timedelta(hours=RECHECK_HOURS)
    except ValueError:
        return True


def check_url(url):
    """'ok', 'gone' or 'unknown'."""
    if not url or "news.google.com" in url or not is_public_url(url):
        return "unknown"
    try:
        r = requests.get(url, headers=UA, timeout=15, allow_redirects=True, stream=True)
        r.close()
    except requests.RequestException:
        return "unknown"
    if r.status_code in (404, 410):
        return "gone"
    if r.status_code < 400:
        return "ok"
    return "unknown"


def _run(item_id, url):
    try:
        result = check_url(url)
        it = db.get_item(item_id)
        if it is None:
            return
        ex = it.get("extra") if isinstance(it.get("extra"), dict) else {}
        ex["source_checked"] = db.now_iso()
        if result != "unknown":
            ex["source_status"] = result
        db.update_item(item_id, extra=ex)
        if result == "gone":
            with db.tx() as c:  # keep History in sync
                c.execute("UPDATE history SET source_gone = 1 WHERE item_id = ?", (item_id,))
    except Exception:
        pass  # a failed check just means we try again next time
    finally:
        with _lock:
            _running.discard(item_id)


def check_in_background(item):
    if item.get("kind") != "news" or not item.get("url") or not _due(item):
        return
    with _lock:
        if item["id"] in _running:
            return
        _running.add(item["id"])
    threading.Thread(target=_run, args=(item["id"], item["url"]), daemon=True).start()

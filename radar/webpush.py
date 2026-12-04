"""Real push notifications (Web Push) for Radar's installed app on phone and desktop.

How it works:
* Radar has its own VAPID key pair (created once, kept in data/vapid_private.pem). It identifies Radar to
  the push services run by Google (Android/Chrome), Apple (iPhone) and Mozilla.
* When you tap "Enable notifications" on a device, the browser gives Radar a private delivery address for
  that device (an "endpoint"). Radar stores it with your preferences for that device.
* When an important story comes in, Radar sends an encrypted message to that endpoint. The phone shows it
  even when Radar isn't open. Tapping it opens the story.

Requirements: the page must be served over HTTPS (or http://localhost on the computer itself).
On iPhone, Radar must be added to the Home Screen first (iOS 16.4+).
"""
import base64
import json
import os
from pathlib import Path

from . import config, db

SCHEMA = """
CREATE TABLE IF NOT EXISTS push_subscriptions (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    endpoint      TEXT UNIQUE NOT NULL,
    p256dh        TEXT NOT NULL,
    auth          TEXT NOT NULL,
    label         TEXT,
    created       TEXT NOT NULL,
    min_severity  INTEGER DEFAULT 8,
    categories    TEXT DEFAULT '["ai-security","ai","cyber","advisories"]',
    quiet_hours   INTEGER DEFAULT 1,     -- 1 = between 23:00 and 07:00 only severity 9-10 come through
    include_unconfirmed INTEGER DEFAULT 0,
    last_sent     TEXT,
    last_error    TEXT
);
"""
ALL_CATEGORIES = [("ai-security", "AI Security"), ("ai", "AI"), ("cyber", "Cyber"), ("advisories", "Advisories & kits")]
CYBER = {"vuln", "breach", "malware", "threat", "policy", "security"}


def init():
    with db.tx() as c:
        c.executescript(SCHEMA)


# --- keys -------------------------------------------------------------------------------------------
def _key_path():
    return Path(os.environ.get("VAPID_KEY_FILE") or Path(config.DB_PATH).parent / "vapid_private.pem")


def _vapid():
    from py_vapid import Vapid02
    path = _key_path()
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        v = Vapid02()
        v.generate_keys()
        v.save_key(str(path))
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    return Vapid02.from_file(str(path))


def public_key():
    """The application server key browsers need, base64url (uncompressed P-256 point)."""
    from cryptography.hazmat.primitives import serialization
    raw = _vapid().public_key.public_bytes(serialization.Encoding.X962,
                                           serialization.PublicFormat.UncompressedPoint)
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


# --- subscriptions ----------------------------------------------------------------------------------
def _device_label(user_agent):
    ua = user_agent or ""
    os_name = ("iPhone" if "iPhone" in ua else "iPad" if "iPad" in ua else "Android" if "Android" in ua
               else "Windows" if "Windows" in ua else "Mac" if "Macintosh" in ua else "Linux" if "Linux" in ua else "Device")
    browser = ("Edge" if "Edg/" in ua else "Chrome" if "Chrome/" in ua else "Firefox" if "Firefox/" in ua
               else "Safari" if "Safari/" in ua else "Browser")
    return f"{os_name} · {browser}"


def subscribe(sub, user_agent=""):
    endpoint = str(sub.get("endpoint") or "")
    keys = sub.get("keys") or {}
    if not endpoint.startswith("https://") or not keys.get("p256dh") or not keys.get("auth"):
        raise ValueError("invalid push subscription")
    with db.tx() as c:
        c.execute("INSERT INTO push_subscriptions (endpoint, p256dh, auth, label, created) VALUES (?,?,?,?,?) "
                  "ON CONFLICT(endpoint) DO UPDATE SET p256dh = excluded.p256dh, auth = excluded.auth",
                  (endpoint[:1000], str(keys["p256dh"])[:200], str(keys["auth"])[:100],
                   _device_label(user_agent), db.now_iso()))
        return c.execute("SELECT id FROM push_subscriptions WHERE endpoint = ?", (endpoint[:1000],)).fetchone()[0]


def unsubscribe(endpoint=None, sub_id=None):
    with db.tx() as c:
        if sub_id is not None:
            c.execute("DELETE FROM push_subscriptions WHERE id = ?", (int(sub_id),))
        elif endpoint:
            c.execute("DELETE FROM push_subscriptions WHERE endpoint = ?", (endpoint,))


def devices():
    out = []
    for r in db.connect().execute("SELECT * FROM push_subscriptions ORDER BY id").fetchall():
        d = dict(r)
        try:
            d["categories"] = json.loads(d["categories"] or "[]")
        except ValueError:
            d["categories"] = [c for c, _ in ALL_CATEGORIES]
        out.append(d)
    return out


def update_settings(sub_id, min_severity, categories, quiet_hours, include_unconfirmed):
    cats = [c for c, _ in ALL_CATEGORIES if c in categories]
    with db.tx() as c:
        c.execute("UPDATE push_subscriptions SET min_severity = ?, categories = ?, quiet_hours = ?, "
                  "include_unconfirmed = ? WHERE id = ?",
                  (max(0, min(10, int(min_severity))), json.dumps(cats), 1 if quiet_hours else 0,
                   1 if include_unconfirmed else 0, int(sub_id)))


# --- sending ----------------------------------------------------------------------------------------
def _subject():
    return os.environ.get("VAPID_SUBJECT") or "mailto:radar-alerts@example.com"


def send_one(device, payload):
    """True if delivered. Devices whose subscription has expired are removed automatically."""
    from pywebpush import WebPushException, webpush
    info = {"endpoint": device["endpoint"], "keys": {"p256dh": device["p256dh"], "auth": device["auth"]}}
    try:
        webpush(info, data=json.dumps(payload), vapid_private_key=_vapid(),
                vapid_claims={"sub": _subject()}, ttl=6 * 3600, timeout=15,
                # Everything that reaches here already passed your filters, so deliver it right away:
                # "normal" lets push services hold messages back (especially on battery saver)
                headers={"Urgency": "high"})
        with db.tx() as c:
            c.execute("UPDATE push_subscriptions SET last_sent = ?, last_error = NULL WHERE id = ?",
                      (db.now_iso(), device["id"]))
        return True
    except WebPushException as exc:
        status = getattr(getattr(exc, "response", None), "status_code", None)
        if status in (404, 410):  # the browser unsubscribed / app removed: forget this device
            unsubscribe(sub_id=device["id"])
        else:
            with db.tx() as c:
                c.execute("UPDATE push_subscriptions SET last_error = ? WHERE id = ?",
                          (f"{status or ''} {str(exc)[:150]}".strip(), device["id"]))
        return False
    except Exception as exc:
        with db.tx() as c:
            c.execute("UPDATE push_subscriptions SET last_error = ? WHERE id = ?", (str(exc)[:150], device["id"]))
        return False


def _bucket(item):
    if item.get("kind") in ("advisory", "kev"):
        return "advisories"
    cat = item.get("category")
    return "cyber" if cat in CYBER or cat == "kev" else cat


def _quiet_now():
    from datetime import datetime
    from zoneinfo import ZoneInfo
    hour = datetime.now(ZoneInfo(config.TIMEZONE)).hour
    return hour >= 23 or hour < 7


def wants(device, item):
    sev = item.get("severity") or 0
    if sev < (device.get("min_severity") or 0):
        return False
    if _bucket(item) not in (device.get("categories") or []):
        return False
    if item.get("title", "").startswith("[unconfirmed]") and not device.get("include_unconfirmed"):
        return False
    if device.get("quiet_hours") and _quiet_now() and sev < 9:
        return False
    return True


def payload_for(item):
    sev = item.get("severity")
    title = item["title"].removeprefix("[unconfirmed] ")
    unconfirmed = item["title"].startswith("[unconfirmed]")
    return {
        "title": f"{'🔴' if (sev or 0) >= 9 else '🟠' if (sev or 0) >= 7 else '🟡'} {title[:110]}",
        "body": (("Unconfirmed · " if unconfirmed else "") + (item.get("summary") or "")[:220]).strip()
                or f"Severity {sev}/10 · {item.get('source', '')}",
        "url": f"/item/{item['id']}",
        "tag": f"radar-{item.get('cluster_id') or item['id']}",  # one notification per story, updated not stacked
        "severity": sev or 0,
    }


def lowest_threshold():
    row = db.connect().execute("SELECT MIN(min_severity) FROM push_subscriptions").fetchone()
    return row[0] if row and row[0] is not None else None

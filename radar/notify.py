"""Phone push alerts through ntfy (free app for Android/iOS, no account needed)."""
import requests

from . import config, db, stories


def send(title, body, url=None, priority="high", tags="warning"):
    if not config.NTFY_TOPIC:
        return False
    headers = {"Title": title.encode("utf-8")[:250].decode("utf-8", "ignore"),
               "Priority": priority, "Tags": tags}
    if url:
        headers["Click"] = url
    try:
        r = requests.post(f"{config.NTFY_SERVER.rstrip('/')}/{config.NTFY_TOPIC}",
                          data=body.encode("utf-8")[:3500], headers=headers, timeout=15)
        return r.ok
    except requests.RequestException:
        return False


def alert_new_critical(log, public_url=""):
    """Send alerts for newly analysed stories: to each subscribed device (Web Push, with that device's
    filters) and to ntfy if NTFY_TOPIC is set. Each story alerts once; follow-ups never alert."""
    from . import phonealert, webpush
    webpush.init()
    devices = webpush.devices()
    phone = phonealert.enabled()   # Radar running on the phone itself: Android notifications via Termux:API
    thresholds = ([d["min_severity"] for d in devices] + ([config.ALERT_MIN_SEVERITY] if config.NTFY_TOPIC else [])
                  + ([phonealert.min_severity()] if phone else []))
    if not thresholds:
        with db.tx() as c:  # nobody to alert: just mark as handled
            c.execute("UPDATE items SET alerted = 1 WHERE alerted = 0 AND analysed = 2")
        return
    rows = db.connect().execute(
        "SELECT * FROM items WHERE alerted = 0 AND analysed = 2 AND COALESCE(severity,0) >= ? "
        "ORDER BY severity DESC, id DESC LIMIT 8", (min(thresholds),)).fetchall()
    pushed = ntfy_sent = phone_sent = 0
    per_device = {d["id"]: 0 for d in devices}
    for r in rows:
        it = db.row_to_dict(r)
        if stories.is_followup(it):  # old event, new article: no new alert
            db.update_item(it["id"], alerted=1)
            continue
        sent = 0
        for d in devices:
            if per_device[d["id"]] < 5 and webpush.wants(d, it):  # at most 5 per device per check
                if webpush.send_one(d, webpush.payload_for(it)):
                    pushed += 1
                    sent += 1
                    per_device[d["id"]] += 1
        if phone and phone_sent < 5 and phonealert.wants(it):   # at most 5 per check, like the devices
            ok = int(phonealert.send_item(it))
            phone_sent += ok
            sent += ok
        if config.NTFY_TOPIC and (it.get("severity") or 0) >= config.ALERT_MIN_SEVERITY:
            link = f"{public_url.rstrip('/')}/item/{it['id']}" if public_url else it.get("url")
            ok = int(send(f"[{it['severity']}/10] {it['title'][:180]}",
                          it.get("summary") or (it.get("content") or "")[:400], url=link,
                          tags="rotating_light" if (it["severity"] or 0) >= 9 else "warning"))
            ntfy_sent += ok
            sent += ok
        if sent:
            db.surface(it["id"])   # what you were alerted about is at the top of the feed, as its own card
        db.update_item(it["id"], alerted=1)
    # everything below every threshold is handled too
    with db.tx() as c:
        c.execute("UPDATE items SET alerted = 1 WHERE alerted = 0 AND analysed = 2 AND COALESCE(severity,0) < ?",
                  (min(thresholds),))
    if phone_sent:
        log(f"alerts    {phone_sent} alert(s) on this phone")
    if pushed or ntfy_sent:
        log(f"alerts    {pushed} push notification(s) to {len(devices)} device(s)"
            + (f", {ntfy_sent} via ntfy" if config.NTFY_TOPIC else ""))
        from . import health
        health.count("push:sent", pushed)

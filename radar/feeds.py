"""RSS/Atom ingestion."""
import calendar
import html
import re
from datetime import datetime, timezone

import feedparser
import requests

from . import config, health

TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")


def clean_text(raw):
    if not raw:
        return ""
    text = TAG_RE.sub(" ", raw)
    return WS_RE.sub(" ", html.unescape(text)).strip()


def _published(entry):
    for key in ("published_parsed", "updated_parsed"):
        t = entry.get(key)
        if t:
            try:
                return datetime.fromtimestamp(calendar.timegm(t), timezone.utc).replace(microsecond=0).isoformat()
            except (OverflowError, ValueError):
                pass
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _has_kw(text, words):
    for w in words:
        # word boundary match so "ai" doesn't match "said"
        if re.search(rf"(?<![a-z0-9]){re.escape(w)}(?![a-z0-9])", text):
            return True
    return False


AI_SECURITY_WORDS = ["prompt injection", "jailbreak", "jailbroken", "flaw", "attack", "attacks", "hacked",
                     "hackers", "malicious", "poisoning", "poisoned", "deepfake", "exfiltrate", "exfiltration",
                     "bypass", "abuse", "abused", "scam", "fraud", "security"]


def _general_keep():
    """What a broad outlet's story must mention to be kept (feeds with kind "general")."""
    return config.AI_KEYWORDS + config.SECURITY_KEYWORDS + AI_SECURITY_WORDS + [
        "cyber", "cyberattack", "cyberattacks", "cybersecurity", "cyber attack", "hack", "hackers", "hacking",
        "data breach", "personal data", "privacy", "spyware", "surveillance", "scammers", "outage", "encryption",
        "password", "passwords", "deepfakes", "chatbot", "chatbots", "algorithm", "algorithms"]


def guess_category(title, content, feed_kind):
    """Cheap keyword categorisation used before (or instead of) the AI triage."""
    text = f"{title} {content}".lower()
    is_ai = _has_kw(text, config.AI_KEYWORDS) or feed_kind == "ai"
    is_sec = _has_kw(text, config.SECURITY_KEYWORDS) or feed_kind == "security"
    if is_ai and (_has_kw(text, config.SECURITY_KEYWORDS) or _has_kw(text, AI_SECURITY_WORDS)):
        return "ai-security"
    if is_ai and feed_kind == "ai":
        return "ai"
    if is_ai:
        return "ai"  # AI news on a security site is still AI news unless it's about an attack or flaw
    if _has_kw(text, ["ransomware", "malware", "botnet", "trojan", "infostealer"]):
        return "malware"
    if _has_kw(text, ["breach", "leak", "exposed", "stolen data", "data exposure"]):
        return "breach"
    if _has_kw(text, ["cve", "vulnerability", "zero-day", "0-day", "patch", "rce", "exploit"]):
        return "vuln"
    return "ai" if is_ai else "security"


IMG_RE = re.compile(r"<img[^>]+src=[\"'](https?://[^\"']+)", re.I)


def feed_image(e):
    """The picture the outlet attached to the story (media tags, enclosures, or the first <img>)."""
    for key in ("media_content", "media_thumbnail"):
        for m in e.get(key) or []:
            if m.get("url", "").startswith("http") and "video" not in (m.get("type") or "") \
                    and m.get("medium") != "video":
                return m["url"]
    for enc in e.get("enclosures") or []:
        if (enc.get("type") or "").startswith("image/") and enc.get("href", "").startswith("http"):
            return enc["href"]
    raw = e.get("summary") or ((e.get("content") or [{}])[0].get("value") or "")
    m = IMG_RE.search(raw)
    return m.group(1) if m else None


def parse_feed(feed, body):
    parsed = feedparser.parse(body)
    out = []
    for e in parsed.entries[:40]:
        link = e.get("link")
        title = clean_text(e.get("title"))
        if not link or not title:
            continue
        content = clean_text(e.get("summary") or "")
        if not content and e.get("content"):
            content = clean_text(e["content"][0].get("value", ""))
        if feed["kind"] == "general" and not _has_kw(f"{title} {content}".lower(), _general_keep()):
            continue   # a broad outlet (weather, science, gadgets...): only its AI and cyber stories
        out.append({
            "uid": link.split("#")[0],
            "kind": "news",
            "source": feed["name"],
            "title": title,
            "url": link,
            "content": content[:4000],
            "published": _published(e),
            "category": guess_category(title, content, feed["kind"]),
            **({"extra": {"image": img}} if (img := feed_image(e)) else {}),
        })
    return out


BROWSER_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
                  "Chrome/131.0 Safari/537.36",
    "Accept": "application/rss+xml, application/atom+xml, application/xml;q=0.9, text/xml;q=0.8, */*;q=0.5",
    "Accept-Language": "en-CA,en;q=0.9",
}


def fetch_feed(feed, session=None):
    """Some sites (e.g. CBC) hang up on bot-looking requests: retry once like a normal browser."""
    s = session or requests
    try:
        r = s.get(feed["url"], timeout=20, headers={"User-Agent": config.USER_AGENT})
        if r.status_code in (401, 403, 429):
            raise requests.HTTPError(f"{r.status_code}", response=r)
        r.raise_for_status()
    except (requests.ConnectionError, requests.Timeout, requests.HTTPError) as first:
        if isinstance(first, requests.HTTPError) and first.response is not None \
                and first.response.status_code not in (401, 403, 429):
            raise
        r = s.get(feed["url"], timeout=30, headers=BROWSER_HEADERS)
        r.raise_for_status()
    return parse_feed(feed, r.content)


def youtube_feeds(log):
    out = []
    from . import search
    for h in config.YOUTUBE_CHANNELS:
        try:
            cid = search.youtube_channel_id(h)
        except Exception as exc:
            log(f"feed FAIL YouTube {h}: {exc.__class__.__name__}")
            continue
        if not cid:
            log(f"feed FAIL YouTube {h}: channel not found (set YOUTUBE_API_KEY, or use the UC... channel id)")
            continue
        out.append({"name": f"YouTube · {h.lstrip('@')}", "kind": "video",
                    "url": f"https://www.youtube.com/feeds/videos.xml?channel_id={cid}"})
    return out


def fetch_all(log):
    # Fetch several feeds at once (each one is mostly waiting on the network): ~20 s -> ~3 s per round.
    from concurrent.futures import ThreadPoolExecutor
    feeds = config.FEEDS + youtube_feeds(log)

    def one(feed):
        with requests.Session() as s:
            try:
                return feed, fetch_feed(feed, s), None
            except Exception as exc:  # one broken feed should never stop the cycle
                return feed, [], exc

    items = []
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(one, feeds))
    for feed, got, exc in results:   # logged and stored in the usual order
        if exc is None:
            items += got
            log(f"feed ok   {feed['name']}: {len(got)} entries")
            health.source_ok(f"feed:{feed['name']}")
        else:
            log(f"feed FAIL {feed['name']}: {exc.__class__.__name__}: {str(exc)[:120]}")
            health.source_fail(f"feed:{feed['name']}", f"{exc.__class__.__name__}: {str(exc)[:150]}")
    return items

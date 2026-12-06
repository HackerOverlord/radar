"""Internet tools for the agent team. None of them needs an API key or costs anything.

  google_news   Google News search (RSS)
  bing_news     Bing News search (RSS)
  duckduckgo    DuckDuckGo news (the `ddgs` package; on phones without it: DuckDuckGo/Yahoo/Bing web pages)
  hackernews    Hacker News stories (Algolia API)
  reddit        r/netsec, r/cybersecurity, r/LocalLLaMA ... (may be blocked without login)
  mastodon      infosec.exchange hashtag timelines (where many researchers post instead of X)
  read_page     fetch an article and extract readable text

Every tool returns a list of dicts: title, url, source, published, snippet, tool.
Every tool fails soft: an error returns [] and gets logged, it never crashes the team.
"""
import calendar
import html
import re
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, quote_plus, unquote, urlparse

import feedparser
import requests

from . import config

UA = {"User-Agent": "Mozilla/5.0 (compatible; RadarNewsBot/1.0; personal news reader)"}
TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")
import threading as _threading

_last_call = {}
_cooldown_until = {}
_polite_lock = _threading.Lock()
GAPS = {"google_news": 3.0, "bing_news": 2.0}  # Google rate-limits (HTTP 429) if hit too fast


class CoolingDown(Exception):
    pass


def _polite(tool, gap=1.0):
    """At most one request per `gap` seconds per tool, across all scouts running in parallel."""
    gap = max(gap, GAPS.get(tool, 0))
    with _polite_lock:
        if _cooldown_until.get(tool, 0) > time.time():
            raise CoolingDown(f"{tool} is cooling down after being rate-limited")
        now = time.time()
        slot = max(now, _last_call.get(tool, 0) + gap)
        _last_call[tool] = slot
    if slot > now:
        time.sleep(slot - now)


def _note_rate_limit(tool, minutes=10):
    _cooldown_until[tool] = time.time() + minutes * 60


def _text(raw):
    return WS_RE.sub(" ", html.unescape(TAG_RE.sub(" ", raw or ""))).strip()


def _iso(struct_or_ts):
    try:
        if isinstance(struct_or_ts, (int, float)):
            ts = struct_or_ts
        else:
            ts = calendar.timegm(struct_or_ts)
        return datetime.fromtimestamp(ts, timezone.utc).replace(microsecond=0).isoformat()
    except Exception:
        return None


def _get(tool, url, **kw):
    _polite(tool)
    r = requests.get(url, headers=UA, timeout=20, **kw)
    if r.status_code == 429:
        _note_rate_limit(tool)  # back off this source for 10 minutes instead of hammering it
    r.raise_for_status()
    return r


def _rss(tool, url, source_fn=None):
    parsed = feedparser.parse(_get(tool, url).content)
    out = []
    for e in parsed.entries[:25]:
        link = e.get("link")
        if not link:
            continue
        src = source_fn(e) if source_fn else tool
        out.append({"title": _text(e.get("title")), "url": link, "source": src,
                    "published": _iso(e.get("published_parsed")) if e.get("published_parsed") else None,
                    "snippet": _text(e.get("summary"))[:400], "tool": tool})
    return out


def google_news(q, window="1d"):
    url = f"https://news.google.com/rss/search?q={quote_plus(q + ' when:' + window)}&hl=en-CA&gl=CA&ceid=CA:en"

    def src(e):
        s = e.get("source")
        return s.get("title", "Google News") if isinstance(s, dict) else "Google News"

    items = _rss("google_news", url, src)
    for it in items:  # Google appends " - Publisher" to titles
        it["title"] = re.sub(r"\s+-\s+[^-]{2,60}$", "", it["title"])
    return items


def bing_news(q):
    items = _rss("bing_news", f"https://www.bing.com/news/search?q={quote_plus(q)}&format=rss&qft=interval%3d%227%22")
    for it in items:  # unwrap Bing's click-tracking redirect
        real = parse_qs(urlparse(it["url"]).query).get("url")
        if real:
            it["url"] = real[0]
        it["source"] = urlparse(it["url"]).netloc.removeprefix("www.") or "Bing News"
    return items


def _ddg_call(fn):
    """DuckDuckGo raises an exception for 'No results found'. That's an empty answer, not a failure."""
    try:
        return fn() or []
    except Exception as exc:
        if "no results" in str(exc).lower():
            return []
        raise


DDG_HTML = "https://html.duckduckgo.com/html/"
_DDG_LINK_RE = re.compile(r'<a[^>]*class="[^"]*\bresult__a\b[^"]*"[^>]*>(.*?)</a>', re.S)
_DDG_HREF_RE = re.compile(r'href="([^"]+)"')
_DDG_SNIPPET_RE = re.compile(r'class="[^"]*\bresult__snippet\b[^"]*"[^>]*>(.*?)</(?:a|div|td)>', re.S)


def _ddg_html(tool, query, max_results=20):
    """DuckDuckGo's plain HTML page, for devices where the `ddgs` package can't be installed (Android/Termux:
    it needs a compiled library with no phone build). Same results as ddgs' text search, past day only.
    Returns dicts shaped like ddgs': title, href, body."""
    _polite(tool, 3.0)
    r = requests.post(DDG_HTML, data={"q": query, "kl": "ca-en", "df": "d"}, timeout=20,
                      headers={"User-Agent": "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 "
                                             "(KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36"})
    if r.status_code in (202, 403, 429) or "anomaly" in r.text[:5000].lower():
        _note_rate_limit(tool, 60)  # DuckDuckGo asked for a captcha: it's about how the request looks, so wait longer
        raise RuntimeError(f"{tool}: DuckDuckGo is rate-limiting (HTTP {r.status_code})")
    r.raise_for_status()
    out = []
    links = list(_DDG_LINK_RE.finditer(r.text))
    for i, m in enumerate(links):
        tag = m.group(0)[:m.group(0).find(">") + 1]
        href_m = _DDG_HREF_RE.search(tag)
        if not href_m:
            continue
        title = m.group(1)
        rest = r.text[m.end():links[i + 1].start() if i + 1 < len(links) else len(r.text)]
        snip = _DDG_SNIPPET_RE.search(rest)
        body = snip.group(1) if snip else ""
        href = html.unescape(href_m.group(1))
        if "duckduckgo.com/l/" in href:   # redirect link: the real address is in uddg=
            href = parse_qs(urlparse(href if href.startswith("http") else "https:" + href).query).get("uddg", [""])[0]
        if not href.startswith("http") or "duckduckgo.com/y.js" in href:
            continue   # ads
        out.append({"title": _text(title), "href": href, "body": _text(body)})
        if len(out) >= max_results:
            break
    return out


BROWSER_UA = {"User-Agent": "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) "
                            "Chrome/131.0 Mobile Safari/537.36", "Accept-Language": "en-CA,en;q=0.9"}
_YAHOO_A_RE = re.compile(r'<a\b[^>]*href="(https?://r\.search\.yahoo\.com/[^"]+)"[^>]*>(.*?)</a>', re.S)
_ARIA_RE = re.compile(r'aria-label="([^"]+)"')
_YAHOO_SNIP_RE = re.compile(r'class="[^"]*\bcompText\b[^"]*"[^>]*>(.*?)</div>', re.S)


def _yahoo(tool, query, max_results=20):
    """Yahoo web search (results come from Bing), past day. Plain page, no key."""
    _polite(tool, 3.0)
    r = requests.get("https://search.yahoo.com/search", params={"p": query, "btf": "d"},
                     headers=BROWSER_UA, timeout=20)
    if r.status_code in (403, 429, 999):
        _note_rate_limit(tool, 60)
        raise RuntimeError(f"Yahoo is blocking (HTTP {r.status_code})")
    r.raise_for_status()
    links = list(_YAHOO_A_RE.finditer(r.text))
    out, seen = [], set()
    for i, m in enumerate(links):
        ru = re.search(r"/RU=([^/]+)/R[KS]=", m.group(1))
        if not ru:
            continue
        href = unquote(ru.group(1))
        if not href.startswith("http") or "yahoo.com" in urlparse(href).netloc or href in seen:
            continue
        seen.add(href)
        tag = m.group(0)[:m.group(0).find(">") + 1]
        aria = _ARIA_RE.search(tag)
        title = _text(aria.group(1) if aria else m.group(2))
        rest = r.text[m.end():links[i + 1].start() if i + 1 < len(links) else m.end() + 4000]
        snip = _YAHOO_SNIP_RE.search(rest)
        out.append({"title": title, "href": href, "body": _text(snip.group(1)) if snip else ""})
        if len(out) >= max_results:
            break
    return out


def _bing_web(tool, query, max_results=20):
    """Bing web search as RSS, past day."""
    _polite(tool, 3.0)
    r = requests.get("https://www.bing.com/search",
                     params={"q": query, "format": "rss", "filters": 'ex1:"ez1"', "setmkt": "en-CA"},
                     headers=BROWSER_UA, timeout=20)
    if r.status_code in (403, 429):
        _note_rate_limit(tool, 60)
        raise RuntimeError(f"Bing is blocking (HTTP {r.status_code})")
    r.raise_for_status()
    return [{"title": _text(e.get("title")), "href": e.get("link", ""), "body": _text(e.get("summary")),
             "date": _iso(e.get("published_parsed")) if e.get("published_parsed") else None}
            for e in feedparser.parse(r.content).entries[:max_results] if e.get("link")]


def _web_search(tool, query, max_results=20):
    """Without `ddgs` (phones): DuckDuckGo's plain page first, then Yahoo, then Bing. Each engine that
    blocks is rested for an hour and the next one answers, so the search itself keeps working."""
    errors = []
    for engine, fn in (("ddg_html", _ddg_html), ("yahoo", _yahoo), ("bing_web", _bing_web)):
        try:
            got = fn(engine, query, max_results)
        except CoolingDown:
            continue
        except Exception as exc:
            errors.append(f"{engine}: {str(exc)[:60]}")
            continue
        if got:
            return got
        errors.append(f"{engine}: no results")
    if any("no results" not in e for e in errors):
        raise RuntimeError(f"{tool}: every search engine refused ({'; '.join(errors)})")
    return []


def _have_ddgs():
    try:
        import ddgs  # noqa: F401
        return True
    except ImportError:
        return False


def duckduckgo(q):
    if not _have_ddgs():
        return [{"title": r["title"], "url": r["href"], "source": urlparse(r["href"]).netloc.removeprefix("www."),
                 "published": r.get("date"), "snippet": r["body"][:400], "tool": "duckduckgo"}
                for r in _web_search("duckduckgo", q, 15)]
    from ddgs import DDGS
    _polite("duckduckgo", 2.0)
    out = []
    for r in _ddg_call(lambda: DDGS(timeout=15).news(q, region="ca-en", timelimit="d", max_results=15)):
        out.append({"title": r.get("title", ""), "url": r.get("url", ""), "source": r.get("source") or "DuckDuckGo",
                    "published": r.get("date"), "snippet": (r.get("body") or "")[:400], "tool": "duckduckgo"})
    return out


def hackernews(q):
    since = int((datetime.now(timezone.utc) - timedelta(days=2)).timestamp())
    r = _get("hackernews", "https://hn.algolia.com/api/v1/search_by_date",
             params={"query": q, "tags": "story", "numericFilters": f"created_at_i>{since}", "hitsPerPage": 20})
    out = []
    for h in r.json().get("hits", []):
        url = h.get("url") or f"https://news.ycombinator.com/item?id={h.get('objectID')}"
        out.append({"title": h.get("title") or "", "url": url, "source": "Hacker News",
                    "published": _iso(h.get("created_at_i") or 0),
                    "snippet": f"{h.get('points', 0)} points, {h.get('num_comments', 0)} comments", "tool": "hackernews"})
    return out


def reddit(q):
    subs = "netsec+cybersecurity+blueteamsec+LocalLLaMA+MachineLearning+artificial"
    r = _get("reddit", f"https://www.reddit.com/r/{subs}/search.json",
             params={"q": q, "restrict_sr": 1, "sort": "new", "t": "day", "limit": 20})
    out = []
    for c in r.json().get("data", {}).get("children", []):
        d = c.get("data", {})
        link = d.get("url_overridden_by_dest") or f"https://www.reddit.com{d.get('permalink', '')}"
        out.append({"title": d.get("title", ""), "url": link, "source": f"r/{d.get('subreddit', '')}",
                    "published": _iso(d.get("created_utc") or 0), "snippet": (d.get("selftext") or "")[:300],
                    "tool": "reddit"})
    return out


def mastodon(tag):
    """Hashtag posts via the server's public RSS feed. Many servers (infosec.exchange included) now
    refuse the JSON timeline API without a login (HTTP 422), but the RSS feed stays public."""
    tag = re.sub(r"[^A-Za-z0-9_]", "", tag)
    r = _get("mastodon", f"https://{config.MASTODON_HOST}/tags/{tag}.rss")
    out = []
    for e in feedparser.parse(r.content).entries[:40]:
        text = _text(e.get("summary") or e.get("description"))
        url = e.get("link")
        if not text or not url:
            continue
        # The post's first link to an outside article is the story; otherwise the post itself
        links = [m for m in re.findall(r'href="(https?://[^"]+)"', e.get("summary") or "")
                 if config.MASTODON_HOST not in m and "/tags/" not in m]
        user = re.search(r"/@([^/]+)/", url)
        out.append({"title": text[:200], "url": links[0] if links else url,
                    "source": f"@{user.group(1)}@{config.MASTODON_HOST}" if user else "Mastodon",
                    "published": _iso(e.get("published_parsed")) if e.get("published_parsed") else None,
                    "snippet": text[:400], "tool": "mastodon"})
    return out


SOCIAL_SITES = {
    "instagram.com": "Instagram", "x.com": "X", "twitter.com": "X", "threads.net": "Threads",
    "threads.com": "Threads", "linkedin.com": "LinkedIn", "tiktok.com": "TikTok", "bsky.app": "Bluesky",
    "facebook.com": "Facebook",
}


def social(q):
    """Public social-media posts that search engines have indexed in the last day, found through
    DuckDuckGo with site: filters (no Google API exists for this any more). Free, no key."""
    sites = config.SOCIAL_SEARCH_SITES
    if not sites:
        return []
    query = f"{q} (" + " OR ".join(f"site:{d}" for d in sites) + ")"
    if _have_ddgs():
        from ddgs import DDGS
        _polite("social", 3.0)
        results = _ddg_call(lambda: DDGS(timeout=15).text(query, region="ca-en", timelimit="d", max_results=20))
    else:
        results = _web_search("social", query, 20)
    out = []
    for r in results:
        url = r.get("href") or ""
        dom = urlparse(url).netloc.removeprefix("www.").removeprefix("m.")
        site = next((name for d, name in SOCIAL_SITES.items() if dom == d or dom.endswith("." + d)), None)
        if not site:
            continue  # the search engine ignored the site: filter for this one
        out.append({"title": _text(r.get("title"))[:200], "url": url, "source": f"{site} post",
                    "published": None, "snippet": _text(r.get("body"))[:400], "tool": "social"})
    return out


YT_API = "https://www.googleapis.com/youtube/v3"
YT_SEARCH_COST = 100  # quota units per search; free quota is 10,000 units/day


def _yt_key():
    import os
    return os.environ.get("YOUTUBE_API_KEY", "")


def youtube_quota_left():
    from . import budget
    used = budget._get(f"yt:{budget.today()}:units")
    return config.YOUTUBE_DAILY_UNITS - used


def youtube(q):
    """Videos uploaded in the last 24h matching the query (YouTube Data API v3, free key)."""
    if not _yt_key() or youtube_quota_left() < YT_SEARCH_COST:
        return []
    from . import budget
    since = (datetime.now(timezone.utc) - timedelta(hours=24)).strftime("%Y-%m-%dT%H:%M:%SZ")
    _polite("youtube")
    budget._add(f"yt:{budget.today()}:units", YT_SEARCH_COST)  # count before the call: failures cost quota too
    r = requests.get(f"{YT_API}/search", timeout=20, params={
        "part": "snippet", "q": q, "type": "video", "order": "date", "publishedAfter": since,
        "maxResults": 15, "relevanceLanguage": "en", "safeSearch": "moderate", "key": _yt_key()})
    if not r.ok:
        _youtube_error(r)
    items = r.json().get("items", [])
    subs = _channel_subscribers({(it.get("snippet") or {}).get("channelId") for it in items} - {None})
    from . import accounts
    out = []
    for it in items:
        vid = (it.get("id") or {}).get("videoId")
        sn = it.get("snippet") or {}
        if not vid:
            continue
        source = f"YouTube · {_text(sn.get('channelTitle'))[:40]}"
        n = subs.get(sn.get("channelId"))
        url = f"https://www.youtube.com/watch?v={vid}"
        # Tiny channels are mostly AI-generated content farms or re-uploads: skip unless you trust them
        if n is not None and n < config.YOUTUBE_MIN_SUBSCRIBERS and not accounts.is_trusted(url, source=source):
            continue
        out.append({"title": _text(sn.get("title")), "url": url, "source": source, "published": sn.get("publishedAt"),
                    "snippet": _text(sn.get("description"))[:400], "tool": "youtube", "subscribers": n})
    return out


def _youtube_error(r):
    """Turn a failed YouTube call into a short, key-free message, and stop asking while Google says no.
    (requests' own error text includes the full address, and the address includes your API key.)"""
    from . import budget
    try:
        err = (r.json() or {}).get("error") or {}
        reason = ((err.get("errors") or [{}])[0].get("reason") or err.get("status") or "")
        message = str(err.get("message") or "")
    except ValueError:
        reason, message = "", ""
    message = re.sub(r"<[^>]+>", "", message)[:120]
    if reason in ("quotaExceeded", "dailyLimitExceeded"):
        # Google says today's 10,000 units are gone: stop until Radar's day rolls over
        budget._set(f"yt:{budget.today()}:units", config.YOUTUBE_DAILY_UNITS)
        raise RuntimeError(f"YouTube daily quota used up (Google: {reason}); trying again tomorrow")
    if r.status_code == 429 or reason in ("rateLimitExceeded", "userRateLimitExceeded", "RESOURCE_EXHAUSTED"):
        _note_rate_limit("youtube", 30)   # too many too fast: rest for 30 minutes instead of failing every query
        raise RuntimeError(f"YouTube says too many requests (HTTP {r.status_code}{', ' + reason if reason else ''}); "
                           f"resting 30 min. {message}".strip())
    raise RuntimeError(f"YouTube HTTP {r.status_code}{': ' + reason if reason else ''} {message}".strip())


def _channel_subscribers(channel_ids):
    """{channelId: subscriber count or None if hidden}. One request for up to 50 channels = 1 quota unit."""
    ids = [c for c in channel_ids if c][:50]
    if not ids:
        return {}
    from . import budget
    budget._add(f"yt:{budget.today()}:units", 1)
    try:
        r = requests.get(f"{YT_API}/channels", timeout=20,
                         params={"part": "statistics", "id": ",".join(ids), "key": _yt_key()})
        r.raise_for_status()
    except Exception:
        return {}
    out = {}
    for ch in r.json().get("items", []):
        st = ch.get("statistics") or {}
        out[ch["id"]] = None if st.get("hiddenSubscriberCount") else int(st.get("subscriberCount") or 0)
    return out


def youtube_channel_id(handle_or_id):
    """'@SomeChannel' -> 'UC...' (1 quota unit, cached forever). Channel ids pass straight through."""
    from . import db
    h = handle_or_id.strip()
    if re.fullmatch(r"UC[\w-]{22}", h):
        return h
    row = db.connect().execute("SELECT value FROM kv WHERE key = ?", (f"ytchan:{h.lower()}",)).fetchone()
    if row:
        return row[0]
    if not _yt_key():
        return None
    r = requests.get(f"{YT_API}/channels", timeout=20,
                     params={"part": "id", "forHandle": h if h.startswith("@") else "@" + h, "key": _yt_key()})
    r.raise_for_status()
    items = r.json().get("items") or []
    if not items:
        return None
    cid = items[0]["id"]
    with db.tx() as c:
        c.execute("INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)", (f"ytchan:{h.lower()}", cid))
    return cid


SEARCH_TOOLS = {"google_news": google_news, "bing_news": bing_news, "duckduckgo": duckduckgo,
                "hackernews": hackernews, "reddit": reddit, "youtube": youtube, "social": social}


_KEY_RE = re.compile(r"((?:api_?)?key|token|access_token)=[^&\s]+", re.I)


def _redact(text):
    """Never let an API key from a failed address reach the log or the Health page."""
    return _KEY_RE.sub(r"\1=[hidden]", text)


def run_query(q, tools, log):
    results = []
    for name in tools:
        fn = SEARCH_TOOLS.get(name)
        if not fn:
            continue
        if name == "youtube" and (not _yt_key() or youtube_quota_left() < YT_SEARCH_COST):
            continue  # YouTube off (no key) or out of quota: not a failure
        from . import health
        try:
            got = fn(q)
            results += [r for r in got if r.get("title") and str(r.get("url", "")).startswith("http")]
            health.source_ok(f"tool:{name}")
        except CoolingDown:
            continue  # rate-limited recently: skip quietly, other tools carry on
        except Exception as exc:
            msg = _redact(str(exc))
            log(f"  tool {name} failed for {q!r}: {exc.__class__.__name__}: {msg[:80]}")
            health.source_fail(f"tool:{name}", f"{exc.__class__.__name__}: {msg[:150]}")
    return results


# --- page reader --------------------------------------------------------------------
DROP_RE = re.compile(r"<(script|style|noscript|nav|footer|header|aside|form|svg)\b.*?</\1>", re.S | re.I)
P_RE = re.compile(r"<(p|h1|h2|h3|li)\b[^>]*>(.*?)</\1>", re.S | re.I)


def is_public_url(url):
    """SSRF guard: search results are untrusted, so never fetch internal/cloud-metadata addresses."""
    import ipaddress
    import socket
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        return False
    try:
        infos = socket.getaddrinfo(p.hostname, p.port or (443 if p.scheme == "https" else 80))
    except socket.gaierror:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return False
    return True


def safe_get(url, timeout=10, stream=False, headers=None):
    """GET that re-checks every redirect hop against the SSRF guard. Returns the response or None."""
    if not is_public_url(url):
        return None
    try:
        for _ in range(4):
            r = requests.get(url, headers=headers or UA, timeout=timeout, allow_redirects=False, stream=stream)
            if r.is_redirect and r.headers.get("location"):
                from urllib.parse import urljoin
                url = urljoin(url, r.headers["location"])
                r.close()
                if not is_public_url(url):
                    return None
                continue
            r.raise_for_status()
            return r
    except Exception:
        return None
    return None


def read_page(url, max_chars=4000):
    """Very small readability: keep paragraph/heading/list text from the page."""
    if "news.google.com" in url or not is_public_url(url):
        return ""  # Google News links are JS redirects; the snippet has to do
    try:
        for _ in range(4):  # follow redirects by hand so every hop passes the SSRF check
            _polite("reader", 0.5)
            r = requests.get(url, headers=UA, timeout=20, allow_redirects=False)
            if r.is_redirect and r.headers.get("location"):
                from urllib.parse import urljoin
                url = urljoin(url, r.headers["location"])
                if not is_public_url(url):
                    return ""
                continue
            r.raise_for_status()
            break
        else:
            return ""
    except Exception:
        return ""
    if "html" not in r.headers.get("content-type", "html"):
        return ""
    body = DROP_RE.sub(" ", r.text[:600_000])
    parts = [_text(m.group(2)) for m in P_RE.finditer(body)]
    text = "\n".join(p for p in parts if len(p) > 40)
    return text[:max_chars]

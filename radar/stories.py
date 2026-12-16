"""Story threads: many articles about the same event become one story with a "first reported" date.

Radar dates each *article*. When SecurityWeek writes up a breach three days after everyone else, that
article is 7 hours old but the event isn't. So:

* cluster()        every new item is compared with the last 14 days of items (same CVE, similar
                   headline, or 2+ shared names like "Air Force" + "Cloud One"). Matches share a
                   cluster_id, and the cluster's first_reported = its earliest article.
* history_check()  for important stories Radar hasn't seen before, a free Google News search over the
                   last 30 days finds older coverage, so the first_reported date is right even for
                   events that broke before Radar started watching (or on YouTube/X first).
* A story whose newest article came 18h+ after the first report is a **follow-up**: the feed shows it
  once, labelled "Follow-up · first reported 3d ago · 5 outlets", and it doesn't trigger a new
  phone alert.
"""
import difflib
import functools
from collections import defaultdict
import re
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

from . import db

FOLLOWUP_HOURS = 18

COMMON_CAPS = {"AI", "The", "A", "An", "New", "How", "Why", "What", "This", "Its", "In", "On", "For", "With",
               "Critical", "Security", "Report", "Update", "Attack", "Flaw", "Data", "LLM", "US", "UK", "EU"}
GENERIC = {
    "hackers", "hacker", "hacked", "breach", "breached", "breaches", "attack", "attacks", "attacked", "cyber",
    "cyberattack", "ransomware", "malware", "vulnerability", "vulnerabilities", "flaw", "flaws", "bug", "bugs",
    "patch", "patches", "patched", "exploit", "exploited", "exploits", "zero", "day", "data", "security",
    "new", "system", "systems", "cloud", "users", "user", "warns", "says", "said", "report", "reports",
    "agent", "agents", "model", "models", "got", "into", "but", "not", "from", "after", "over", "more",
    "than", "their", "is", "are", "and", "of", "to", "by", "at", "as", "has", "have", "may", "could", "will",
    "critical", "major", "first", "issues", "issue", "confirms", "confirmed", "reveals", "exposes", "hits",
    "targets", "targeted", "update", "updates", "warning", "alert", "researchers", "experts", "government",
}


@functools.lru_cache(maxsize=50000)
def norm(title):
    return re.sub(r"[^a-z0-9 ]", "", (title or "").lower()).strip()


def domain(url):
    return urlparse(url or "").netloc.removeprefix("www.")


def cves(text):
    return re.findall(r"CVE-\d{4}-\d{4,7}", text or "", re.I)


# Ordinary words that Title Case headlines capitalise ("Nvidia Takes Aim at the Frontier AI Race")
HEADLINE_WORDS = set("""
takes take taking aim aims unveils unveil unveiled announces announce announced launches launch launched
reveals reveal revealed releases release released introduces introduce adds add added gets get makes make
brings bring shows show showed shown says say tells tell calls call wins win loses lose faces face sets set
plans plan moves move pushes push opens open closes close expands expand extends extend boosts boost cuts cut
raises raise drops drop hits hit targets target slams slam hires hire fires fire buys buy sells sell signs
sign joins join leaves leave returns return misses miss missed delivers deliver delivering powers power
frontier race model models open source flagship company companies firm industry market enterprise enterprises
industries leadership american essential faster higher lower bigger better best top big small huge first last
next three two four five six ten million billion trillion apps app tools tool platform platforms service
services system systems network networks device devices users user customers people world global national
state states federal public private official officials agency agencies team teams group groups office
offices workflows workflow audio video speech voice text image images chip chips data center centers
reasoning decision decisions agent agents assistant assistants feature features update updates version
versions upgrade upgrades support help helps guide guides deal deals partnership partners partner
investment funding round rounds report reports study research researchers paper papers analysis review
week weeks day days month months year years time times today tomorrow yesterday now still again back
amid after before over under into onto with without against between across through during despite
first-time throughput generation generative token tokens up down out off for from about this that these
now incident incidents parts part details detail source code new latest inside behind
those there here what why how who when where which while than then thus also just only even ever never
""".split())


def _title_case(title):
    words = [w for w in re.findall(r"[A-Za-z][A-Za-z'-]*", title or "") if len(w) >= 4]
    return len(words) >= 3 and sum(w[0].isupper() for w in words) / len(words) >= 0.7


@functools.lru_cache(maxsize=50000)
def entities(title):
    """Specific names in a headline: SAP, GitHub, Air, Force, Keenadu, WinGet ...
    In Title Case headlines, capitalised ordinary words (Takes, Aim, Frontier, Race) are not names."""
    words = re.findall(r"\b[A-Z][A-Za-z0-9]+(?:[-.][A-Za-z0-9]+)*\b", title or "")
    tc = _title_case(title)
    first = re.match(r"\W*([A-Za-z0-9][\w.-]*)", title or "")
    first = first.group(1) if first else ""
    out = set()
    for w in words:
        lw = w.lower()
        if w in COMMON_CAPS or len(w) < 2 or lw in GENERIC:
            continue
        special = w.isupper() or re.search(r"[a-z][A-Z]|\d", w)   # NVIDIA, GitHub, GPT4: always names
        if not special and (tc or w == first):
            # Capitalised only because of Title Case (or the first word): ordinary words aren't names
            if lw in HEADLINE_WORDS or re.search(r"(ing|ed|tion|tions|ment|ments|ly|ness|ity)$", lw):
                continue
        out.add(lw)
    return frozenset(out)


EVENT_TYPES = {
    "incident": r"breach|breached|hack|hacked|hackers|cyberattack|attack|attacked|incident|compromis|intrusion|"
                r"ransomware|stolen|leak|leaked|exposed|outage|taken down|knocked offline|disrupt",
    "vuln": r"vulnerab|flaw|bug|cve-|exploit|zero-day|patch|advisory|kev",
    "launch": r"announc|unveil|launch|preview|releas|introduc|debut|rolls out|now available|open model|new model",
    "testimony": r"testif|testimony|congress|hearing|senate|lawmakers|remarks to|subpoena",
    "leadership": r"resign|steps down|stepped down|ousted|fired|appoint|names .* (ceo|chief)|new ceo|interim ceo",
    "policy": r"export control|ban|bans|sanction|regulat|executive order|law|bill|policy|tariff",
    "legal": r"lawsuit|sues|sued|court|charged|indict|arrest|sentenc|settle|fine[sd]? |fined",
    "money": r"funding|raises|valuation|acquir|acquisition|buys|merger|ipo|earnings|revenue|stock",
    "research": r"research|study|paper|researchers found|discover",
}


@functools.lru_cache(maxsize=50000)
def event_types(title):
    t = (title or "").lower()
    return frozenset(k for k, rx in EVENT_TYPES.items() if re.search(rx, t))


@functools.lru_cache(maxsize=50000)
def _name_units(title):
    """Consecutive names count once: 'Jensen Huang' is one person, 'Air Force' one organisation."""
    ents = entities(title)
    units, cur = [], set()
    for tok in re.findall(r"[A-Za-z0-9][A-Za-z0-9.'’-]*", title or ""):
        t = tok.lower().rstrip("'’s").rstrip(".")
        t = re.sub(r"['’]s$", "", tok.lower())
        if t in ents:
            cur.add(t)
        elif cur:
            units.append(cur)
            cur = set()
    if cur:
        units.append(cur)
    return tuple(frozenset(u) for u in units)


STOP = {"that", "this", "with", "from", "have", "after", "over", "into", "about", "will", "says", "said",
        "than", "their", "they", "what", "when", "where", "which", "while", "would", "could", "should", "more",
        "most", "been", "being", "were", "also", "just", "like", "your", "here", "there", "before", "week",
        "today", "year", "years", "news", "video", "report", "reports", "update", "latest", "first"}


def _content(title, names):
    """Ordinary words that describe what happened ('testify', 'congress', 'cloud', 'breach')."""
    words = set(re.findall(r"[a-z][a-z0-9-]{3,}", (title or "").lower()))
    return words - STOP - names


_FIG_RE = re.compile(r"(?<![\w.])(\d{1,3}(?:,\d{3})+|\d+(?:\.\d+)?)\s*(million|billion|m\b|bn\b|k\b)?", re.I)


@functools.lru_cache(maxsize=50000)
def figures(title):
    """Specific numbers in a headline (18,000 / 18000 / 2.5 million / 40k). Two reports of the same
    breach often share nothing else: "IRCC access card system hacked, 18,000 staff exposed" and
    "Immigration department says data of about 18,000 people hit by cyberattack"."""
    out = set()
    for num, unit in _FIG_RE.findall(title or ""):
        try:
            v = float(num.replace(",", ""))
        except ValueError:
            continue
        mult = {"million": 1e6, "m": 1e6, "billion": 1e9, "bn": 1e9, "k": 1e3}.get((unit or "").lower(), 1)
        v *= mult
        if mult == 1 and 1900 <= v <= 2100 and "," not in num:
            continue   # a year, not a figure
        # Very round figures (1,000 / 5,000 / 10,000 / 1 million) turn up in many unrelated stories:
        # only figures with at least two significant digits (18,000 / 2.5 million / 4,312) count.
        if v >= 1000 and len(str(int(v)).rstrip("0")) >= 2:
            out.add(int(v))
    return frozenset(out)


# Words every breach headline uses: sharing these says nothing about WHICH breach it is
_BREACH_GENERIC = set("""
data breach breached breaches hack hacked hacker hackers hacking attack attacked attacks attacker attackers
cyberattack cyberattacks cyber exposed exposes expose exposing exposure stolen steal steals leak leaked leaks
compromise compromised compromises compromising personal people users user customers customer clients client
records record employees employee staff workers worker members accounts account information info details
million billion thousand says said system systems department company firm government security hit hits
affected affects impact impacted notify notifies notified investigating investigation confirms confirmed
claims claimed reported report reports about after over more than nearly almost some least
""".split())


def _specific_overlap(a, b):
    """Words (beyond the figure) both headlines share that say who or what was hit: 'immigration',
    'access card', 'hospital'. Generic breach words ('data', 'hackers', 'users') don't count."""
    stem = lambda t: {w[:6] for w in re.findall(r"[a-z][a-z-]{3,}", (t or "").lower())
                      if w not in _BREACH_GENERIC and w not in STOP}
    generic = {w[:6] for w in _BREACH_GENERIC}
    return (stem(a) & stem(b)) - generic


def _hours_apart(d1, d2):
    a, b = _parse(d1), _parse(d2)
    return abs((a - b).total_seconds()) / 3600 if a and b else None


def similar(a, b, date_a=None, date_b=None):
    """Same EVENT? Sharing a person or company isn't enough: "Jensen Huang testifies before Congress"
    and "Jensen Huang reinstated as CEO" are different stories."""
    ca, cb = {c.upper() for c in cves(a)}, {c.upper() for c in cves(b)}
    if ca and ca & cb:
        return True
    hours = _hours_apart(date_a, date_b)
    if hours is not None and hours > 24 * 10:
        return False  # 10+ days apart: different events (or a much later follow-up)
    if (figures(a) & figures(b) and event_types(a) & event_types(b) & {"incident", "vuln"}
            and (hours is None or hours <= 24 * 7) and _specific_overlap(a, b)):
        # The same breach told differently: same specific figure, both about an incident, AND a shared
        # word about who/what was hit. A figure alone could be two different breaches.
        return True
    na, nb = norm(a), norm(b)   # the measure depends on argument order: use both orders
    ratio = max(difflib.SequenceMatcher(None, na, nb).ratio(), difflib.SequenceMatcher(None, nb, na).ratio())
    ea, eb = entities(a), entities(b)
    if ea and eb and not ea & eb:
        # Different names (Ontario hospital vs Air Force) -> different events unless nearly identical text
        return ratio >= 0.85
    if ratio >= 0.58:
        return True
    shared = ea & eb
    if not shared:
        return False
    # Sharing a name isn't enough (Nvidia and Huang are in many different stories): the articles must
    # also overlap in WHAT happened. A full name counts once ("Jensen Huang" = one person).
    units = max(sum(1 for u in _name_units(a) if u & eb), sum(1 for u in _name_units(b) if u & ea))
    stem = lambda ws: {p[:6] for w in ws for p in w.split("-") if len(p) >= 4}
    wa, wb = stem(_content(a, shared)), stem(_content(b, shared))
    overlap = len(wa & wb) / max(1, len(wa | wb))
    close = hours is None or hours <= 72
    same_kind = bool(event_types(a) & event_types(b))     # both a breach, both a launch, both a hearing...
    one_name = close and (overlap >= 0.3 or (same_kind and ratio >= 0.35) or (overlap > 0 and ratio >= 0.4))
    if units >= 2:   # two different names in common: a bit more lenient than one
        return one_name or overlap >= 0.15 or (close and (same_kind or ratio >= 0.45))
    return one_name


def _parse(iso):
    try:
        return datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def _earliest(*isos):
    dates = [d for d in (_parse(i) for i in isos if i) if d]
    return min(dates).astimezone(timezone.utc).replace(microsecond=0).isoformat() if dates else None


def _set_cluster_first(cluster_id, first):
    with db.tx() as c:
        c.execute("UPDATE items SET first_reported = ? WHERE cluster_id = ? "
                  "AND (first_reported IS NULL OR first_reported > ?)", (first, cluster_id, first))


def _is_unconfirmed(title):
    return (title or "").startswith("[unconfirmed]")


def _has_confirmed(conn, cluster_id, except_id=None):
    return conn.execute("SELECT 1 FROM items WHERE cluster_id = ? AND id != ? AND title NOT LIKE '[unconfirmed]%' LIMIT 1",
                        (cluster_id, except_id or -1)).fetchone() is not None


MAJOR_WORDS = re.compile(
    r"\b(exploited|in the wild|zero[- ]day|actively|patch(?:ed|es)? (?:released|available|out)|fix(?:ed)? released|"
    r"emergency (?:update|patch)|advisory|arrest(?:ed|s)?|charged|indicted|sentenced|sanction(?:ed|s)?|fined|lawsuit|"
    r"attribut(?:ed|es)|linked to|confirm(?:s|ed)|denies|recall(?:s|ed)?|ransom (?:paid|demand)|leaked|"
    r"(?:\d[\d,.]*\s*(?:million|billion))|shut(?:s)? down|bans?|banned|backdoor)\b", re.I)


def is_major_update(new, earlier):
    """Rule-of-thumb check (used when no AI model is free): does `new` add something big that the
    `earlier` articles of the story didn't have? Returns a short note, or None."""
    new_text = f"{new.get('title') or ''} {(new.get('content') or '')[:600]}"
    old_text = " ".join(f"{e.get('title') or ''} {(e.get('content') or '')[:600]}" for e in earlier)
    fresh_cves = {c.upper() for c in cves(new_text)} - {c.upper() for c in cves(old_text)}
    if fresh_cves:
        return f"new vulnerability ID {sorted(fresh_cves)[0]}"
    old_l = old_text.lower()
    for m in MAJOR_WORDS.finditer(new.get("title") or ""):
        if m.group(0).lower() not in old_l:
            return f"new: {m.group(0).lower()}"
    return None


def cluster(log, days=14):
    """Attach every not-yet-clustered item to an existing story thread (or start a new one)."""
    conn = db.connect()
    new = conn.execute("SELECT id, title, content, published, fetched, kind, source FROM items WHERE cluster_id IS NULL "
                       "ORDER BY id").fetchall()
    if not new:
        return 0
    since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    pool = [dict(r) for r in conn.execute(
        "SELECT id, title, content, published, cluster_id, source FROM items WHERE cluster_id IS NOT NULL "
        "AND published >= ? ORDER BY id DESC LIMIT 3000", (since,)).fetchall()]
    joined = 0
    # Index the pool by name and CVE, so each new article is only compared with articles that could
    # possibly be the same story (the rules need a shared name or CVE anyway). Comparing every article
    # with every other one made the 60-day re-grouping take hours.
    by_name, by_cve, no_names, sizes = defaultdict(list), defaultdict(list), [], defaultdict(int)
    by_fig = defaultdict(list)

    def add_to_index(p):
        p["_ts"] = _parse(p.get("published"))
        p["_names"] = entities(p["title"])
        p["_cves"] = {c.upper() for c in cves(f"{p['title']} {(p.get('content') or '')[:300]}")}
        for n in p["_names"]:
            by_name[n].append(p)
        for c in p["_cves"]:
            by_cve[c].append(p)
        for f in figures(p["title"]):
            by_fig[f].append(p)
        if not p["_names"]:
            no_names.append(p)
        sizes[p["cluster_id"]] += 1

    for p in reversed(pool):
        add_to_index(p)
    for r in new:
        r = dict(r)
        r_ts = _parse(r["published"])
        r_names = entities(r["title"])
        r_cves = {c.upper() for c in cves(f"{r['title']} {(r['content'] or '')[:300]}")}
        candidates = []  # (hours apart, cluster_id, source)
        if r["kind"] not in ("kev",):  # each KEV entry is its own record
            maybe = {}
            for n in r_names:
                for p in by_name[n]:
                    maybe[p["id"]] = p
            for c in r_cves:
                for p in by_cve[c]:
                    maybe[p["id"]] = p
            for f in figures(r["title"]):
                for p in by_fig[f]:
                    maybe[p["id"]] = p
            for p in no_names:   # headlines without names: only nearby ones can match (by wording)
                if r_ts and p["_ts"] and abs((r_ts - p["_ts"]).total_seconds()) <= 72 * 3600:
                    maybe[p["id"]] = p
            gap_of = lambda p: abs((r_ts - p["_ts"]).total_seconds()) / 3600 if r_ts and p["_ts"] else None
            # 10+ days apart can't be the same event (unless they share a CVE): don't even compare them
            near = [(gap_of(p), p) for p in maybe.values()]
            near = [(g, p) for g, p in near if g is None or g <= 240 or (r_cves & p["_cves"])]
            near.sort(key=lambda gp: gp[0] if gp[0] is not None else 9999)
            ordered = [p for _, p in near[:150]]
            for p in ordered:
                gap = gap_of(p)
                if p.get("source") == r["source"] and (gap is None or gap > 20):
                    # Same outlet, later day: a near-identical headline is a templated repeat (CISA's "Adds
                    # Three Known Exploited Vulnerabilities"), i.e. a different event. A differently worded
                    # headline about the same names can be that outlet's own follow-up.
                    if difflib.SequenceMatcher(None, norm(r["title"]), norm(p["title"])).ratio() >= 0.7:
                        continue
                if (r_cves and r_cves & p["_cves"]) or similar(r["title"], p["title"], r["published"], p["published"]):
                    candidates.append((gap if gap is not None else 9999, p["cluster_id"], p.get("source")))
                    if len(candidates) >= 40:
                        break
        # No chaining: to join a story that already has 3+ articles, match at least 2 of them
        hits = defaultdict(int)
        for _, cl, _ in candidates:
            hits[cl] += 1
        candidates = [c for c in candidates if sizes.get(c[1], 0) < 3 or hits[c[1]] >= 2]
        # Closest match decides the group. Other groups are merged in only if their match is within 48h
        # and from an outlet we haven't already used (stops chains like CISA's weekly look-alike posts)
        candidates.sort()
        matched_clusters, used_sources = [], set()
        for gap, cl, src in candidates:
            if cl in matched_clusters:
                continue
            if matched_clusters and (gap > 48 or src in used_sources):
                continue
            matched_clusters.append(cl)
            used_sources.add(src)
        match = bool(matched_clusters)
        cid = min(matched_clusters) if matched_clusters else r["id"]
        # This article links two groups that are really one event: merge them
        others = [c for c in matched_clusters if c != cid]
        if others:
            with db.tx() as c:
                c.execute(f"UPDATE items SET cluster_id = ? WHERE cluster_id IN ({','.join('?' * len(others))})",
                          (cid, *others))
            for p in pool:
                if p["cluster_id"] in others:
                    p["cluster_id"] = cid
            for o in others:
                sizes[cid] += sizes.pop(o, 0)
        first = _earliest(r["published"], match and conn.execute(
            "SELECT MIN(COALESCE(first_reported, published)) FROM items WHERE cluster_id = ?", (cid,)).fetchone()[0])
        # Does this article put the story (back) on top of the feed?
        when = r["published"] or r["fetched"]
        feed_at, check = None, 0
        if not match:
            feed_at = when                                   # a brand-new story
        elif not _is_unconfirmed(r["title"]):
            if not _has_confirmed(conn, cid, r["id"]):
                feed_at = when                               # first confirmed report of the story
            else:
                check = 1                                    # already confirmed: only if it's a major update
        with db.tx() as c:
            c.execute("UPDATE items SET cluster_id = ?, first_reported = ?, feed_at = ?, bump_check = ? WHERE id = ?",
                      (cid, first, feed_at, check, r["id"]))
        if match:
            _set_cluster_first(cid, first)
            joined += 1
        joined_rec = {**r, "cluster_id": cid}
        pool.insert(0, joined_rec)
        add_to_index(joined_rec)
    if joined:
        log(f"threads   {joined} new article(s) joined existing stories")
    return joined


def outlet(r):
    """Who published it. Google News links all share one domain, so use the publisher's name there."""
    url = r.get("url") or ""
    if "news.google.com" in url:
        return (re.sub(r"^Agent team · ", "", r.get("source") or "") or "google news").lower()
    return domain(url)


def find_coverage(item, search_fns, log=lambda *_: None, loose=False):
    """Search for other outlets covering the same story; save them as the story's coverage list and
    update when the story was first reported. Returns the number of new outlets found."""
    names = sorted(entities(item["title"]), key=len, reverse=True)[:4]
    query = " ".join(cves(item["title"])[:1] + names)
    if len(names) + len(cves(item["title"])) < 2:
        query = " ".join(re.sub(r"[^\w\s-]", " ", item["title"]).split()[:9])  # not enough names: use the headline
    hits = []
    for fn in search_fns:
        try:
            hits += fn(query)
        except Exception as exc:
            log(f"coverage  search failed: {exc.__class__.__name__}")

    def same(h):
        # Outlets covering the same event within ~10 days of this article
        return similar(h["title"], item["title"], h.get("published"), item.get("published"))

    # identical headline = the same article reached another way (e.g. via Google News): not another outlet
    matched = [h for h in hits if h.get("title") and same(h) and norm(h["title"]) != norm(item["title"])]
    full = db.get_item(item["id"]) or item
    extra = full.get("extra") if isinstance(full.get("extra"), dict) else {}
    have = {outlet(c) for c in extra.get("coverage") or []} | {outlet(full)}
    added = []
    for h in sorted(matched, key=lambda x: x.get("published") or "9999"):
        o = outlet(h)
        if o and o not in have:
            have.add(o)
            added.append({"source": h.get("source") or o, "url": h["url"], "title": h.get("title"),
                          "published": h.get("published")})
    extra["coverage"] = (extra.get("coverage") or []) + added[:15]
    fields = {}
    # An [unconfirmed] story becomes confirmed once an established outlet reports it too
    from .agents import trusted_outlet
    backers = [c["source"] for c in extra["coverage"] if trusted_outlet(c.get("source")) or trusted_outlet(domain(c.get("url")))]
    if full.get("title", "").startswith("[unconfirmed] ") and backers:
        fields["title"] = full["title"].removeprefix("[unconfirmed] ")
        cid = full.get("cluster_id")
        if not cid or not _has_confirmed(db.connect(), cid, full["id"]):
            fields["feed_at"] = db.now_iso()   # just became confirmed: back to the top, once
        extra["verdict"] = "confirmed"
        extra["agent_notes"] = (extra.get("agent_notes") or "") + f" Later confirmed by {', '.join(backers[:3])}."
    db.update_item(item["id"], history_checked=1, extra=extra,
                   outside_outlets=len({outlet(c) for c in extra["coverage"]}), **fields)
    first = _earliest(full.get("first_reported") or full.get("published"), *[h.get("published") for h in matched])
    if first and first != (full.get("first_reported") or full.get("published")):
        _set_cluster_first(full.get("cluster_id") or full["id"], first)
        if not full.get("cluster_id"):
            db.update_item(full["id"], first_reported=first)
    return len(added)


def history_check(log, search_fn, max_items=6):
    """Automatic look-back for important stories, to find other outlets and when the event first broke."""
    rows = db.connect().execute(
        "SELECT * FROM items WHERE history_checked = 0 AND relevance >= 6 AND kind = 'news' "
        "ORDER BY id DESC LIMIT ?", (max_items,)).fetchall()
    for r in rows:
        n = find_coverage(db.row_to_dict(r), [search_fn], log)
        if n:
            log(f"coverage  '{r['title'][:60]}': {n} other outlet(s) found")
    return len(rows)


def repair_v2(log=lambda *_: None):
    """Re-check every story thread and coverage list with the stricter matching (runs once)."""
    conn = db.connect()
    if conn.execute("SELECT 1 FROM kv WHERE key = 'stories_v2'").fetchone():
        return
    rows = [db.row_to_dict(r) for r in conn.execute("SELECT * FROM items").fetchall()]
    removed = 0
    for it in rows:
        extra = it.get("extra") if isinstance(it.get("extra"), dict) else None
        if extra and extra.get("coverage"):
            keep = [c for c in extra["coverage"] if similar(c.get("title") or "", it["title"], c.get("published"), it.get("published"))]
            removed += len(extra["coverage"]) - len(keep)
            extra["coverage"] = keep
            db.update_item(it["id"], extra=extra, outside_outlets=len(keep))
    with db.tx() as c:
        c.execute("UPDATE items SET cluster_id = NULL, first_reported = NULL")
        c.execute("INSERT OR REPLACE INTO kv (key, value) VALUES ('stories_v2', ?)", (db.now_iso(),))
    log(f"threads   upgraded: removed {removed} wrongly-matched coverage links; re-grouping all stories")
    cluster(log, days=60)
    # coverage dates may still say an event started earlier
    for it in rows:
        full = db.get_item(it["id"])
        ex = full.get("extra") if isinstance(full.get("extra"), dict) else {}
        first = _earliest(full.get("first_reported") or full.get("published"),
                          *[c.get("published") for c in ex.get("coverage") or []])
        if first and first != (full.get("first_reported") or full.get("published")):
            _set_cluster_first(full.get("cluster_id") or full["id"], first)


def regroup_v4(log=lambda *_: None):
    """Once: rebuild every story group with the newest rules (group merging, same-outlet rule)."""
    conn = db.connect()
    if conn.execute("SELECT 1 FROM kv WHERE key = 'stories_v4'").fetchone():
        return
    with db.tx() as c:
        c.execute("UPDATE items SET cluster_id = NULL, first_reported = NULL")
        c.execute("INSERT OR REPLACE INTO kv (key, value) VALUES ('stories_v4', ?)", (db.now_iso(),))
    cluster(log, days=60)
    for r in conn.execute("SELECT id, cluster_id, published, extra FROM items").fetchall():
        it = db.row_to_dict(r)
        ex = it.get("extra") if isinstance(it.get("extra"), dict) else {}
        first = _earliest(it.get("published"), *[c.get("published") for c in ex.get("coverage") or []])
        if first:
            _set_cluster_first(it["cluster_id"] or it["id"], first)
    log("threads   regrouped all stories with the latest matching rules")


def recheck_social_v3(log=lambda *_: None):
    """Once: social/video stories the AI confirmed on its own go back to [unconfirmed]."""
    conn = db.connect()
    if conn.execute("SELECT 1 FROM kv WHERE key = 'social_v3'").fetchone():
        return
    from .agents import _is_social_outlet, trusted_outlet
    changed = 0
    for r in conn.execute("SELECT * FROM items WHERE source LIKE 'Agent team%' AND title NOT LIKE '[unconfirmed]%'").fetchall():
        it = db.row_to_dict(r)
        ex = it.get("extra") if isinstance(it.get("extra"), dict) else {}
        if not _is_social_outlet(domain(it.get("url"))) or ex.get("official"):
            continue
        backers = [o for o in (ex.get("outlets") or []) if trusted_outlet(o)] + \
                  [c for c in (ex.get("coverage") or []) if trusted_outlet(c.get("source")) or trusted_outlet(domain(c.get("url")))]
        if not backers:
            ex["verdict"] = "unconfirmed"
            db.update_item(it["id"], title="[unconfirmed] " + it["title"], extra=ex)
            changed += 1
    with db.tx() as c:
        c.execute("INSERT OR REPLACE INTO kv (key, value) VALUES ('social_v3', ?)", (db.now_iso(),))
    log(f"checker   re-checked social/video stories: {changed} marked [unconfirmed]")


def feed_order_v5(log=lambda *_: None):
    """Once: apply the feed rules to stories already in the database, so old stories that kept
    jumping back to the top settle where they belong."""
    if db.connect().execute("SELECT value FROM kv WHERE key = 'feed_v5'").fetchone():
        return
    conn = db.connect()
    rows = [dict(r) for r in conn.execute(
        "SELECT id, cluster_id, title, content, published, fetched FROM items "
        "ORDER BY cluster_id, COALESCE(published, fetched), id").fetchall()]
    updates, thread_rows, last_cid = [], [], object()
    confirmed = False
    for r in rows:
        cid = r["cluster_id"]
        if cid is None:
            updates.append((r["published"] or r["fetched"], None, r["id"]))
            continue
        if cid != last_cid:
            last_cid, thread_rows, confirmed = cid, [], False
        when, note = r["published"] or r["fetched"], None
        if not thread_rows:
            feed_at = when
            confirmed = not _is_unconfirmed(r["title"])
        elif _is_unconfirmed(r["title"]):
            feed_at = None
        elif not confirmed:
            feed_at, confirmed = when, True
        else:
            note = is_major_update(r, thread_rows)
            feed_at = when if note else None
        updates.append((feed_at, note, r["id"]))
        thread_rows.append(r)
    with db.tx() as c:
        c.executemany("UPDATE items SET feed_at = ?, update_note = ?, bump_check = 0 WHERE id = ?", updates)
        c.execute("INSERT OR REPLACE INTO kv (key, value) VALUES ('feed_v5', '1')")
    log(f"feed      re-sorted {len(updates)} articles: old stories no longer jump back to the top")


def regroup_v6(log=lambda *_: None):
    """Once: rebuild the last 60 days of story groups with the stricter rules (stops unrelated stories
    that share a name, like Huang's testimony and Nemotron 4, being lumped together)."""
    conn = db.connect()
    if conn.execute("SELECT 1 FROM kv WHERE key = 'stories_v6'").fetchone():
        return
    since = (datetime.now(timezone.utc) - timedelta(days=60)).isoformat()
    with db.tx() as c:
        c.execute("UPDATE items SET cluster_id = NULL, first_reported = NULL, feed_at = NULL, update_note = NULL, "
                  "update_diff = NULL, bump_check = 0 WHERE COALESCE(published, fetched) >= ?", (since,))
    cluster(log, days=60)
    with db.tx() as c:   # the new groups are history: no update checks for every old article
        c.execute("UPDATE items SET bump_check = 0 WHERE bump_check != 0")
        c.execute("DELETE FROM kv WHERE key = 'feed_v5'")
        c.execute("INSERT OR REPLACE INTO kv (key, value) VALUES ('stories_v6', ?)", (db.now_iso(),))
    feed_order_v5(log)
    log("threads   re-grouped the last 60 days with stricter rules (shared names alone no longer merge stories)")


def regroup_v7(log=lambda *_: None):
    """Once: regroup the last 14 days so reports of one breach that share only a figure ("18,000")
    become one story instead of three cards."""
    conn = db.connect()
    if conn.execute("SELECT 1 FROM kv WHERE key = 'stories_v7'").fetchone():
        return
    since = (datetime.now(timezone.utc) - timedelta(days=14)).isoformat()
    with db.tx() as c:
        c.execute("UPDATE items SET cluster_id = NULL, first_reported = NULL, feed_at = NULL, update_note = NULL, "
                  "update_diff = NULL, bump_check = 0 WHERE COALESCE(published, fetched) >= ?", (since,))
        # Marked done right away: if Radar stops halfway (the phone's smart stop), the normal grouping
        # finishes the rest next time instead of starting the whole regroup over again.
        c.execute("INSERT OR REPLACE INTO kv (key, value) VALUES ('stories_v7', ?)", (db.now_iso(),))
        c.execute("DELETE FROM kv WHERE key = 'feed_v5'")
    cluster(log, days=14)
    with db.tx() as c:
        c.execute("UPDATE items SET bump_check = 0 WHERE bump_check != 0")
    feed_order_v5(log)
    log("threads   re-grouped the last 14 days (reports of one breach that share a figure are now one story)")


def is_followup(item):
    pub, first = _parse(item.get("published")), _parse(item.get("first_reported"))
    return bool(pub and first and (pub - first) > timedelta(hours=FOLLOWUP_HOURS))


def thread(item, limit=12):
    """All articles in the same story, oldest first."""
    if not item.get("cluster_id"):
        return []
    rows = db.connect().execute(
        "SELECT id, title, source, url, published, dup_checked FROM items WHERE cluster_id = ? AND id != ? "
        "ORDER BY published LIMIT ?", (item["cluster_id"], item["id"], limit)).fetchall()
    return [dict(r) for r in rows]


def sources(item, limit=20):
    """Every place you can read this story: Radar's own articles in the thread plus outside coverage
    found by the agents and the look-back search. Oldest first, one entry per outlet."""
    rows = [dict(item)]
    if item.get("cluster_id"):
        rows = [db.row_to_dict(r) for r in db.connect().execute(
            "SELECT * FROM items WHERE cluster_id = ? ORDER BY published", (item["cluster_id"],)).fetchall()]
    out, seen = [], set()

    def add(source, url, title, published, radar_id=None):
        src = re.sub(r"^Agent team · ", "", source or "") or domain(url)
        key = outlet({"url": url, "source": src})
        if not url or key in seen:
            return
        seen.add(key)
        out.append({"source": src, "url": url, "title": title, "published": published, "radar_id": radar_id})

    for r in rows:
        add(r["source"], r.get("url"), r["title"], r.get("published"), r["id"])
    for r in rows:
        ex = r.get("extra") if isinstance(r.get("extra"), dict) else {}
        for c in ex.get("coverage") or []:
            add(c.get("source"), c.get("url"), c.get("title"), c.get("published"))
    out.sort(key=lambda x: x.get("published") or "9999")
    return out[:limit]


# --- Scoring priority: which waiting articles the AI should score first ----------------------------
# A quick guess made BEFORE the AI reads anything (no AI, no cost). It only changes the ORDER articles
# are scored in when there's a backlog; the AI still decides every score. Also used to rank stories
# that aren't scored yet in a recap, instead of always putting them last.
ALARM_WORDS = re.compile(
    r"\b(zero[- ]?day|0[- ]?day|actively exploited|exploited in the wild|under (active )?attack|"
    r"cvss (score of )?(9(\.\d)?|10(\.0)?)|critical|emergency|out[- ]of[- ]band|ransomware|breach(ed)?|"
    r"data leak|leaked|supply[- ]chain|backdoor(ed)?|wormable|remote code execution|\brce\b|"
    r"mass exploitation|hijack(ed)?|compromised)\b", re.I)
AUTHORITY_SOURCES = re.compile(
    r"cisa|ncsc|cyber security centre|centre for cyber security|cert/cc|ic3|\bfbi\b|\bnsa\b|nist|"
    r"enisa|europol|\bbsi\b|github advisor", re.I)


def scoring_priority(item, outlets=1):
    """Higher = score sooner. Roughly -2 (old follow-up) to +7 (exploited zero-day from CISA)."""
    p = 0
    text = f"{item.get('title') or ''} {(item.get('content') or '')[:300]}"
    if ALARM_WORDS.search(text):
        p += 3
    if item.get("kind") == "advisory" or AUTHORITY_SOURCES.search(item.get("source") or "") \
            or (item.get("extra") or {}).get("agency_watch"):
        p += 2
    p += min(2, max(0, outlets - 1))   # already covered by several outlets
    if is_followup(item):
        p -= 2                          # newer coverage of an older event: least urgent
    return p


def by_scoring_priority(items):
    """Most urgent first; among equals, newest first (the old order)."""
    cids = {i["cluster_id"] for i in items if i.get("cluster_id")}
    outlets = {}
    if cids:
        outlets = dict(db.connect().execute(
            f"SELECT cluster_id, COUNT(DISTINCT source) FROM items WHERE cluster_id IN "
            f"({','.join('?' * len(cids))}) GROUP BY cluster_id", list(cids)).fetchall())
    return sorted(items, key=lambda i: (-scoring_priority(i, outlets.get(i.get("cluster_id"), 1)),
                                        _neg_time(i.get("published"))))


def _neg_time(iso):
    t = _parse(iso)
    return -t.timestamp() if t else 0


def estimated_severity(item, outlets=1):
    """A stand-in for a story the AI hasn't scored yet (recap ranking only; never shown as a score)."""
    return max(1, min(8, 4 + scoring_priority(item, outlets)))

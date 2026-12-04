"""Agency watch: government cyber agencies that publish no usable feed (NSA, ENISA, the AI security
institutes...). Every hour Radar searches Google News for each one and keeps only results that
  1. name the agency (so a general news story doesn't sneak in), and
  2. are about cybersecurity or AI security (scope words in config.AGENCY_SCOPE_WORDS).
No AI is used to collect them; they're scored like any other article afterwards.
"""
import re

from . import config, health, search
from .feeds import guess_category


def _mentions(text, words):
    """Whole-word match, so 'nsa' doesn't match 'unsafe' and 'bsi' doesn't match 'website'."""
    return any(re.search(rf"(?<![a-z0-9]){re.escape(w)}(?![a-z0-9])", text) for w in words)


def in_scope(title, snippet, agency_words):
    text = f"{title} {snippet}".lower()
    return _mentions(text, agency_words) and _mentions(text, config.AGENCY_SCOPE_WORDS)


def fetch(log):
    items = []
    for label, query, words in config.AGENCY_WATCH:
        try:
            found = search.google_news(query, window="2d")
        except Exception as exc:   # one failed search never stops the others
            log(f"agency    FAIL {label}: {exc.__class__.__name__}: {str(exc)[:100]}")
            health.source_fail(f"agency:{label}", f"{exc.__class__.__name__}: {str(exc)[:150]}")
            continue
        health.source_ok(f"agency:{label}")
        kept = 0
        for r in found:
            if not r.get("url") or not in_scope(r.get("title", ""), r.get("snippet", ""), words):
                continue
            kept += 1
            items.append({
                "uid": r["url"].split("#")[0],
                "kind": "news",
                "source": (r.get("source") or "Google News")[:60],
                "title": r["title"][:400],
                "url": r["url"],
                "content": r.get("snippet") or "",
                "published": r.get("published"),
                "category": guess_category(r["title"], r.get("snippet") or "", "security"),
                "extra": {"agency_watch": label},
            })
        log(f"agency    {label}: {kept} in scope of {len(found)} result(s)")
    return items

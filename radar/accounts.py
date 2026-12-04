"""Trusted social accounts: official agencies, vendors, AI labs and well-known researchers.

A post from a trusted account is treated like an established news outlet: it is confirmed straight away
and labelled "official account". Posts from everyone else stay [unconfirmed] until an established outlet,
a Radar feed (CISA, GitHub advisories...) or 3+ outlets back them up.

Why match on the account in the URL, not the display name: anyone can name themselves "CISA" or buy a
checkmark, but they can't post from x.com/CISAgov. The handle in the post's URL is the real account.

Entries look like  platform:handle  e.g.  x:CISAgov, linkedin:microsoft, youtube:@SomeChannel
Platforms: x, instagram, threads, linkedin, bluesky, tiktok, mastodon, youtube.
Add your own in .env:  EXTRA_TRUSTED_ACCOUNTS=x:somehandle,youtube:@SomeChannel
"""
import re
from urllib.parse import unquote, urlparse

from . import config

PLATFORM_HOSTS = {
    "x.com": "x", "twitter.com": "x", "instagram.com": "instagram", "threads.net": "threads",
    "threads.com": "threads", "linkedin.com": "linkedin", "bsky.app": "bluesky", "tiktok.com": "tiktok",
    "youtube.com": "youtube",
}
NOT_HANDLES = {"i", "search", "hashtag", "explore", "home", "intent", "share", "p", "reel", "reels", "tv",
               "stories", "watch", "results", "feed", "pulse", "in", "posts", "company", "profile", "tag"}


def _host(url):
    return urlparse(url or "").netloc.lower().removeprefix("www.").removeprefix("m.").removeprefix("mobile.")


def account_of(url, title="", source=""):
    """('x', 'cisagov') from a post URL, or None. Lower-cased handle without '@'."""
    if not url:
        return None
    host = _host(url)
    parts = [unquote(p) for p in urlparse(url).path.split("/") if p]
    platform = next((v for k, v in PLATFORM_HOSTS.items() if host == k or host.endswith("." + k)), None)

    if platform == "x" and parts and parts[0].lower() not in NOT_HANDLES:
        return "x", parts[0].lower()
    if platform in ("threads", "tiktok") and parts and parts[0].startswith("@"):
        return platform, parts[0][1:].lower()
    if platform == "bluesky" and len(parts) >= 2 and parts[0] == "profile":
        return "bluesky", parts[1].lower()
    if platform == "linkedin" and len(parts) >= 2:
        if parts[0] in ("company", "in", "school", "showcase"):
            return "linkedin", parts[1].lower()
        if parts[0] == "posts":  # /posts/<handle>_<slug>-activity-...
            return "linkedin", parts[1].split("_")[0].lower()
    if platform == "instagram":
        if parts and parts[0].lower() not in NOT_HANDLES:
            return "instagram", parts[0].lower()
        m = re.search(r"\(@([A-Za-z0-9_.]{1,30})\)|^@?([A-Za-z0-9_.]{1,30}) on Instagram", title or "")
        if m:
            return "instagram", (m.group(1) or m.group(2)).lower()
    if platform == "youtube":
        if parts and parts[0].startswith("@"):
            return "youtube", parts[0].lower()
        if (source or "").startswith("YouTube · "):  # search results: we know the channel name
            return "youtube", source.split("·", 1)[1].strip().lower()
    # Mastodon / fediverse: https://host/@user/123  ->  user@host
    if parts and parts[0].startswith("@") and len(parts[0]) > 1:
        user = parts[0][1:]
        return "mastodon", (user if "@" in user else f"{user}@{host}").lower()
    return None


def _normalise(entry):
    platform, _, handle = entry.strip().partition(":")
    platform, handle = platform.lower().strip(), handle.strip().lower()
    if platform == "twitter":
        platform = "x"
    if platform in ("x", "instagram", "threads", "tiktok", "bluesky", "linkedin"):
        handle = handle.lstrip("@")
    if platform == "mastodon":
        handle = handle.lstrip("@")
    return platform, handle


def trusted_set():
    return {_normalise(e) for e in config.TRUSTED_ACCOUNTS + config.EXTRA_TRUSTED_ACCOUNTS if ":" in e}


def is_trusted(url, title="", source=""):
    acct = account_of(url, title, source)
    if not acct:
        return None
    platform, handle = acct
    trusted = trusted_set()
    if (platform, handle) in trusted:
        return acct
    if platform == "youtube":  # match @handle or channel name
        names = {h.lstrip("@") for p, h in trusted if p == "youtube"}
        if handle.lstrip("@") in names:
            return acct
    return None


def _original_case(platform, handle):
    for e in config.TRUSTED_ACCOUNTS + config.EXTRA_TRUSTED_ACCOUNTS:
        p, _, h = e.strip().partition(":")
        if _normalise(e) == (platform, handle) or (platform == "youtube" and h.strip().lstrip("@").lower() == handle.lstrip("@")):
            return h.strip().lstrip("@") if platform != "youtube" else h.strip()
    return handle


def label(acct):
    platform, handle = acct
    handle = _original_case(platform, handle)
    names = {"x": "X", "instagram": "Instagram", "threads": "Threads", "linkedin": "LinkedIn",
             "bluesky": "Bluesky", "tiktok": "TikTok", "mastodon": "Mastodon", "youtube": "YouTube"}
    shown = handle if platform in ("youtube", "linkedin") or "@" in handle else f"@{handle}"
    return f"{names.get(platform, platform)} {shown}"

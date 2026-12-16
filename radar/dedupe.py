"""AI duplicate check: catches reports of one event that the headline rules didn't group.

Grouping (stories.cluster) compares headlines: shared names, similar wording, a shared figure. Reports
written very differently slip through ("IRCC access card system hacked" vs "Immigration department says
data of 18,000 people hit by cyberattack") and show as separate cards. After a new article is scored,
this asks the AI whether it reports the same event as one of the few recent stories it plausibly could
be, and if so moves it into that story.

Careful by design: only articles that started a story of their own are checked, only against stories
that share specific words with them, and the AI is told to answer "same" only for clearly the same
incident. A wrong merge can be undone with "Not the same story" on the article's page.
"""
import re
from datetime import datetime, timedelta, timezone

from . import config, db, llm, stories

# dup_checked: 0 = not checked yet, 1 = checked: its own story, 2 = merged by the AI, 3 = split by you
CHECKED, MERGED, SPLIT = 1, 2, 3
LOOKBACK_DAYS = 5
MAX_PER_ROUND = 12
MAX_CANDIDATES = 4
BATCH = 4

SYSTEM = """You check a news app for duplicate stories. For each NEW article you get a few EXISTING stories.
Decide whether the new article reports the SAME specific event as one of them.

SAME event: the same incident, breach, attack, vulnerability, product launch or announcement, involving
the same victim/company/product. Follow-ups about that same incident count as the same event (new
numbers, official confirmation, the company's response, arrests for it).
NOT the same: a different victim or company, a different vulnerability (different CVE or product), a
different incident by the same group, a different announcement by the same company, a general trend
piece or opinion that only mentions the event.

Different wording, a different outlet or an acronym (e.g. "IRCC" for Canada's immigration department)
does not make it different. If you are not sure, answer null: a duplicate card is better than hiding a
separate story.

Return JSON: {"items": [{"i": <new article number>, "same_as": <existing story letter or null>}]}"""

_WORD = re.compile(r"[a-z][a-z0-9-]{3,}")


def _words(it):
    """Specific words from the headline, the AI summary and the start of the article."""
    text = " ".join(str(it.get(k) or "") for k in ("title", "summary")) + " " + str(it.get("content") or "")[:400]
    words = {w[:7] for w in _WORD.findall(text.lower())
             if w not in stories.STOP and w not in stories._BREACH_GENERIC}
    return words - {w[:7] for w in stories._BREACH_GENERIC}


def _recent_story_cards(item, conn):
    """The card (newest article) of each other story from the last few days."""
    since = (datetime.now(timezone.utc) - timedelta(days=LOOKBACK_DAYS)).isoformat()
    rows = conn.execute(
        "SELECT * FROM items WHERE kind = 'news' AND cluster_id IS NOT NULL AND cluster_id != ? "
        "AND COALESCE(published, fetched) >= ? ORDER BY COALESCE(published, fetched) DESC LIMIT 600",
        (item["cluster_id"], since)).fetchall()
    cards = {}
    for r in rows:
        d = db.row_to_dict(r)
        cards.setdefault(d["cluster_id"], d)
    return list(cards.values())


def candidates(item, conn=None):
    """Up to MAX_CANDIDATES recent stories this article could plausibly be a repeat of."""
    conn = conn or db.connect()
    mine = _words(item)
    my_figs = stories.figures(item.get("title") or "")
    scored = []
    for card in _recent_story_cards(item, conn):
        shared = len(mine & _words(card))
        if my_figs & stories.figures(card.get("title") or ""):
            shared += 2
        if shared >= 2:
            scored.append((shared, card))
    scored.sort(key=lambda s: -s[0])
    return [c for _, c in scored[:MAX_CANDIDATES]]


def _block(label, it):
    summary = (it.get("summary") or it.get("content") or "")[:300]
    return f"[{label}] {it.get('title')} ({it.get('source')}, {str(it.get('published') or '')[:10]})\n{summary}"


def _ask(batch, log):
    """batch: [(item, [cands])]. Returns {item index: candidate index or None}."""
    parts = []
    for i, (it, cands) in enumerate(batch):
        lines = [f"NEW article {i}:", _block(str(i), it), "EXISTING stories:"]
        lines += [_block(chr(65 + j), c) for j, c in enumerate(cands)]
        parts.append("\n".join(lines))
    from .council import _score_chain
    _, data = llm.chat_any(_score_chain(), SYSTEM, "\n\n".join(parts), priority="high", log=log, max_tokens=500)
    out = {}
    for r in llm.as_dict(data, "items").get("items") or []:
        if not isinstance(r, dict):
            continue
        try:
            i = int(r.get("i"))
        except (TypeError, ValueError):
            continue
        if not 0 <= i < len(batch):
            continue
        same = r.get("same_as")
        if isinstance(same, str) and len(same.strip()) == 1 and same.strip().upper().isalpha():
            j = ord(same.strip().upper()) - 65
            out[i] = j if 0 <= j < len(batch[i][1]) else None
        else:
            out[i] = None
    return out


def merge(item, target):
    """Move an article into another story (it was a repeat of that story)."""
    conn = db.connect()
    cid = target["cluster_id"]
    theirs = conn.execute("SELECT MIN(COALESCE(first_reported, published)) FROM items WHERE cluster_id = ?",
                          (cid,)).fetchone()[0]
    dates = [d for d in (theirs, item.get("first_reported"), item.get("published")) if d]
    first = min(dates) if dates else None
    # It keeps the story on top only if it's the story's first confirmed report (same rule as grouping)
    feed_at = None
    if not stories._is_unconfirmed(item.get("title") or "") and not stories._has_confirmed(conn, cid, item["id"]):
        feed_at = item.get("published") or item.get("fetched")
    with db.tx() as c:
        c.execute("UPDATE items SET cluster_id = ?, first_reported = ?, feed_at = ?, bump_check = 0, "
                  "dup_checked = ? WHERE id = ?", (cid, first, feed_at, MERGED, item["id"]))
        c.execute("UPDATE items SET first_reported = ? WHERE cluster_id = ?", (first, cid))


def split(item_id):
    """'Not the same story': give the article back its own story, and never merge it automatically again."""
    it = db.get_item(item_id)
    if not it:
        return False
    when = it.get("published") or it.get("fetched")
    with db.tx() as c:
        # Negative ids can't collide with grouping, which numbers stories after their first article's id
        c.execute("UPDATE items SET cluster_id = ?, first_reported = ?, feed_at = ?, bump_check = 0, "
                  "update_note = NULL, update_diff = NULL, dup_checked = ? WHERE id = ?",
                  (-it["id"], when, when, SPLIT, it["id"]))
    return True


def check(log=lambda *_: None, limit=MAX_PER_ROUND):
    """Check newly scored articles that started a story of their own. Returns how many were merged."""
    if not config.DEDUPE_ENABLED:
        return 0
    conn = db.connect()
    since = (datetime.now(timezone.utc) - timedelta(days=3)).isoformat()
    rows = conn.execute(
        "SELECT * FROM items i WHERE dup_checked = 0 AND analysed >= 1 AND kind = 'news' "
        "AND cluster_id IS NOT NULL AND fetched >= ? "
        "AND (SELECT COUNT(*) FROM items j WHERE j.cluster_id = i.cluster_id) = 1 "
        "ORDER BY fetched DESC LIMIT ?", (since, limit)).fetchall()
    todo, nothing_to_compare = [], []
    for r in rows:
        it = db.row_to_dict(r)
        cands = candidates(it, conn)
        (todo.append((it, cands)) if cands else nothing_to_compare.append(it["id"]))
    if nothing_to_compare:
        with db.tx() as c:
            c.executemany("UPDATE items SET dup_checked = ? WHERE id = ?", [(CHECKED, i) for i in nothing_to_compare])
    merged = 0
    for start in range(0, len(todo), BATCH):
        batch = todo[start:start + BATCH]
        try:
            answers = _ask(batch, log)
        except llm.LLMError as exc:
            log(f"dupes     AI unavailable, trying again later: {str(exc)[:80]}")
            return merged          # leave them unchecked: next round tries again
        for i, (it, cands) in enumerate(batch):
            j = answers.get(i)
            if j is not None:
                merge(it, cands[j])
                merged += 1
                log(f"dupes     merged \"{it['title'][:60]}\" into \"{cands[j]['title'][:60]}\"")
            else:
                db.update_item(it["id"], dup_checked=CHECKED)
    if todo:
        log(f"dupes     checked {len(todo)} new story card(s) for repeats: {merged} merged")
    return merged

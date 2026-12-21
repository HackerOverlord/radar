"""SQLite storage. WAL mode lets the web process read while the worker writes."""
import json
import re
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import config

_local = threading.local()

SCHEMA = """
CREATE TABLE IF NOT EXISTS items (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    uid           TEXT UNIQUE NOT NULL,          -- url or advisory id (dedupe key)
    kind          TEXT NOT NULL,                 -- news | advisory | kev
    source        TEXT NOT NULL,
    title         TEXT NOT NULL,
    url           TEXT,
    content       TEXT,                          -- raw summary text from the source
    published     TEXT,                          -- ISO8601 UTC
    fetched       TEXT NOT NULL,
    category      TEXT,                          -- ai-security | ai | vuln | breach | ...
    relevance     INTEGER,                       -- 0-10 from triage
    severity      INTEGER,                       -- 0-10 consensus
    summary       TEXT,                          -- consensus summary
    tags          TEXT,                          -- json list
    disagreement  INTEGER DEFAULT 0,             -- 1 if models disagreed strongly
    analysed      INTEGER DEFAULT 0,             -- 0 new, 1 triaged, 2 council done
    alerted       INTEGER DEFAULT 0,
    starred       INTEGER DEFAULT 0,
    read          INTEGER DEFAULT 0,
    extra         TEXT                           -- json (advisory details etc.)
);
CREATE INDEX IF NOT EXISTS idx_items_pub ON items(published DESC);
CREATE INDEX IF NOT EXISTS idx_items_cat ON items(category);

CREATE TABLE IF NOT EXISTS opinions (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    item_id   INTEGER NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    model     TEXT NOT NULL,
    severity  INTEGER,
    summary   TEXT,
    why       TEXT,
    tags      TEXT,
    created   TEXT NOT NULL,
    UNIQUE(item_id, model)
);

CREATE TABLE IF NOT EXISTS briefings (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    created  TEXT NOT NULL,
    model    TEXT,
    body     TEXT NOT NULL,
    item_ids TEXT
);

CREATE TABLE IF NOT EXISTS kv (
    key   TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS source_status (
    name       TEXT PRIMARY KEY,
    last_ok    TEXT,
    last_fail  TEXT,
    last_error TEXT,
    fails_in_row INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS errors (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    at      TEXT NOT NULL,
    message TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS history (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    item_id    INTEGER,            -- may point to a story that has since been removed
    viewed_at  TEXT NOT NULL,
    title      TEXT NOT NULL,
    source     TEXT,
    url        TEXT,
    category   TEXT,
    hint       TEXT,               -- Radar's own one-line summary, to recognise the story later (not a copy)
    keywords   TEXT,               -- json list of names/CVEs to search with
    source_gone INTEGER DEFAULT 0  -- the original article was taken down
);
CREATE INDEX IF NOT EXISTS idx_history_item ON history(item_id);

CREATE TABLE IF NOT EXISTS recaps (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created TEXT NOT NULL,
    kind TEXT NOT NULL,           -- 'recap' (a full recap) or 'story' (one story)
    label TEXT,
    window TEXT,
    stories INTEGER,
    deck TEXT NOT NULL            -- the whole recap as played, so a replay is identical (no AI needed)
);
CREATE TABLE IF NOT EXISTS runs (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    started   TEXT NOT NULL,
    finished  TEXT,
    new_items INTEGER DEFAULT 0,
    log       TEXT
);
"""


def now_iso():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def connect():
    conn = getattr(_local, "conn", None)
    if conn is None:
        Path(config.DB_PATH).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(config.DB_PATH, timeout=30, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=30000")
        _local.conn = conn
    return conn


def reset_connection():
    conn = getattr(_local, "conn", None)
    if conn is not None:
        conn.close()
        _local.conn = None


@contextmanager
def tx():
    conn = connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise


MIGRATIONS = {  # columns added after the first release; added automatically to existing databases
    "cluster_id": "INTEGER",
    "first_reported": "TEXT",
    "history_checked": "INTEGER DEFAULT 0",
    "outside_outlets": "INTEGER DEFAULT 0",
    "scored_by": "TEXT",  # 'ai' or 'keywords' (keyword scores are re-checked by AI later)
    # Feed position: only some articles may put their story (back) on top of the feed:
    # the first article, the first CONFIRMED one, and later ones that add a major development.
    "feed_at": "TEXT",              # when this article put its story on top (NULL = it didn't)
    "bump_check": "INTEGER DEFAULT 0",  # 1 = waiting for the "is this a major development?" check
    "update_note": "TEXT",          # what the major development was, shown on the card
    "update_diff": "TEXT",          # JSON {"before": [...], "new": [...]}: earlier coverage vs this update
    "severity_why": "TEXT",         # one line: the facts behind the severity score
    "dup_checked": "INTEGER DEFAULT 0",
    "unstarred_at": "TEXT",         # when you unsaved it: the cleanup waits UNSAVE_GRACE_DAYS after this  # AI duplicate check: 0 not yet, 1 own story, 2 merged by AI, 3 split by you
}


def init():
    with tx() as c:
        c.executescript(SCHEMA)
        have = {r[1] for r in c.execute("PRAGMA table_info(items)").fetchall()}
        for col, decl in MIGRATIONS.items():
            if col not in have:
                c.execute(f"ALTER TABLE items ADD COLUMN {col} {decl}")
        c.execute("CREATE INDEX IF NOT EXISTS idx_items_cluster ON items(cluster_id)")
        # Stories a source dated in the future would sit above everything (and stop the live feed): use now
        soon = (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat()
        now = now_iso()
        for col in ("published", "first_reported", "feed_at"):
            c.execute(f"UPDATE items SET {col} = ? WHERE {col} > ?", (now, soon))
        from .webpush import SCHEMA as PUSH_SCHEMA
        c.executescript(PUSH_SCHEMA)
        hcols = {r[1] for r in c.execute("PRAGMA table_info(history)").fetchall()}
        for col, decl in (("keywords", "TEXT"), ("source_gone", "INTEGER DEFAULT 0")):
            if col not in hcols:
                c.execute(f"ALTER TABLE history ADD COLUMN {col} {decl}")


def row_to_dict(row):
    if row is None:
        return None
    d = dict(row)
    for key in ("tags", "extra", "item_ids", "update_diff"):
        if key in d and d[key]:
            try:
                d[key] = json.loads(d[key])
            except (TypeError, ValueError):
                pass
    if "tags" in d and not d["tags"]:
        d["tags"] = []
    return d


def insert_item(item):
    """Insert if new. Returns True when the row was actually inserted."""
    # Articles older than the retention window are deleted by prune() every hour, so storing them would
    # just re-add (and re-score) the same old posts from long feeds every few minutes.
    pub = item.get("published")
    if pub and pub > (datetime.now(timezone.utc) + timedelta(minutes=10)).isoformat():
        item = {**item, "published": now_iso()}   # a source dated it in the future: it would sit on top for hours
        pub = item["published"]
    if pub and not item.get("starred"):
        cutoff = (datetime.now(timezone.utc) - timedelta(days=config.RETENTION_DAYS)).isoformat()
        if pub < cutoff:
            return False
    with tx() as c:
        cur = c.execute(
            """INSERT OR IGNORE INTO items
               (uid, kind, source, title, url, content, published, fetched,
                category, severity, extra)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (
                item["uid"], item["kind"], item["source"], item["title"][:500],
                item.get("url"), (item.get("content") or "")[:6000],
                item.get("published") or now_iso(), now_iso(),
                item.get("category"), item.get("severity"),
                json.dumps(item.get("extra")) if item.get("extra") else None,
            ),
        )
        return cur.rowcount == 1


def items_needing(stage, limit=200):
    c = connect()
    rows = c.execute(
        "SELECT * FROM items WHERE analysed = ? ORDER BY published DESC LIMIT ?",
        (stage, limit),
    ).fetchall()
    return [row_to_dict(r) for r in rows]


def update_item(item_id, **fields):
    if not fields:
        return
    if "tags" in fields and not isinstance(fields["tags"], str):
        fields["tags"] = json.dumps(fields["tags"])
    for key in ("extra", "update_diff"):
        if key in fields and fields[key] is not None and not isinstance(fields[key], str):
            fields[key] = json.dumps(fields[key])
    cols = ", ".join(f"{k} = ?" for k in fields)
    with tx() as c:
        c.execute(f"UPDATE items SET {cols} WHERE id = ?", (*fields.values(), item_id))


def save_opinion(item_id, model, severity, summary, why, tags):
    with tx() as c:
        c.execute(
            """INSERT INTO opinions (item_id, model, severity, summary, why, tags, created)
               VALUES (?,?,?,?,?,?,?)
               ON CONFLICT(item_id, model) DO UPDATE SET
                 severity=excluded.severity, summary=excluded.summary,
                 why=excluded.why, tags=excluded.tags, created=excluded.created""",
            (item_id, model, severity, summary, why, json.dumps(tags or []), now_iso()),
        )


def opinions_for(item_id):
    rows = connect().execute(
        "SELECT * FROM opinions WHERE item_id = ? ORDER BY model", (item_id,)
    ).fetchall()
    return [row_to_dict(r) for r in rows]


def get_item(item_id):
    return row_to_dict(connect().execute("SELECT * FROM items WHERE id = ?", (item_id,)).fetchone())


# Safe, whitelisted filters for the feed view
CATEGORY_GROUPS = {
    "all": None,
    "ai": ("ai",),                       # AI developments: models, products, research, policy, business
    "ai-security": ("ai-security",),
    "security": ("vuln", "breach", "malware", "threat", "policy", "security", "kev"),
    "advisories": None,  # handled by kind
}


def surface(item_id):
    """Put a story on top of the feed with this article as its card. Used when you're alerted about an
    article: whatever you were notified about must be the first thing you see when you open Radar,
    even if it joined an older story that would otherwise keep its old card and place."""
    with tx() as c:
        c.execute("UPDATE items SET feed_at = ?, bump_check = 0 WHERE id = ?", (now_iso(), item_id))


def list_items(view="all", q=None, min_severity=0, starred=False, limit=60, offset=0):
    # One card per story thread. The card is the article that last put the story on top (its first
    # report, its first confirmed report, or a major update), so a story doesn't jump back up every
    # time another outlet repeats it. Its other articles are still listed as sources.
    # Speed: pick every thread's card in ONE pass (a window function) instead of a sub-query per
    # article, and count each thread's sources only for the cards actually on this page.
    sql = ["""WITH reps AS (
                SELECT id FROM (SELECT id, ROW_NUMBER() OVER (PARTITION BY cluster_id
                                    ORDER BY feed_at IS NULL, feed_at DESC, id DESC) AS rn
                                FROM items WHERE cluster_id IS NOT NULL AND (relevance IS NULL OR relevance >= 3
                                                                              OR COALESCE(severity, 0) >= 8))
                WHERE rn = 1)
              SELECT items.* FROM items WHERE (relevance IS NULL OR relevance >= 3 OR COALESCE(severity, 0) >= 8)
              AND (cluster_id IS NULL OR id IN (SELECT id FROM reps))"""]
    args = []
    if view == "advisories":
        sql.append("AND kind IN ('advisory','kev')")
    elif view == "kits":
        sql.append("AND kind = 'advisory'")  # GitHub advisories carry package + version data -> kit
    elif view in CATEGORY_GROUPS and CATEGORY_GROUPS[view]:
        cats = CATEGORY_GROUPS[view]
        sql.append(f"AND category IN ({','.join('?' * len(cats))})")
        args += list(cats)
    if q:
        from .find import clause
        cond, cargs = clause(q)
        if cond:
            sql.append("AND " + cond)
            args += cargs
    if min_severity:
        sql.append("AND COALESCE(severity, 0) >= ?")
        args.append(int(min_severity))
    if starred:
        sql.append("AND starred = 1")
    sql.append("ORDER BY COALESCE(feed_at, first_reported, published) DESC, id DESC LIMIT ? OFFSET ?")
    args += [int(limit), int(offset)]
    c = connect()
    out = [row_to_dict(r) for r in c.execute(" ".join(sql), args).fetchall()]
    cids = [i["cluster_id"] for i in out if i.get("cluster_id") is not None]
    threads = {}
    if cids:
        threads = {r[0]: (r[1], r[2]) for r in c.execute(
            f"SELECT cluster_id, COUNT(*), GROUP_CONCAT(source, '||') FROM items "
            f"WHERE cluster_id IN ({','.join('?' * len(cids))}) GROUP BY cluster_id", cids)}
    for i in out:
        i["thread_size"], i["thread_sources"] = threads.get(i.get("cluster_id"), (0, None))
    return out


def _keywords(item):
    """A few search terms that identify the story: names, CVE ids, tags."""
    from .stories import COMMON_CAPS, GENERIC, cves
    title = re.sub(r"^\[unconfirmed\] ", "", item["title"])
    out = [c.upper() for c in cves(f"{title} {item.get('summary') or ''}")][:2]
    # multi-word names stay together: "Jensen Huang", "Air Force", "GitHub Copilot"
    for m in re.finditer(r"\b[A-Z][\w.-]*(?:\s+[A-Z][\w.-]*){0,2}", title):
        words = [w for w in m.group(0).split() if w not in COMMON_CAPS and w.lower() not in GENERIC]
        phrase = " ".join(words)
        if len(phrase) > 2 and phrase.lower() not in {o.lower() for o in out}:
            out.append(phrase)
    tags = item.get("tags") if isinstance(item.get("tags"), list) else []
    out += [t for t in tags if t and t.lower() not in {o.lower() for o in out}]
    return out[:6]


def _hint(item):
    """One line about the story: Radar's AI summary if it has one, otherwise the first sentence of the
    outlet's own short description (the teaser from its feed), never the article itself."""
    text = item.get("summary") or ""
    if not text:
        desc = re.sub(r"\s+", " ", item.get("content") or "").strip()
        first = re.split(r"(?<=[.!?])\s+", desc, maxsplit=1)[0] if desc else ""
        text = first
    text = re.sub(r"\s+", " ", text).strip()
    return (text[:220].rsplit(" ", 1)[0] + "…") if len(text) > 220 else text


def record_view(item):
    """Remember that you opened a story. Keeps the newest 200; one entry per story (latest view wins).
    Stores only the headline, outlet, Radar's own one-line summary and keywords, never article text."""
    hint = _hint(item)
    ex = item.get("extra") if isinstance(item.get("extra"), dict) else {}
    with tx() as c:
        c.execute("DELETE FROM history WHERE item_id = ?", (item["id"],))
        c.execute("INSERT INTO history (item_id, viewed_at, title, source, url, category, hint, keywords, source_gone) "
                  "VALUES (?,?,?,?,?,?,?,?,?)",
                  (item["id"], now_iso(), item["title"][:300], (item.get("source") or "")[:80],
                   item.get("url"), item.get("category"), hint, json.dumps(_keywords(item)),
                   1 if ex.get("source_status") == "gone" else 0))
        c.execute("DELETE FROM history WHERE id NOT IN (SELECT id FROM history ORDER BY id DESC LIMIT 200)")


def list_history(q=None, limit=100):
    sql, args = "SELECT h.*, (SELECT 1 FROM items i WHERE i.id = h.item_id) AS still_here FROM history h", []
    if q:
        like = f"%{q.strip()[:100]}%"
        sql += " WHERE h.title LIKE ? OR h.hint LIKE ? OR h.source LIKE ?"
        args += [like, like, like]
    sql += " ORDER BY h.id DESC LIMIT ?"
    args.append(int(limit))
    out = []
    for r in connect().execute(sql, args).fetchall():
        d = dict(r)
        if not d.get("hint") and d.get("still_here"):
            it = get_item(d["item_id"])
            if it:
                d["hint"] = _hint(it)
                if d["hint"]:
                    with tx() as c:
                        c.execute("UPDATE history SET hint = ? WHERE id = ?", (d["hint"], d["id"]))
        try:
            d["keywords"] = json.loads(d.get("keywords") or "[]")
        except ValueError:
            d["keywords"] = []
        # Available = still in Radar AND the publisher hasn't taken it down
        d["available"] = bool(d["still_here"]) and not d.get("source_gone")
        out.append(d)
    return out


def clear_history():
    with tx() as c:
        c.execute("DELETE FROM history")


def latest_briefing():
    return row_to_dict(connect().execute(
        "SELECT * FROM briefings ORDER BY id DESC LIMIT 1").fetchone())


def save_briefing(model, body, item_ids):
    with tx() as c:
        c.execute("INSERT INTO briefings (created, model, body, item_ids) VALUES (?,?,?,?)",
                  (now_iso(), model, body, json.dumps(item_ids)))


def start_run():
    with tx() as c:
        return c.execute("INSERT INTO runs (started) VALUES (?)", (now_iso(),)).lastrowid


def finish_run(run_id, new_items, log_lines):
    with tx() as c:
        c.execute("UPDATE runs SET finished=?, new_items=?, log=? WHERE id=?",
                  (now_iso(), new_items, "\n".join(log_lines)[-20000:], run_id))


def last_run():
    """The most recent round that has FINISHED (a new one starts every 2 minutes, so the newest is
    usually still running and has no finish time yet)."""
    return row_to_dict(connect().execute(
        "SELECT * FROM runs WHERE finished IS NOT NULL ORDER BY id DESC LIMIT 1").fetchone())


def stats():
    c = connect()
    since = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    return {
        "total": c.execute("SELECT COUNT(*) FROM items").fetchone()[0],
        "last24": c.execute("SELECT COUNT(*) FROM items WHERE fetched >= ?", (since,)).fetchone()[0],
        "critical24": c.execute(
            "SELECT COUNT(*) FROM items WHERE fetched >= ? AND severity >= 8", (since,)).fetchone()[0],
        "advisories": c.execute(
            "SELECT COUNT(*) FROM items WHERE kind IN ('advisory','kev')").fetchone()[0],
    }


def prune():
    cutoff = (datetime.now(timezone.utc) - timedelta(days=config.RETENTION_DAYS)).isoformat()
    with tx() as c:
        # Saved stories are kept forever; an unsaved one gets UNSAVE_GRACE_DAYS more before it can go
        grace = (datetime.now(timezone.utc) - timedelta(days=config.UNSAVE_GRACE_DAYS)).isoformat()
        c.execute("DELETE FROM items WHERE published < ? AND starred = 0 AND (unstarred_at IS NULL OR unstarred_at < ?)",
                  (cutoff, grace))
        c.execute("DELETE FROM briefings WHERE id NOT IN (SELECT id FROM briefings ORDER BY id DESC LIMIT 200)")
        c.execute("DELETE FROM runs WHERE id NOT IN (SELECT id FROM runs ORDER BY id DESC LIMIT 200)")

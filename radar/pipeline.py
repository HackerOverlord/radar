"""Refresh cycles: fetch -> store -> triage -> council -> briefing -> alerts.

Three schedules feed the same pipeline:
  fast      RSS feeds, every FAST_POLL_MINUTES (free)
  hourly    GitHub AI-package advisories + CISA KEV, every REFRESH_MINUTES
  agents    Radar's own agent team searches the internet; ticks every AGENT_TICK_MINUTES and runs
            whenever the daily AI budget (paced until midnight) allows

Fetching runs in parallel (a slow agent sweep never blocks the 2-minute feed poll);
only the analysis step is serialised by a lock.
"""
import os
import threading
from datetime import datetime, timezone

from . import advisories, agencies, agents, budget, council, db, feeds, health, notify, search, stories, dedupe

_analysis_lock = threading.Lock()
ALL_PARTS = ("feeds", "advisories", "kev", "agencies", "agents")
_running = 0                     # how many rounds are running right now
_running_lock = threading.Lock()


def busy():
    """True while a round is running or articles are still waiting for their AI score.
    Phone mode uses this to stop only once the catch-up is finished."""
    with _running_lock:
        if _running:
            return True
    return bool(db.items_needing(0, limit=1))


def run_cycle(parts=ALL_PARTS, include_sources=True, force=False):
    global _running
    with _running_lock:
        _running += 1
    try:
        return _run_cycle(parts, include_sources, force)
    finally:
        with _running_lock:
            _running -= 1


def _run_cycle(parts=ALL_PARTS, include_sources=True, force=False):
    lines = []

    def log(msg):
        line = f"{datetime.now(timezone.utc).strftime('%H:%M:%S')} {msg}"
        lines.append(line)
        print(line, flush=True)
        health.maybe_error(line)

    run_id = db.start_run()
    with db.tx() as c:  # heartbeat for the Team page
        c.execute("INSERT INTO kv (key, value) VALUES ('heartbeat', ?) "
                  "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (db.now_iso(),))
    new = 0
    analysed = []
    try:
        if include_sources:
            collected = []
            if "feeds" in parts:
                collected += feeds.fetch_all(log)
            if "advisories" in parts:
                collected += advisories.fetch_github_advisories(log)
            if "kev" in parts:
                collected += advisories.fetch_kev(log)
            if "agencies" in parts:   # NSA, ENISA, AI security institutes... (hourly news search)
                collected += agencies.fetch(log)
            for item in collected:
                new += int(db.insert_item(item))
            if "agents" in parts:
                new += agents.run(log, force=force)
            log(f"stored    {new} new of {len(collected)} fetched ({', '.join(parts)})")

        # (also when articles are still waiting from a round that was skipped because analysis was busy)
        if new or not include_sources or db.items_needing(0, limit=1) or db.connect().execute(
                "SELECT COUNT(*) FROM kv WHERE key IN ('stories_v2','social_v3','stories_v4')").fetchone()[0] < 3:
            # Fetching never waits for analysis: if another round is still analysing, this round's new
            # articles are stored now and that round groups + scores them before it finishes.
            if not _analysis_lock.acquire(blocking=False):
                log("analysis  another round is still analysing: it will pick up these new articles")
            else:
                try:
                    stories.repair_v2(log)
                    stories.recheck_social_v3(log)
                    stories.regroup_v4(log)
                    stories.regroup_v6(log)
                    stories.regroup_v7(log)
                    stories.feed_order_v5(log)
                    stories.cluster(log)
                    # Score new articles FIRST: it's quick (batches) and the feed shows "–" until it's done.
                # Likely-big stories (alarm words, CISA/agencies, several outlets) go in the first batch.
                    # The update checks below are slow (a web search + an AI call per article), so they go after.
                    council.triage(stories.by_scoring_priority(db.items_needing(0, limit=150)), log)
                    council.rescore_pending(log)
                    # Repeats the headline rules missed: merge them before anything alerts on them
                    try:
                        dedupe.check(log)
                    except Exception as e:  # never let the check stop scoring or alerts
                        log(f"dupes     failed: {e}")
                    council.recheck_updates_v2(log)
                    council.check_updates(log)
                    stories.history_check(log, lambda q: search.google_news(q, window="30d"))
                    analysed = council.run_council(log)
                    council.write_briefing(analysed, log)
                    notify.alert_new_critical(log, os.environ.get("PUBLIC_URL", ""))
                    # Articles that arrived while this round was busy: group and score them now, not next round
                    if db.items_needing(0, limit=1):
                        stories.cluster(log)
                        council.triage(stories.by_scoring_priority(db.items_needing(0, limit=150)), log)
                finally:
                    _analysis_lock.release()
        if "advisories" in parts:
            db.prune()
            budget.cleanup()
            from . import recap
            recap.prune_images()
        return {"status": "ok", "new": new, "analysed": len(analysed)}
    except Exception as exc:
        log(f"cycle ERROR {exc.__class__.__name__}: {exc}")
        return {"status": "error", "error": str(exc)}
    finally:
        quiet_fast_poll = parts in (("feeds",), ("agents",)) and not new and not any(
            "FAIL" in l or "ERROR" in l for l in lines)
        if quiet_fast_poll:  # don't flood the log with empty 2-minute polls
            with db.tx() as c:
                c.execute("DELETE FROM runs WHERE id = ?", (run_id,))
        else:
            db.finish_run(run_id, new, lines)

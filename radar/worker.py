"""Background worker with three schedules:

  feeds       every FAST_POLL_MINUTES (default 2)   RSS from 15+ news sites       free
  advisories  every REFRESH_MINUTES (default 60)    GitHub AI advisories + KEV    free
  agents      checks every AGENT_TICK_MINUTES (10)  Radar's own agent team       free search, AI paced by daily budget

    python -m radar.worker          # run forever
    python -m radar.worker --once   # one full cycle (for cron / GitHub Actions)
"""
import sys
from datetime import datetime, timedelta, timezone

from apscheduler.executors.pool import ThreadPoolExecutor
from apscheduler.jobstores.memory import MemoryJobStore
from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.schedulers.blocking import BlockingScheduler
from apscheduler.triggers.interval import IntervalTrigger

from . import config, db
from .pipeline import ALL_PARTS, run_cycle


def add_jobs(sched):
    now = datetime.now(timezone.utc)
    common = {"max_instances": 1, "coalesce": True, "misfire_grace_time": 300}
    # Trigger objects (not the "interval" shortcut) so the packaged .exe doesn't depend on plugin lookup
    sched.add_job(run_cycle, IntervalTrigger(minutes=config.FAST_POLL_MINUTES), args=[("feeds",)],
                  id="feeds", next_run_time=now, **common)
    sched.add_job(run_cycle, IntervalTrigger(minutes=config.REFRESH_MINUTES), args=[("advisories", "kev", "agencies")],
                  id="advisories", next_run_time=now + timedelta(seconds=20), **common)
    if config.AGENTS_ENABLED:
        sched.add_job(run_cycle, IntervalTrigger(minutes=config.AGENT_TICK_MINUTES), args=[("agents",)],
                      id="agents", next_run_time=now + timedelta(seconds=40), **common)


def make_scheduler(background=False):
    cls = BackgroundScheduler if background else BlockingScheduler
    sched = cls(timezone="UTC", executors={"default": ThreadPoolExecutor(4)},
                jobstores={"default": MemoryJobStore()})
    add_jobs(sched)
    return sched


def main():
    db.init()
    if "--once" in sys.argv:
        print(run_cycle(ALL_PARTS))
        return
    print(f"worker: feeds every {config.FAST_POLL_MINUTES}m, advisories every {config.REFRESH_MINUTES}m, "
          f"agent team ({config.AGENT_COUNT} scouts) checks every {config.AGENT_TICK_MINUTES}m; "
          f"AI budget resets at midnight {config.TIMEZONE}", flush=True)
    try:
        make_scheduler().start()
    except (KeyboardInterrupt, SystemExit):
        pass


if __name__ == "__main__":
    main()

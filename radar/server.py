"""Headless Radar for an always-on Linux server (e.g. a free Google Cloud e2-micro).

The web app and the background work (feeds, scoring, agents) run together in ONE process to save memory,
and it listens only on 127.0.0.1. Put Tailscale Serve in front of it so only your own devices can reach it
(see docs/cloud-setup.md). The password lock still applies: other devices are refused until a strong
APP_PASSWORD is set.

    python -m radar.server            # http://127.0.0.1:5000 on the server itself
"""
import logging
import os
import signal
import sys


STOP_GRACE_SECONDS = 20


def stop_reason(away_minutes, busy, idle_minutes, max_minutes):
    """Phone mode's 'smart stop': why Radar should stop now, or None to keep going.
    It waits until you've been away `idle_minutes` AND nothing is left to do (no round running, no
    article waiting for a score). `max_minutes` is the safety cap for when scoring is stuck (AI budget
    used up, rate limits), so it never runs all day."""
    if away_minutes < idle_minutes:
        return None
    if away_minutes >= max(idle_minutes, max_minutes):
        return f"no one has used Radar for {max(idle_minutes, max_minutes):g} minutes (safety cap)"
    if not busy:
        return f"no one has used Radar for {idle_minutes:g} minutes and the catch-up is finished"
    return None


def main(argv=None):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    from . import config  # noqa: F401  (loads .env first, so settings below can come from it)
    host = os.environ.get("RADAR_HOST", "127.0.0.1")
    port = int(os.environ.get("RADAR_PORT", "5000"))

    from waitress import create_server

    from . import db
    from .web import app
    from .worker import make_scheduler

    db.init()
    # Take the address first: if another copy of Radar already holds it, stop here before doing any work
    server = create_server(app, host=host, port=port, threads=6, ident="Radar")
    scheduler = make_scheduler(background=True)
    scheduler.start()
    logging.info("Radar server running on http://%s:%s", host, port)
    if host not in ("127.0.0.1", "localhost", "::1"):
        logging.warning("Listening on %s: other machines can reach Radar directly. Prefer 127.0.0.1 + "
                        "Tailscale Serve.", host)

    def stop(*_):
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, stop)  # systemctl stop / restart

    idle_minutes = float(os.environ.get("RADAR_IDLE_STOP_MINUTES", "0") or 0)
    max_minutes = float(os.environ.get("RADAR_IDLE_MAX_MINUTES", "30") or 30)
    if idle_minutes > 0:   # phone mode: stop once you've left AND the catch-up is done, to save battery
        import threading
        import time
        from . import pipeline, web

        def watch_idle():
            while True:
                time.sleep(30)
                away = (time.monotonic() - web.LAST_USED[0]) / 60
                try:
                    busy = pipeline.busy()
                except Exception:
                    busy = False
                reason = stop_reason(away, busy, idle_minutes, max_minutes)
                if reason:
                    logging.info("Stopping to save battery: %s", reason)
                    os.kill(os.getpid(), signal.SIGTERM)
                    # A scoring round that's still running (e.g. waiting on a rate-limited AI) would keep
                    # Python alive until it finishes. Give it a moment, then stop for real. The database
                    # is safe: every change is saved completely or not at all.
                    time.sleep(STOP_GRACE_SECONDS)
                    logging.warning("Background work didn't finish within %ss, stopping now", STOP_GRACE_SECONDS)
                    logging.shutdown()
                    os._exit(0)

        threading.Thread(target=watch_idle, name="idle-stop", daemon=True).start()
        logging.info("Radar will stop %g minutes after you leave, once it has finished scoring "
                     "(and after %g minutes at most)", idle_minutes, max(idle_minutes, max_minutes))
    try:
        server.run()
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        logging.info("Radar server stopping")
        try:
            scheduler.shutdown(wait=False)
        except Exception:
            pass
        server.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

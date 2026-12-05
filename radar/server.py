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


def main(argv=None):
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    host = os.environ.get("RADAR_HOST", "127.0.0.1")
    port = int(os.environ.get("RADAR_PORT", "5000"))

    from waitress import create_server

    from . import db
    from .web import app
    from .worker import make_scheduler

    db.init()
    scheduler = make_scheduler(background=True)
    scheduler.start()
    server = create_server(app, host=host, port=port, threads=6, ident="Radar")
    logging.info("Radar server running on http://%s:%s", host, port)
    if host not in ("127.0.0.1", "localhost", "::1"):
        logging.warning("Listening on %s: other machines can reach Radar directly. Prefer 127.0.0.1 + "
                        "Tailscale Serve.", host)

    def stop(*_):
        raise SystemExit(0)

    signal.signal(signal.SIGTERM, stop)  # systemctl stop / restart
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

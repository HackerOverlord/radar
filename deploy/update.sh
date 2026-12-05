#!/usr/bin/env bash
# Updates the server copy of Radar to whatever is on GitHub, then restarts it.
#   bash ~/radar/deploy/update.sh
set -euo pipefail
cd "$HOME/radar"
git pull --ff-only
.venv/bin/pip install -q -r requirements.txt
sudo systemctl restart radar
sleep 5
if curl -fsS http://127.0.0.1:5000/healthz >/dev/null; then
  echo "Radar updated and running ($(git log -1 --format='%h %s'))."
else
  echo "Radar didn't come back up. Recent log lines:"
  sudo journalctl -u radar -n 30 --no-pager
  exit 1
fi

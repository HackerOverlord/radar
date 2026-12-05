#!/data/data/com.termux/files/usr/bin/bash
# Updates the phone's Radar to the latest code on GitHub. Your settings and data stay.
set -euo pipefail
cd "$HOME/radar"
git config core.fileMode false          # ignore file-permission flags (not real changes)
# Keep Termux's own packages in step first (mismatched libraries break git and curl)
pkg upgrade -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold
git pull --ff-only
command -v termux-notification >/dev/null || pkg install -y termux-api   # phone alerts
.venv/bin/pip install -q -r deploy/termux/requirements-phone.txt
# Smart stop: the old fixed 30-minute timer becomes "5 minutes after you leave, once scoring is done"
if grep -q '^RADAR_IDLE_STOP_MINUTES=30$' .env; then
  sed -i 's/^RADAR_IDLE_STOP_MINUTES=30$/RADAR_IDLE_STOP_MINUTES=5/' .env
  echo "Radar now stops 5 minutes after you leave, once it has finished scoring (30 minutes at most)."
fi
grep -q '^RADAR_IDLE_MAX_MINUTES=' .env || echo 'RADAR_IDLE_MAX_MINUTES=30' >> .env
# Same agent team as the PC: 4 scouts (older phone installs were set to 2)
if grep -q '^AGENT_COUNT=2$' .env; then
  sed -i 's/^AGENT_COUNT=2$/AGENT_COUNT=4/' .env
  echo "Agent team: now 4 scouts, the same as the PC."
fi
echo "Radar updated ($(git log -1 --format='%h %s')). Start it again from the widget."

#!/data/data/com.termux/files/usr/bin/bash
# Updates the phone's Radar to the latest code on GitHub. Your settings and data stay.
set -euo pipefail
cd "$HOME/radar"
git config core.fileMode false          # ignore file-permission flags (not real changes)
git pull --ff-only
.venv/bin/pip install -q -r deploy/termux/requirements-phone.txt
echo "Radar updated ($(git log -1 --format='%h %s')). Start it again from the widget."

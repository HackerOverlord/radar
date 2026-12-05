#!/data/data/com.termux/files/usr/bin/bash
# Installs Radar on an Android phone inside Termux. Run it from the downloaded code:
#   bash ~/radar/deploy/termux/install.sh
# Safe to run again (it skips what's already done and keeps your settings).
set -euo pipefail
APP_DIR="$HOME/radar"
say() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }
cd "$APP_DIR"

say "1/4 Installing Python and tools"
pkg update -y
# Upgrade everything together: installing one new package next to old ones can leave mismatched
# libraries (e.g. a new libcurl with an old openssl breaks git and curl)
pkg upgrade -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold
pkg install -y python git curl termux-api   # termux-api: phone alerts

say "2/4 Installing what Radar needs (a few minutes the first time)"
python -m venv .venv
.venv/bin/pip install -q --upgrade pip
.venv/bin/pip install -q -r deploy/termux/requirements-phone.txt
mkdir -p data

say "3/4 Creating your settings file (.env)"
if [ ! -f .env ]; then
  cp .env.example .env
  sed -i "s/^SECRET_KEY=.*/SECRET_KEY=$(python -c 'import secrets; print(secrets.token_hex(32))')/" .env
  echo "created .env"
else
  echo ".env already exists, left as it is"
fi
# Phone defaults (only set when the line is missing or still the template's value, so your edits stay)
set_default() {
  if grep -q "^$1=" .env; then
    [ -n "${3:-}" ] && sed -i "s/^$1=$3\$/$1=$2/" .env
  else
    echo "$1=$2" >> .env
  fi
  return 0
}
set_default RADAR_IDLE_STOP_MINUTES 5 30     # stop 5 minutes after you leave, once scoring is finished
set_default RADAR_IDLE_MAX_MINUTES 30        # ...and after 30 minutes at most, even if scoring is stuck
set_default AGENT_COUNT 2 4                  # lighter on a phone (replaces the template's 4)
set_default RADAR_HOST 127.0.0.1             # only this phone can open it
chmod 600 .env

say "4/4 Adding the Radar shortcut (for the Termux:Widget home-screen widget)"
mkdir -p "$HOME/.shortcuts"
cat > "$HOME/.shortcuts/Radar" <<'SHORTCUT'
#!/data/data/com.termux/files/usr/bin/bash
exec bash "$HOME/radar/deploy/termux/radar.sh"
SHORTCUT
chmod 700 "$HOME/.shortcuts/Radar"
mkdir -p "$HOME/.shortcuts/icons"
cp radar/static/icon-192.png "$HOME/.shortcuts/icons/Radar.png"   # Radar's logo on the widget
git config core.fileMode false   # the scripts run through bash, so their file flags don't matter

say "Done"
echo "Next: add your API keys:   nano ~/radar/.env"
echo "Then start Radar with the home-screen widget, or type:   bash ~/radar/deploy/termux/radar.sh"

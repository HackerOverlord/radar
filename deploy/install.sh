#!/usr/bin/env bash
# Installs Radar on a fresh Ubuntu server (made for Google Cloud's free e2-micro) as an always-on service.
#   bash install.sh https://github.com/YOUR-NAME/YOUR-REPO.git
# Safe to run again: it skips anything that's already done.
set -euo pipefail

REPO_URL="${1:-}"
APP_DIR="$HOME/radar"
if [ -z "$REPO_URL" ] && [ ! -d "$APP_DIR/.git" ]; then
  echo "Usage: bash install.sh https://github.com/YOUR-NAME/YOUR-REPO.git"; exit 1
fi

say() { printf '\n\033[1;36m==> %s\033[0m\n' "$*"; }

say "1/6 Adding 2 GB of swap (backup memory for the 1 GB server)"
if ! swapon --show | grep -q '/swapfile'; then
  sudo fallocate -l 2G /swapfile
  sudo chmod 600 /swapfile
  sudo mkswap /swapfile >/dev/null
  sudo swapon /swapfile
  grep -q '^/swapfile' /etc/fstab || echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab >/dev/null
else
  echo "already there"
fi

say "2/6 Installing Python tools and git"
sudo apt-get update -qq
sudo apt-get install -y -qq python3-venv python3-pip git curl >/dev/null

say "3/6 Getting Radar's code"
if [ -d "$APP_DIR/.git" ]; then
  git -C "$APP_DIR" pull --ff-only
else
  git clone "$REPO_URL" "$APP_DIR"
fi
cd "$APP_DIR"
mkdir -p data
python3 -m venv .venv
.venv/bin/pip install -q --upgrade pip
.venv/bin/pip install -q -r requirements.txt

say "4/6 Creating your settings file (.env)"
if [ ! -f .env ]; then
  cp .env.example .env
  sed -i "s/^COOKIE_SECURE=.*/COOKIE_SECURE=1/" .env
  sed -i "s/^SECRET_KEY=.*/SECRET_KEY=$(python3 -c 'import secrets; print(secrets.token_hex(32))')/" .env
  echo "created .env (add your keys and password in the next step of the guide)"
else
  echo ".env already exists, left as it is"
fi
chmod 600 .env

say "5/6 Making Radar start automatically (and restart if it ever crashes)"
sudo tee /etc/systemd/system/radar.service >/dev/null <<UNIT
[Unit]
Description=Radar (AI and cyber news)
After=network-online.target
Wants=network-online.target

[Service]
User=$USER
WorkingDirectory=$APP_DIR
ExecStart=$APP_DIR/.venv/bin/python -m radar.server
Environment=RADAR_HOST=127.0.0.1 RADAR_PORT=5000 PYTHONUNBUFFERED=1
Restart=always
RestartSec=10
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=full

[Install]
WantedBy=multi-user.target
UNIT
sudo systemctl daemon-reload
sudo systemctl enable --now radar >/dev/null
sudo systemctl restart radar

say "6/6 Installing Tailscale (your private network)"
if ! command -v tailscale >/dev/null; then
  curl -fsSL https://tailscale.com/install.sh | sh
fi
if ! tailscale status >/dev/null 2>&1; then
  echo "Open the link below and sign in with the SAME Tailscale account as your phone:"
  sudo tailscale up --hostname radar-cloud
fi
sudo tailscale serve --bg 5000

say "Done"
echo "Radar is running on this server, reachable only by your Tailscale devices at the https://...ts.net"
echo "address shown above. Next: add your keys and password (guide step 7):  nano ~/radar/.env"

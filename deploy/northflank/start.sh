#!/bin/sh
# Starts Tailscale (private network) and then Radar, inside the Northflank container.
set -eu

SOCK=/tmp/tailscaled.sock
TS="tailscale --socket=$SOCK"
mkdir -p /data/tailscale /data/kits

if [ -z "${APP_PASSWORD:-}" ]; then
  echo "WARNING: APP_PASSWORD is not set. Radar will stay locked until you add it."
fi

# 1. Tailscale in userspace mode (no special container permissions needed). Its identity and
#    HTTPS certificate are kept on the /data volume, so restarts don't need a new login.
tailscaled --tun=userspace-networking --statedir=/data/tailscale --socket="$SOCK" &
i=0
while [ ! -S "$SOCK" ] && [ "$i" -lt 30 ]; do sleep 1; i=$((i + 1)); done

# Wait for Tailscale to finish loading its saved state before deciding whether to sign in
state() { $TS status --json 2>/dev/null | sed -n 's/.*"BackendState": *"\([A-Za-z]*\)".*/\1/p' | head -n 1; }
i=0
while [ "$i" -lt 20 ]; do
  case "$(state)" in Running|NeedsLogin|Stopped|NeedsMachineAuth) break ;; esac
  sleep 1; i=$((i + 1))
done

if [ "$(state)" = "Running" ]; then
  echo "Tailscale: already signed in"
else
  if [ -z "${TS_AUTHKEY:-}" ]; then
    echo "ERROR: first start needs TS_AUTHKEY (a Tailscale auth key). See docs/northflank-setup.md"
    exit 1
  fi
  $TS up --authkey="$TS_AUTHKEY" --hostname="${TS_HOSTNAME:-radar-cloud}"
fi

# 2. Share Radar privately on the tailnet over HTTPS (never Funnel: that would make it public)
$TS serve --bg 5000
echo "Radar's private address:"
$TS serve status || true

# 3. Radar itself, listening only inside the container
exec python -m radar.server

#!/data/data/com.termux/files/usr/bin/bash
# Starts Radar on the phone (or just opens it if it's already running).
# It catches up on news, opens in your browser, and once you leave it finishes scoring and stops by itself.
cd "$HOME/radar"
URL="http://127.0.0.1:5000"
export RADAR_PHONE=1                 # phone mode: no password banner, alerts explained as off

# Radar's own logo for the home-screen shortcut (Termux:Widget reads ~/.shortcuts/icons/<name>.png)
if [ ! -f "$HOME/.shortcuts/icons/Radar.png" ]; then
  mkdir -p "$HOME/.shortcuts/icons"
  cp radar/static/icon-192.png "$HOME/.shortcuts/icons/Radar.png" 2>/dev/null || true
fi

if curl -fsS "$URL/healthz" >/dev/null 2>&1; then
  termux-open-url "$URL"
  exit 0
fi

termux-wake-lock                    # keep scanning while you use other apps or the screen is off
trap 'termux-wake-unlock' EXIT
echo "Starting Radar..."
.venv/bin/python -m radar.server >> data/radar.log 2>&1 &
PID=$!
for _ in $(seq 1 60); do
  curl -fsS "$URL/healthz" >/dev/null 2>&1 && break
  if ! kill -0 "$PID" 2>/dev/null; then
    echo "Radar didn't start. Last log lines:"; tail -n 20 data/radar.log; exit 1
  fi
  sleep 1
done
termux-open-url "$URL"
echo "Radar is running. You can switch apps; it keeps catching up in the background."
echo "Once you leave, it finishes scoring and stops by itself (about 5 minutes later, 30 at most)."
echo "To stop now: press Ctrl+C here, or Exit on the Termux notification."
wait "$PID"
echo "Radar stopped."

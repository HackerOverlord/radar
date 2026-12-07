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

mkdir -p data
PIDFILE="data/radar.pid"

wait_and_open() {   # wait (up to $1 seconds) until Radar answers, then open it
  for _ in $(seq 1 "$1"); do
    if curl -fsS "$URL/healthz" >/dev/null 2>&1; then termux-open-url "$URL"; return 0; fi
    sleep 1
  done
  return 1
}

if curl -fsS "$URL/healthz" >/dev/null 2>&1; then   # already running: just open it
  termux-open-url "$URL"
  exit 0
fi
is_radar() {   # is this process id really a running Radar? (a leftover file can point at anything)
  [ -n "$1" ] && [ -r "/proc/$1/cmdline" ] && tr '\0' ' ' < "/proc/$1/cmdline" | grep -q "radar.server"
}
# Tapped again while Radar is still starting up: wait for that copy instead of starting a second one
if [ -f "$PIDFILE" ]; then
  OLD="$(cat "$PIDFILE" 2>/dev/null)"
  if is_radar "$OLD"; then
    echo "Radar is already starting, opening it in a moment..."
    wait_and_open 60 && exit 0
    echo "That copy of Radar isn't answering, restarting it..."
    kill "$OLD" 2>/dev/null; sleep 3; kill -9 "$OLD" 2>/dev/null
  fi
  rm -f "$PIDFILE"   # leftover from a run that was closed suddenly (e.g. Exit in Termux)
fi

termux-wake-lock                    # keep scanning while you use other apps or the screen is off
trap 'termux-wake-unlock; rm -f "$PIDFILE"' EXIT
echo "Starting Radar..."
.venv/bin/python -m radar.server >> data/radar.log 2>&1 &
PID=$!
echo "$PID" > "$PIDFILE"
for _ in $(seq 1 90); do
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
CODE=$?
echo "Radar stopped."
# Stopped by itself (smart stop): close Termux too, like tapping Exit on its notification, so nothing
# is left behind. Not after Ctrl+C or a crash, so you can still read what happened.
if [ "$CODE" = "0" ] && [ "${RADAR_CLOSE_TERMUX:-1}" = "1" ] && command -v am >/dev/null 2>&1; then
  termux-wake-unlock; rm -f "$PIDFILE"
  am startservice --user 0 -n com.termux/com.termux.app.TermuxService -a com.termux.service_stop >/dev/null 2>&1
fi

# Running Radar on your phone itself (no PC, no cloud)

This puts a complete Radar **on your Android phone**. It starts when you tap its icon, catches up on the
news since last time (like your PC does when you turn it on), and once you've left it finishes scoring and
stops by itself. No computer, no cloud account, no card.

```
Phone ── Termux ── Radar on 127.0.0.1 (only this phone can open it)
```

- **Private:** it listens only on the phone itself. Nothing is reachable from outside; Tailscale isn't
  needed for this.
- **Same Radar as the PC:** the same code, feeds, 4-scout agent team and search tools (DuckDuckGo and
  social-post search included). Only the battery-saving smart stop is phone-specific.
- **Separate:** its own keys, feed, stars and recaps. Nothing syncs with your PC. Because it only searches
  while it's open, it finds fewer agent and unconfirmed stories than a PC that runs all day.
- **Battery:** it uses battery only while it runs. Once you leave, it finishes scoring and stops itself
  (usually about 5 minutes later; never more than 30).
- **Alerts while it runs.** Big new stories (8+) pop up as normal Android notifications while Radar is
  running. Once it stops itself, nothing watches the news; you see big stories the next time you open it.

Time: about 20 minutes the first time.

---

## 1. Install Termux, Termux:Widget and Termux:API (from F-Droid, not the Play Store)
1. On the phone, open **f-droid.org** in Chrome and install the **F-Droid** app (allow "install unknown
   apps" for Chrome when Android asks).
2. In F-Droid, install **Termux**, **Termux:Widget** and **Termux:API** (Termux:API shows Radar's alerts).
3. Open **Termux:API** once and allow its notifications if Android asks (Settings → Apps → Termux:API →
   Notifications → on).

> The Play Store version of Termux is old and no longer works properly. Use F-Droid's.

## 2. Let Termux run in the background
- **Settings → Apps → Termux → Battery → Unrestricted.**
- Samsung: **Settings → Battery → Background usage limits** → make sure Termux is **not** in "Sleeping
  apps" or "Deep sleeping apps".

## 3. Download and install Radar
Open **Termux** and type (press Enter after each line):

```bash
pkg install -y git
git clone https://github.com/HackerOverlord/radar.git ~/radar
bash ~/radar/deploy/termux/install.sh
```

It takes a few minutes. Answer **y** if it asks anything during the package update.

## 4. Add your keys
```bash
nano ~/radar/.env
```
Fill in `NVIDIA_API_KEY=` (needed), and `GEMINI_API_KEY=` / `GROQ_API_KEY=` (recommended). Use
**separate keys from your PC** (see "Separate keys" below). Save with **Ctrl+O**, **Enter**, **Ctrl+X**
(on the Termux keyboard bar, **CTRL** is a button).

You don't need `APP_PASSWORD`: Radar only works on the phone itself.

## 5. Put Radar on your home screen
1. Long-press an empty spot on your home screen → **Widgets** → **Termux:Widget** → drag it onto the
   screen.
2. The widget lists **Radar**. Tap it.

Radar starts, opens in Chrome at `http://127.0.0.1:5000`, and catches up. From now on, tapping **Radar**
on the widget is all you do.

---

## Day to day
- **Open:** tap **Radar** on the widget. If it's already running, it just opens.
- **Switch apps freely:** it keeps catching up in the background (you'll see a Termux notification).
- **Stop:** the "smart stop" handles it. Radar keeps going while you use it; once you've been away
  **5 minutes and** it has finished scoring, it stops. If scoring is stuck (AI budget used up, rate
  limits), it stops after **30 minutes** anyway. To stop at once, tap **Exit** on the Termux notification.

Change these in `~/radar/.env`: `RADAR_IDLE_STOP_MINUTES=` (the 5) and `RADAR_IDLE_MAX_MINUTES=` (the 30).

When it stops by itself, Termux closes too (like tapping Exit), so no notification is left behind. That
also closes any other Termux windows you have open; set `RADAR_CLOSE_TERMUX=0` in `~/radar/.env` to keep
Termux open instead. A Radar window left open in Chrome says "Radar has stopped" and reloads by itself
when you start Radar again from the widget.

## Alerts
While Radar runs, stories that match your alert settings and were first reported in the last **6 hours**
appear as notifications (tap one to open the story). Set them on Radar's **🔔** page, the same options a
device has on the PC: the level (9+, 8+, 7+ or 5+), categories, quiet hours (11 p.m.–7 a.m., only 9–10 gets
through) and whether to include [unconfirmed] stories. **Send a test alert** checks they work.
The 6 hours is `RADAR_PHONE_ALERT_HOURS=` in `~/radar/.env`.
For alerts all day even when Radar is closed, something has to keep running: your PC's Radar (alerts
reach the phone over Tailscale while the PC is on) or a cloud server ([cloud-setup.md](cloud-setup.md)).

## Separate keys
Providers count free limits per account / project / organization, not per key:
- **Gemini:** create the key in a **new project** in Google AI Studio. It gets its own limits.
- **Groq:** limits are per organization; use a separate organization if Groq allows it, or leave it out.
- **NVIDIA:** limits are per account and shared. Add `NVIDIA_DAILY_TOKENS=15000000` and
  `NVIDIA_DAILY_CALLS=3000` to the phone's `.env` so it uses at most half.

## Updating
When you push a new version to GitHub, open Termux and run:
```bash
bash ~/radar/deploy/termux/update.sh
```

## Troubleshooting
| What you see | What to do |
|---|---|
| "Radar didn't start" | It prints the last log lines; or run `tail -n 50 ~/radar/data/radar.log` |
| Chrome says the page can't be reached | Radar stopped (you'd left and it finished, or Android closed it). Tap the widget again |
| It stops while you're switching apps | Re-check step 2 (Unrestricted battery, not a sleeping app) |
| No alerts / "Termux:API didn't answer" | Install the **Termux:API** app from F-Droid, allow its notifications, run `pkg install termux-api`, restart Radar |
| `pkg` errors about mirrors | Run `termux-change-repo`, pick any mirror, then rerun the installer |

## Removing it
Uninstall Termux (this deletes Radar, its data and its keys from the phone), then remove the widget.

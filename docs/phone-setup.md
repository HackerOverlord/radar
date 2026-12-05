# Using Radar on your phone (Tailscale)

Radar runs on your computer. Your phone becomes a screen for it: the feed, story pages, spoken recaps,
voice questions and push alerts all work on the phone, while your computer does the actual work.

[Tailscale](https://tailscale.com) (free for personal use) creates a private network between your own
devices, so your phone can reach Radar from anywhere (Wi-Fi or mobile data) **without exposing Radar to
the internet**. Only devices signed in to your Tailscale account can see it.

> **The catch:** the computer running Radar must be on, awake and running Radar. For 24/7 access with
> your computer off, give your phone its own always-on Radar: see [cloud-setup.md](cloud-setup.md).

## On the computer running Radar

### 1. Set a password for other devices
Radar never asks for a password on the computer it runs on, but any other device (like your phone) is
locked out until a strong password is set.

- Windows app: right-click the Radar tray icon → **Settings (.env)**. Otherwise edit your `.env` file.
- Set `APP_PASSWORD=` to 12 or more characters. A passphrase is easiest, e.g.
  `APP_PASSWORD=purple-bus-ticket-radar` (pick your own!).
- Save, then restart Radar (tray icon → **Quit**, then start it again).

### 2. Install Tailscale
- Download it from **tailscale.com/download**, install it and sign in.

### 3. Turn on HTTPS
Phone notifications and "install as an app" only work over HTTPS.
- Open the Tailscale admin console → **DNS** (login.tailscale.com/admin/dns).
- Make sure **MagicDNS** is enabled, and enable **HTTPS Certificates**.

### 4. Share Radar with your devices
In PowerShell, Terminal or Git Bash:

```
tailscale serve --bg 5000
```

Use `8000` instead of `5000` if you run the Docker version. It prints your private address, something
like `https://your-pc-name.tail1234.ts.net`. If it prints a link instead, open it to enable Serve for
your tailnet, then run the command again. The setting stays after restarts.

> Use `tailscale serve`, **not** `tailscale funnel`: Funnel would make Radar public on the internet.

### 5. Make alerts open on your phone
In `.env`, set `PUBLIC_URL=` to that address, e.g. `PUBLIC_URL=https://your-pc-name.tail1234.ts.net`,
save, and restart Radar. Tapping an alert on your phone then opens the story in Radar.

## On your phone

### 6. Install Tailscale
Install **Tailscale** (Play Store / App Store), sign in with **the same account**, and switch it on.

### 7. Open Radar and install it
- Open your `https://…ts.net` address in **Chrome** (Android) or **Safari** (iPhone) and log in with the
  password from step 1.
- Android/Chrome: menu (⋮) → **Add to Home screen** / **Install app**.
  iPhone/Safari: Share → **Add to Home Screen** (needed for notifications on iPhone).

### 8. Turn on alerts
In Radar on the phone: **Alerts → Enable notifications on this device** → Allow. Choose the phone's
minimum score and quiet hours, **Save**, then **Send a test notification**.

## Keeping it working
- **Computer awake:** on Windows, Settings → System → Power → set sleep to **Never** when plugged in,
  if you want phone access while you're out.
- **Tailscale on** on your phone whenever you use Radar.

## Troubleshooting
| What you see | What to do |
|---|---|
| "Radar is locked: no APP_PASSWORD is set" (or "too short", "placeholder") | Do step 1, then restart Radar |
| The page doesn't load on the phone | Is Tailscale switched on on the phone? Is the computer awake and Radar running? |
| No "Enable notifications" option, or install isn't offered | Make sure you're using the `https://…ts.net` address (step 3–4), not an `http://` or `100.x.x.x` one |
| Alerts open the wrong page | Check `PUBLIC_URL` (step 5) and restart Radar |

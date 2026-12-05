# Running a 24/7 Radar for your phone (Google Cloud free server)

This gives your phone **its own Radar** on a small always-on server, so it works even when your computer
is off or asleep. Your computer's Radar stays exactly as it is.

```
Your PC   ── Radar on localhost (unchanged)
Your phone ── Tailscale ──> radar-cloud (free Google server, its own Radar, its own keys)
```

- The two Radars are **separate**: each has its own feed, stars, read stories and recaps. Nothing syncs.
- The server is **private**: Radar listens only on the server itself, and Tailscale lets only your own
  devices in. It's never open to the internet.
- Cost: **$0** if you stick to the settings below. It takes about 45 minutes the first time.

## What you need
- A Google account and a debit/credit card (Google uses it to verify you; the free server isn't charged).
- Your phone with Tailscale already set up (see [phone-setup.md](phone-setup.md)).
- Your Radar code on GitHub (the server downloads it from there).
- API keys for the server copy (step 7).

---

## Part A: Google Cloud account

### 1. Sign up
Go to **cloud.google.com/free** → **Get started for free**, and add your card. New accounts also get a
90-day trial with free credit. Near the end of the trial, click **Upgrade / Activate full account** when
Google asks: this does **not** start charging you, it only keeps your free server after the trial.

### 2. Set a $1 safety alert
Console → **Billing** → **Budgets & alerts** → **Create budget**:
- Amount: **$1**, alerts at 50%, 90% and 100%, emailed to you.

If you ever get one of these emails, something is outside the free limits: check **Billing → Reports**.
(An alert warns you; it doesn't stop charges, so act on it.)

---

## Part B: Create the free server

### 3. Create the VM
Console → **Compute Engine** → **VM instances** → **Create instance** (click **Enable** on the Compute
Engine API the first time, and wait a minute). Use **exactly** these settings; anything else may cost money:

| Setting | Choose |
|---|---|
| Name | `radar-cloud` |
| Region | **us-east1 (South Carolina)** (closest free region to Toronto; us-central1 and us-west1 are also free) |
| Machine type | Series **E2** → **e2-micro** |
| Boot disk → Change | OS **Ubuntu**, version **Ubuntu 24.04 LTS (x86/64)**, disk type **Standard persistent disk**, size **30 GB** |
| Firewall | leave **Allow HTTP/HTTPS** **unticked** |
| Data protection / backups (if shown) | **No backups** |
| Observability / Ops Agent (if shown) | untick (saves memory) |

> The boot disk defaults to "Balanced persistent disk", which **is charged**. Make sure it says
> **Standard persistent disk**. The price estimate on the right should show that the e2-micro is covered
> by the free tier.

Click **Create**.

---

## Part C: Install Radar

### 4. Open a terminal on the server
In the VM list, click **SSH** next to `radar-cloud`. A terminal opens in your browser (click
**Authorize** if asked).

### 5. Push your latest code to GitHub
On your PC, make sure GitHub has the version with the `deploy` folder (it comes with this zip):
`git add .`, `git commit -m "Add cloud setup"`, `git push`.

### 6. Run the installer
In the server terminal, paste these two lines (use your repo's address from GitHub's green **Code**
button):

```bash
git clone https://github.com/YOUR-NAME/YOUR-REPO.git ~/radar
bash ~/radar/deploy/install.sh
```

It takes a few minutes. It adds swap memory, installs Python, sets Radar up to start automatically, and
installs Tailscale. When it prints a **Tailscale login link**, open it and sign in with the **same
Tailscale account** as your phone. At the end it prints your server's private address, something like
`https://radar-cloud.tail1234.ts.net`. Write it down.

---

## Part D: Keys and password

### 7. Edit the server's settings
```bash
nano ~/radar/.env
```
Fill in:
- `APP_PASSWORD=` a passphrase of 12+ characters (you'll type it once on your phone).
- `PUBLIC_URL=` the `https://radar-cloud…ts.net` address from step 6.
- Your API keys (`NVIDIA_API_KEY=` is needed; `GROQ_API_KEY=` and `GEMINI_API_KEY=` are recommended).

**Separate keys, separate limits.** Providers count free limits per account, project or organization, not
per key, so a second key from the same place shares the same allowance as your PC:
- **Gemini:** in Google AI Studio, create the key in a **new project** to get its own limits.
- **Groq:** limits are per organization. Use a key from a separate organization if Groq lets you create
  one; otherwise leave Groq out on the server, or lower `GROQ_DAILY_TOKENS` / `GROQ_DAILY_CALLS`.
- **NVIDIA:** limits are per account, so both copies share it. Lower `NVIDIA_DAILY_TOKENS` /
  `NVIDIA_DAILY_CALLS` on the server (e.g. to half the defaults) so the two copies don't run each other dry.

Don't create extra accounts just to get more free quota: that usually breaks the providers' terms.

Optional, for a lighter server: `AGENT_COUNT=2`.

Save with **Ctrl+O**, **Enter**, then **Ctrl+X**, and restart Radar:
```bash
sudo systemctl restart radar
```

---

## Part E: Your phone

### 8. Open the server's Radar
With Tailscale on, open the `https://radar-cloud…ts.net` address in Chrome, log in, then **⋮ → Add to
Home screen**. Turn on alerts in **🔔 Alerts** as before. You can keep your PC's Radar shortcut too;
just give them different names.

---

## Updating the server
When you install a new Radar zip on your PC, push it to GitHub as usual, then in the server's SSH window:
```bash
bash ~/radar/deploy/update.sh
```
It downloads the new code, restarts Radar and tells you if it's running.

## Staying at $0
- Check **Billing → Reports** after the first week: it should say $0.00.
- The free tier includes **1 GB of outgoing data per month**. Radar's AI requests and the pages your phone
  loads count towards it; for one person this normally fits. If a bill ever shows "network egress", lower
  `AGENT_COUNT` and the AI budgets.
- Only ever have **one** e2-micro. A second server, a bigger machine or a different region is charged.

## Useful commands
| What | Command |
|---|---|
| Is Radar running? | `sudo systemctl status radar` |
| Recent log lines | `sudo journalctl -u radar -n 50 --no-pager` |
| Restart Radar | `sudo systemctl restart radar` |
| Memory use | `free -h` |
| Tailscale address | `tailscale serve status` |

## Troubleshooting
| What you see | What to do |
|---|---|
| "Radar is locked: no APP_PASSWORD is set" | Step 7, then `sudo systemctl restart radar` |
| Page doesn't load on the phone | Tailscale on? In the Tailscale app, is `radar-cloud` listed as connected? |
| `update.sh` says Radar didn't come back up | Read the log lines it prints, or send them to whoever helps you |
| A budget alert email | Billing → Reports: find what's charged (usually the disk type or a second VM) |

## Removing it
Compute Engine → VM instances → `radar-cloud` → **Delete** (this deletes its disk and data too). Then
remove `radar-cloud` from the Tailscale admin console.

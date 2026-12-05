# A 24/7 Radar for your phone on Northflank (free, private, no card)

This gives your phone **its own Radar** that runs all the time on Northflank's free plan, so it works even
when your computer is off. Your computer's Radar stays exactly as it is.

```
Your PC    ── Radar on localhost (unchanged, its own keys)
Your phone ── Tailscale ──> radar-cloud on Northflank (its own Radar, its own keys)
```

- **Private:** the Northflank service has **no public port**. Radar only listens inside its container,
  and Tailscale runs inside it too, so only your own devices can reach it.
- **Separate:** its own keys, feed, stars, read stories and recaps. Nothing syncs with the PC.
- **Free:** Northflank's free Sandbox plan. If at any point Northflank asks for a card or shows a price,
  stop and check before continuing.

Time: about 30–40 minutes the first time.

## What you need
- Your Radar code pushed to GitHub (with the `deploy/northflank` folder from this version).
- Your Tailscale account (the one your phone uses).
- API keys for the cloud copy (step 5).

---

## Part A: Tailscale key

### 1. Make an auth key
Tailscale admin console (login.tailscale.com) → **Settings → Keys → Generate auth key**:
- **Reusable:** off
- **Ephemeral:** **off** (important: an ephemeral device disappears when it restarts)
- Expiration: any (it's only used once)

Click **Generate** and copy the key (starts with `tskey-auth-`). Keep it somewhere private for a few
minutes; you'll paste it into Northflank in step 5. **Don't paste it anywhere else.**

---

## Part B: Northflank

### 2. Sign up
Go to **northflank.com** → sign up (GitHub sign-in is easiest). Choose the free **Sandbox / Developer**
plan. Create a **project** (name: `radar`, region: the closest US one).

### 3. Create the service
In the project → **Create new → Service → Combined service** (build + run from a Git repo):

| Setting | Choose |
|---|---|
| Name | `radar-cloud` |
| Repository | your Radar repo, branch `main` (connect GitHub if asked) |
| Build type | **Dockerfile** |
| Build context | `/` |
| Dockerfile location | `/deploy/northflank/Dockerfile` |
| Networking / Ports | **remove any port** it adds. There must be **no public port** |
| Resources / compute plan | the smallest plan marked free on the Sandbox (Radar needs about 0.5 GB of memory) |
| Instances | 1 |

> If Northflank insists on a port, add one with **Public** switched **off** (private/internal only).
> Never tick "Publicly expose".

### 4. Add the permanent disk
In the service → **Volumes → Add volume**:
- Size: the smallest free option (1–2 GB is plenty)
- **Mount path: `/data`**

This holds Radar's database and Tailscale's identity, so they survive restarts and updates.

### 5. Add the settings (keys, password)
In the service → **Environment** → **Runtime variables** (mark them **secret** if offered). Add:

| Variable | Value |
|---|---|
| `TS_AUTHKEY` | the `tskey-auth-…` key from step 1 |
| `APP_PASSWORD` | a passphrase of 12+ characters (you'll type it once on your phone) |
| `NVIDIA_API_KEY` | needed |
| `GEMINI_API_KEY` | recommended |
| `GROQ_API_KEY` | recommended (optional) |
| `TIMEZONE` | `America/Toronto` |
| `AGENT_COUNT` | `2` (lighter on the small free machine) |

**Separate keys, separate limits.** Providers count free limits per account / project / organization,
not per key:
- **Gemini:** in Google AI Studio, create the key in a **new project**. It gets its own limits.
- **Groq:** limits are per organization. Use a key from a separate Groq organization if Groq lets you
  create one; otherwise leave `GROQ_API_KEY` out here.
- **NVIDIA:** limits are per account, so both copies share them. Give the cloud copy half:
  add `NVIDIA_DAILY_TOKENS` = `15000000` and `NVIDIA_DAILY_CALLS` = `3000` here (and, if you like, the
  same on your PC's `.env`).

Don't create extra accounts just to get more free quota: that usually breaks the providers' terms.

### 6. Deploy
Click **Create / Deploy**. The first build takes a few minutes. Then open the service's **Logs**. You
should see:
```
Radar's private address:
https://radar-cloud.tailXXXX.ts.net (tailnet only)
...
Radar server running on http://127.0.0.1:5000
```
Copy that `https://radar-cloud…ts.net` address.

### 7. Finish up
1. Back in **Environment**, add `PUBLIC_URL` = that address, and **delete `TS_AUTHKEY`** (it isn't needed
   any more: the identity is saved on the volume). Save; the service restarts.
2. Tailscale admin → **Machines** → `radar-cloud` → **⋯ → Disable key expiry**, so it doesn't get
   signed out after a few months.

---

## Part C: Your phone
With Tailscale on, open the `https://radar-cloud…ts.net` address in Chrome, log in with your
`APP_PASSWORD`, then **⋮ → Add to Home screen**. Turn on alerts in **🔔 Alerts**. Use this shortcut from
now on; your PC keeps using its own Radar.

---

## Updating
Push to GitHub as usual. Northflank rebuilds automatically when `main` changes (if it doesn't, open the
service and click **Build / Redeploy**). Your data and Tailscale identity stay on the volume.

## Troubleshooting
| What you see | What to do |
|---|---|
| Logs: `first start needs TS_AUTHKEY` | Step 1 + 5: add a fresh auth key, redeploy |
| Logs: Tailscale says the key is invalid/expired | Make a new auth key (step 1), set `TS_AUTHKEY`, redeploy, then remove it again |
| Phone can't open the address | Tailscale on? Is `radar-cloud` listed as connected in the Tailscale app? |
| "Radar is locked: no APP_PASSWORD is set" | Add `APP_PASSWORD` in Environment |
| Service keeps restarting / out of memory | Pick the next compute size up if it's still free, or set `AGENT_COUNT=1` |
| Northflank asks for a card or shows charges | Stop and check what changed before continuing |

## Removing it
Delete the `radar-cloud` service (and its volume) in Northflank, then remove `radar-cloud` from the
Tailscale admin console.

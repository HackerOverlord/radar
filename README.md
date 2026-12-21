# Radar: AI-security & cybersecurity news, triaged by AI

[![tests](../../actions/workflows/tests.yml/badge.svg)](../../actions/workflows/tests.yml)
![license](https://img.shields.io/badge/license-MIT-blue)

Radar watches security and AI news around the clock, groups articles about the same event into one
story, and has AI models score how serious each story is, with a one-line reason you can check. It
alerts you to the big ones and reads you a spoken recap of what happened while you were away.

It runs on your own computer, with free AI plans, and keeps your keys and data on your machine.

| Feed | Story page | Spoken recap |
|---|---|---|
| ![Feed](docs/screenshots/feed.png) | ![Story page](docs/screenshots/story.png) | ![Spoken recap](docs/screenshots/recap.png) |

## What it does

- **One feed, no duplicates.** Articles from 20+ security and AI outlets, government cyber agencies and
  advisories are grouped into stories. A story only returns to the top when it's newly confirmed or
  gets a **major update**, shown as a **before / what's new** comparison. Reports worded too differently
  for the headline rules are caught by an **AI duplicate check**; "Not the same story" undoes a wrong merge.
- **AI scoring with reasons.** Every story gets a 1–10 severity and a short "why", using a fixed
  rubric. Likely-big stories (actively exploited zero-days, CISA, several outlets reporting) are scored
  first.
- **A council of models** writes summaries for the important stories: several models from different
  vendors score independently, and big disagreements are flagged.
- **Spoken recaps.** "What happened since my last recap?" Radar picks the top stories and narrates them,
  with speed control, voice or typed questions (answers sized to the question), recap of a single
  story, *Find a story*, a list of what it didn't cover, and **past recaps you can replay word for word**.
- **Alerts** on your PC or phone (Web Push) for stories above the score you choose, with quiet hours;
  the phone-only version shows its own Android alerts while it runs.
- **Agent team.** AI scouts search the web for stories the feeds miss, with a fact-checker that marks
  unverified claims as **[unconfirmed]**.
- **Government sources.** CISA (advisories + exploited-vulnerability list), UK NCSC, Australia's ACSC,
  Canada's Cyber Centre, CERT/CC, FBI IC3, NIST, plus an hourly news watch for agencies without a feed
  (NSA, ENISA, AI security institutes, Europol, BSI), all limited to cybersecurity and AI security.
- **Sandbox kits** for vulnerabilities in AI libraries: the vulnerable and fixed versions side by side
  in locked-down, offline Docker containers, plus the upstream patch. No exploit code.
- **A daily AI budget** that lasts until midnight: free-plan limits are tracked per model, work is
  paced and prioritised, and a share is reserved for your recaps.

## Quick start

### Windows desktop app (no terminal needed after building)
1. Install Python 3.12, then double-click **`build_windows.bat`**. It builds `dist\Radar\Radar.exe`
   (2–4 minutes).
2. Move `dist\Radar` somewhere permanent (e.g. `Documents\Radar`) and make a shortcut to `Radar.exe`.
3. Run it. Radar lives in the tray next to the clock. On first run it creates your settings file at
   `%LOCALAPPDATA%\Radar\.env`: open it from the tray (**Settings**), add your free API keys
   (at least an NVIDIA key, see [API keys you'll need](#api-keys-youll-need)), then restart Radar.

Windows may show "Windows protected your PC" (the app isn't code-signed): **More info → Run anyway**.

### Any OS, with Python
```bash
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env          # then add your API keys
python -m radar.worker        # terminal 1: background work (feeds every 2 min, advisories hourly, agents)
flask --app radar.web run     # terminal 2: open http://127.0.0.1:5000
```

### On your phone itself (no PC, no cloud)
Radar can run on an Android phone in Termux: tap its icon, it catches up on the news, and once you've
left it finishes scoring and stops by itself (about 5 minutes later, 30 at most) to save battery. Big
new stories pop up as Android notifications while it runs.
Private to the phone, no account or card. Step-by-step:
**[docs/phone-only-setup.md](docs/phone-only-setup.md)**.

### Always-on Linux server (free Google Cloud e2-micro)
Gives your phone its own 24/7 Radar, so it works even when your computer is off. Step-by-step:
**[docs/cloud-setup.md](docs/cloud-setup.md)**. The installer (`deploy/install.sh`) runs Radar as a
service on `127.0.0.1` behind Tailscale, so it's never exposed to the internet.

### Docker
```bash
cp .env.example .env          # add your API keys and a strong APP_PASSWORD
docker compose up -d --build  # then open http://localhost:8000
```

## API keys you'll need

Radar doesn't come with any AI access of its own: **each person creates their own free API keys** and
puts them in their own `.env` file. Your keys stay on your computer and are never shared or uploaded.

**Needed: an NVIDIA key.** Radar's default setup does most of its AI work on NVIDIA's free Nemotron
models: scoring stories, the agent team and your spoken recaps. Without any AI key, Radar still collects
news, but it can only sort stories with simple keyword rules: no AI scores, summaries or recaps.

**Recommended: Groq and Google Gemini keys.** They're free too, and they make up the rest of the
multi-model council (so stories get independent opinions from different vendors), plus they add extra
daily capacity when NVIDIA is busy.

| Key | `.env` setting | Needed? | Used for | Get one (free) |
|---|---|---|---|---|
| **NVIDIA** | `NVIDIA_API_KEY` | **Yes** | Scoring, agent team, recaps, council | build.nvidia.com → Get API Key |
| **Groq** | `GROQ_API_KEY` | Recommended | Council, agent team | console.groq.com/keys |
| **Google Gemini** | `GEMINI_API_KEY` | Recommended | Council | aistudio.google.com |
| YouTube Data API | `YOUTUBE_API_KEY` | Optional | Lets the agent team search YouTube for security videos | console.cloud.google.com → enable "YouTube Data API v3" → create a key (restrict it to that API) |
| GitHub token | `GITHUB_TOKEN` | Optional | More GitHub advisory checks per hour (no permissions needed) | github.com → Settings → Developer settings |

Also supported if you have them: xAI, OpenRouter, Mistral (paid) or a local **Ollama** model (unlimited).
Models are written as `provider:model`; ids a provider no longer offers are detected and skipped.

Free plans have daily limits, and each provider has its own terms (NVIDIA's free use, for example, is for
testing and evaluation). Radar tracks every model's daily allowance and paces its work so it lasts until
midnight. The **Health** page shows which models are working, today's budget, and anything that's failing.

## Using it from your phone

Radar is an installable web app, so your phone can be a screen for the Radar running on your computer:
feed, recaps, voice questions and push alerts all work there. The easy, private way is **Tailscale**
(free): only your own devices can reach Radar, and it's never exposed to the internet.

📱 **Step-by-step guide: [docs/phone-setup.md](docs/phone-setup.md)**

The catch: the computer running Radar has to be on and awake. For 24/7 access, run the Docker version
on an always-on machine (a small VPS, Oracle Cloud's free tier, a Raspberry Pi) on your tailnet and
follow the same guide.

## Customise

Everything is in `.env` (see `.env.example` for all options):
- `TIMEZONE`: the daily AI budget resets at your midnight (defaults to `America/Toronto`).
- `EXTRA_FEEDS`, `EXTRA_AI_PACKAGES`: add your own feeds and watched packages. The built-in feed list
  and agency watch are in `radar/config.py` (they include some Canada-focused sources; edit freely).
- `AGENTS_ENABLED=0` turns the web-searching scouts off. `AGENT_TOPICS` changes what they look for.
- `RETENTION_DAYS` (saved stories are kept; `UNSAVE_GRACE_DAYS` after unsaving), `COUNCIL_MIN_RELEVANCE`, `ALERT_MIN_SEVERITY`, model choices and budgets.

## Security design

- **Locked down by default.** Without a strong `APP_PASSWORD` (12+ characters), Radar answers only the
  computer it runs on. Other devices get a "locked" message, so nobody can stumble on an open Radar and
  use your AI keys.
- **Prompt-injection hardening.** All fetched text is wrapped in delimiters and labelled untrusted.
  Models must return strict JSON; every field is clamped and validated before storage. Model output is
  never rendered as HTML (Jinja autoescape + a strict CSP with no inline scripts). Official CVSS
  ratings set a floor a manipulated model can't talk down.
- **Auth.** Constant-time password check, login rate limit (5 attempts per 15 min per IP), HttpOnly /
  SameSite session cookies (Secure over HTTPS), CSRF tokens on every POST.
- **Headers.** CSP, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, HSTS over HTTPS.
- **SSRF protection.** The reader opens URLs from search results (untrusted), so every hop, including
  redirects, is checked, and private, loopback and cloud-metadata addresses are refused.
- **Desktop window isolation.** The Windows app opens in its own browser profile with extensions and
  sync turned off.
- **Sandbox kits** validate package names and versions before they go into Dockerfiles, and run with no
  network, a read-only filesystem, no capabilities, a non-root user and resource limits.

Found a problem? See [SECURITY.md](SECURITY.md).

## Good to know

- **Personal use.** Radar is meant to be run by each person on their own machine, with their own keys.
  It stores article text locally for reading and analysis; don't use it to republish content. The agent
  team reads search-engine result pages (Google News, Bing, DuckDuckGo); those services' terms generally
  don't allow heavy automated use, so keep it to personal volumes or set `AGENTS_ENABLED=0`.
- **AI can be wrong.** Scores, summaries and recaps are produced by AI models. Each story links to its
  sources: check them before acting on anything important.
- **Built with AI assistance.** Much of this code was written together with an AI coding assistant.

## Tests

```bash
pip install pytest time-machine && pytest -q
```
The tests need no network or API keys: every AI call and website is faked. They also run on GitHub for
every push.

## Project layout
```
radar/config.py      settings, feeds, agency watch, watched AI packages, default models
radar/feeds.py       RSS/Atom ingestion (fetched in parallel)
radar/advisories.py  GitHub Advisory DB (AI packages) + CISA KEV
radar/agencies.py    hourly news watch for agencies without a feed
radar/agents.py      agent team: lead, scouts, reader, fact-checker
radar/search.py      search tools + safe page reader (SSRF-guarded)
radar/stories.py     grouping articles into stories, feed order, major updates, scoring priority
radar/dedupe.py      AI duplicate check: merges repeats the headline rules missed
radar/council.py     scoring, update checks, multi-model council, briefing
radar/recap.py       spoken recaps, single-story recaps, questions, past recaps
radar/llm.py         multi-provider client (OpenAI-compatible APIs)
radar/budget.py      daily AI budget: pacing, priorities, midnight reset
radar/webpush.py     Web Push alerts;  radar/notify.py: ntfy alerts
radar/phonealert.py  alerts when Radar runs on the phone itself (Termux:API)
radar/pipeline.py    one refresh cycle;  radar/worker.py: the schedules
radar/web.py         Flask app, auth, API, PWA
radar/desktop.py     Windows tray app
radar/server.py      headless/phone mode (one process, smart stop);  deploy/: server and phone installers
tests/test_radar.py  end-to-end tests (all network faked)
```

## License

[MIT](LICENSE) © 2026 Selab Kakar

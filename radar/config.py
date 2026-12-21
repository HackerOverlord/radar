"""Central configuration. Everything is driven by environment variables (.env)."""
import os
from pathlib import Path

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:  # python-dotenv is optional
    pass

BASE_DIR = Path(__file__).resolve().parent.parent


def _list(name, default=""):
    raw = os.environ.get(name, default)
    return [x.strip() for x in raw.split(",") if x.strip()]


# --- Storage -----------------------------------------------------------------
DB_PATH = os.environ.get("RADAR_DB", str(BASE_DIR / "data" / "radar.db"))
KIT_DIR = os.environ.get("RADAR_KIT_DIR", str(BASE_DIR / "data" / "kits"))

# --- Web / auth --------------------------------------------------------------
SECRET_KEY = os.environ.get("SECRET_KEY", "")
APP_PASSWORD = os.environ.get("APP_PASSWORD", "")
# Set to "1" when served over HTTPS so the session cookie gets the Secure flag
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "0") == "1"
# Token that lets an external cron (e.g. GitHub Actions) trigger a refresh
REFRESH_TOKEN = os.environ.get("REFRESH_TOKEN", "")

# --- Schedule ----------------------------------------------------------------
# RSS feeds are free to poll, so check them often. Be polite: 2 minutes is plenty.
FAST_POLL_MINUTES = max(1, int(os.environ.get("FAST_POLL_MINUTES", "2")))
# GitHub advisories + CISA KEV
REFRESH_MINUTES = int(os.environ.get("REFRESH_MINUTES", "60"))

# --- Radar agent team (searches the internet itself) --------------------------
AGENTS_ENABLED = os.environ.get("AGENTS_ENABLED", "1") == "1"
# How many scout agents work in parallel each sweep
AGENT_COUNT = max(1, min(8, int(os.environ.get("AGENT_COUNT", "4"))))
# Models the agents use, spread across the scouts for variety. Falls back down the list when
# one runs out of daily budget. Add ollama:<model> for a local model with no limits.
AGENT_MODELS = _list("AGENT_MODELS", "nvidia:nvidia/nemotron-3.5-lightning-30b-a3b,groq:openai/gpt-oss-20b,"
                                     "groq:qwen/qwen3.8-27b")
# How often the team *checks* whether it may run. The daily budget decides if it actually does.
AGENT_TICK_MINUTES = max(2, int(os.environ.get("AGENT_TICK_MINUTES", "10")))
# reddit is off by default: Reddit blocks automated access without a paid API account (HTTP 403).
# Add ",reddit" to AGENT_SEARCH_TOOLS in .env to try it anyway.
AGENT_SEARCH_TOOLS = _list("AGENT_SEARCH_TOOLS", "google_news,bing_news,duckduckgo,hackernews,youtube,social")
# Social accounts treated like an established outlet (posts from them are confirmed right away).
# Matching uses the account in the post's URL, so look-alike accounts don't count.
# Format platform:handle -- platforms: x, instagram, threads, linkedin, bluesky, tiktok, mastodon, youtube
TRUSTED_ACCOUNTS = _list("TRUSTED_ACCOUNTS", ",".join([
    # Government / CERTs
    "x:CISAgov", "x:CISACyber", "x:FBI", "x:NCSC", "x:CyberCentre_CA", "linkedin:cisagov",
    # Vendors' security teams
    "x:MsftSecIntel", "x:msftsecresponse", "x:GHSecurityLab", "x:github", "x:Mandiant",
    "x:CrowdStrike", "x:Unit42_Intel", "x:TheDFIRReport", "linkedin:microsoft",
    # AI labs
    "x:OpenAI", "x:AnthropicAI", "x:xai", "x:GoogleDeepMind", "x:GoogleAI", "x:AIatMeta",
    "linkedin:openai", "linkedin:anthropicresearch",
    "x:BSI_Bund", "x:ENISA_EU",
    # More vendor security & threat-intel teams
    "x:TalosSecurity", "x:FortiGuardLabs", "x:ESETresearch", "x:SophosXOps", "x:HuntressLabs",
    "x:SentinelOne", "x:Rapid7", "x:TenableSecurity", "x:kaspersky", "x:wiz_io", "x:Cloudflare",
    "linkedin:cisco", "linkedin:crowdstrike",
    # Big tech & more AI labs (company announcements)
    "x:Microsoft", "x:Google", "x:nvidia", "x:MistralAI", "x:huggingface", "linkedin:google",
    # Journalists / researchers with strong track records
    "x:briankrebs", "x:campuscodi", "x:simonw", "bluesky:simonwillison.net",
]))
EXTRA_TRUSTED_ACCOUNTS = _list("EXTRA_TRUSTED_ACCOUNTS")
# Extra news sites the fact-checker treats as established outlets (the built-in list has ~170)
EXTRA_TRUSTED_DOMAINS = _list("EXTRA_TRUSTED_DOMAINS")

# Social sites searched through DuckDuckGo site: filters (posts appear once search engines index them)
SOCIAL_SEARCH_SITES = _list("SOCIAL_SEARCH_SITES", "x.com,instagram.com,threads.net,linkedin.com,bsky.app,tiktok.com")

# --- YouTube (optional, free key: console.cloud.google.com -> enable "YouTube Data API v3") ---
# Scouts search YouTube for videos from the last 24h (100 quota units per search, 10,000 free per day).
# Each scout searches YouTube once per sweep, and Radar stops at YOUTUBE_DAILY_UNITS.
YOUTUBE_DAILY_UNITS = int(os.environ.get("YOUTUBE_DAILY_UNITS", "9000"))
# Skip videos from channels smaller than this (unless the channel is in your trusted accounts)
YOUTUBE_MIN_SUBSCRIBERS = int(os.environ.get("YOUTUBE_MIN_SUBSCRIBERS", "1000"))
# Channels to follow directly (free RSS, no quota): @handles or UC... channel ids
YOUTUBE_CHANNELS = _list("YOUTUBE_CHANNELS")
AGENT_MAX_STORIES = int(os.environ.get("AGENT_MAX_STORIES", "10"))
AGENT_READ_PAGES = int(os.environ.get("AGENT_READ_PAGES", "8"))
# Extra (free) searches the fact-checker runs to find an established outlet for weakly-sourced stories
AGENT_VERIFY_MAX = int(os.environ.get("AGENT_VERIFY_MAX", "8"))
# Sites the scouts ignore (SEO spam / AI-generated content farms). Add more in .env.
BLOCKED_DOMAINS = set(_list("BLOCKED_DOMAINS", "howl.link")) | set(_list("EXTRA_BLOCKED_DOMAINS"))
MASTODON_HOST = os.environ.get("MASTODON_HOST", "infosec.exchange")
MASTODON_TAGS = _list("MASTODON_TAGS", "aisecurity,promptinjection,llmsecurity,cybersecurity,infosec,vulnerability")
AGENT_TOPICS = os.environ.get(
    "AGENT_TOPICS",
    "AI security (prompt injection, jailbreaks, AI agent and MCP vulnerabilities, model/data leaks, "
    "malicious models, AI supply-chain attacks, AI incidents), major AI developments (new models, AI "
    "assistants/agents and products from OpenAI, Google, Anthropic, xAI, Meta, Microsoft and others, "
    "research breakthroughs, AI policy and regulation), "
    "and major cybersecurity news (zero-days, actively exploited CVEs, big breaches, ransomware, "
    "incidents affecting Canada)",
)

# --- Daily AI budget (resets at local midnight) ---------------------------------
TIMEZONE = os.environ.get("TIMEZONE", "America/Toronto")
# Per-model daily allowance. Set these a bit BELOW your provider's free-tier daily limits.
# Groq free tier (Nov 2026): 200K tokens/day and 1K requests/day per model -> stay a bit under
DEFAULT_DAILY_TOKENS = int(os.environ.get("DEFAULT_DAILY_TOKENS", "190000"))
DEFAULT_DAILY_CALLS = int(os.environ.get("DEFAULT_DAILY_CALLS", "950"))
# Overrides: "provider:model=tokens/calls,..."
MODEL_BUDGETS = {}
for _entry in _list("MODEL_BUDGETS"):
    _spec, _, _vals = _entry.rpartition("=")
    _t, _, _c = _vals.partition("/")
    if _spec and _t.isdigit():
        MODEL_BUDGETS[_spec] = (int(_t), int(_c) if _c.isdigit() else DEFAULT_DAILY_CALLS)
UNLIMITED_MODELS = set(_list("UNLIMITED_MODELS"))  # e.g. a paid key you don't want capped
# Share of each model's budget held back for triage/council of new stories
RESERVE_FRACTION = float(os.environ.get("RESERVE_FRACTION", "0.3"))
# How far ahead of the clock the agents may spend (0.05 = 5% of the day's share)
PACE_SLACK = float(os.environ.get("PACE_SLACK", "0.05"))
# Extra models used for triage/briefings when the main ones are out of budget
FALLBACK_MODELS = _list("FALLBACK_MODELS", "")
# Models that share the everyday work (agent sweeps, scoring) with the main ones, so no single
# provider gets squeezed. Mistral Small has by far the largest free allowance.
SHARED_MODELS = _list("SHARED_MODELS", "nvidia:nvidia/nemotron-3.5-lightning-30b-a3b")
# Deep backup: tried after everything above. Skipped automatically if MISTRAL_API_KEY is empty.
BACKUP_MODELS = _list("BACKUP_MODELS", "nvidia:nvidia/nemotron-3.5-lightning-30b-a3b,nvidia:nvidia/nemotron-3.5-super-vl-120b-a12b")
# Mistral's free plan is huge (per model ~1B tokens/month), so its daily cap is set much higher
# than Groq/Gemini. Override per model with MODEL_BUDGETS as usual.
PROVIDER_BUDGETS = {
    "mistral": (int(os.environ.get("MISTRAL_DAILY_TOKENS", "2000000")),
                int(os.environ.get("MISTRAL_DAILY_CALLS", "3000"))),
    # GitHub Models free use: ~150 requests/day per "low" model, max ~8K tokens in per request
    # Gemini free Flash-Lite: 500 requests/day per model (verified Dec 2026); tokens are not the limit
    "gemini": (int(os.environ.get("GEMINI_DAILY_TOKENS", "5000000")),
               int(os.environ.get("GEMINI_DAILY_CALLS", "480"))),
    # Groq free: 200K tokens and 1,000 requests per day per model (rolling 24 h)
    "groq": (int(os.environ.get("GROQ_DAILY_TOKENS", "190000")),
             int(os.environ.get("GROQ_DAILY_CALLS", "950"))),
    # NVIDIA free endpoints: limited per minute (~40), ~10,000 requests/day per account
    "nvidia": (int(os.environ.get("NVIDIA_DAILY_TOKENS", "30000000")),
               int(os.environ.get("NVIDIA_DAILY_CALLS", "6000"))),
    "github": (int(os.environ.get("GITHUB_MODELS_DAILY_TOKENS", "1500000")),
               int(os.environ.get("GITHUB_MODELS_DAILY_CALLS", "140"))),
}
# GitHub's stronger "high" models allow ~50 requests/day
for _spec in ("github:openai/gpt-4.1", "github:openai/gpt-4o"):
    MODEL_BUDGETS.setdefault(_spec, (600000, 45))
# Write-ups (summaries/tags) for lower-priority stories are paced: by any time of day they may use
# at most (share of day passed + this head start) of a model's budget. Scores are never paced.
WRITEUP_HEADSTART = float(os.environ.get("WRITEUP_HEADSTART", "0.3"))
# Voice recaps (and questions) get their own model so they never use the scoring budget. Falls back to the backup
# and other models at the paced (write-up) level, and to reading the summaries if nothing is free.
RECAP_MODEL = os.environ.get("RECAP_MODEL", "nvidia:nvidia/nemotron-3.5-super-vl-120b-a12b")
RECAP_MAX_STORIES = int(os.environ.get("RECAP_MAX_STORIES", "12"))
# Share of the recap model kept for YOUR recaps and questions: background work may use the rest
RECAP_RESERVE = float(os.environ.get("RECAP_RESERVE", "0.2"))
# Stories at/above this (triage or first opinion) always get the full council before alerting
FULL_COUNCIL_SEVERITY = int(os.environ.get("FULL_COUNCIL_SEVERITY", "7"))

RETENTION_DAYS = int(os.environ.get("RETENTION_DAYS", "45"))
# Saved stories are never cleaned up. Unsave an old one and it stays this many more days before it can be
UNSAVE_GRACE_DAYS = int(os.environ.get("UNSAVE_GRACE_DAYS", "7"))

# --- AI council --------------------------------------------------------------
# Every provider below speaks the OpenAI-compatible /chat/completions API, so
# you can mix Groq, Gemini, xAI Grok, OpenRouter, or a local Ollama server.
PROVIDERS = {
    "groq": {
        "base_url": "https://api.groq.com/openai/v1",
        "key_env": "GROQ_API_KEY",
        "window": "rolling",            # Groq counts the last 24 hours, not since midnight
        "daily_request_headers": True,  # x-ratelimit-*-requests headers are per day (RPD)
        # gpt-oss models "think" before answering; on Groq's small token budget keep that short
        "extra_params": {"openai/gpt-oss": {"reasoning_effort": "low"}},
        "reasoning_headroom": 800,
    },
    "gemini": {
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
        "key_env": "GEMINI_API_KEY",
        "window": "midnight:America/Los_Angeles",  # Gemini quotas reset at midnight Pacific
        "min_gap": 6.5,  # free Flash-Lite: ~10-15 requests/minute per model -> stay under 10
    },
    "xai": {
        "base_url": "https://api.x.ai/v1",
        "key_env": "XAI_API_KEY",
    },
    "openrouter": {
        "base_url": "https://openrouter.ai/api/v1",
        "key_env": "OPENROUTER_API_KEY",
    },
    "mistral": {
        "base_url": "https://api.mistral.ai/v1",
        "key_env": "MISTRAL_API_KEY",
        "min_gap": 1.1,  # free plan: 1 request per second
    },
    "nvidia": {  # build.nvidia.com free endpoints: ~40 requests/minute per ACCOUNT, no daily token cap
        "base_url": "https://integrate.api.nvidia.com/v1",
        "key_env": "NVIDIA_API_KEY",
        "window": "rolling",
        "min_gap": 1.7,             # stay under ~40 requests/minute...
        "gap_scope": "provider",    # ...shared by ALL NVIDIA models, not per model
        "reasoning_headroom": 6000,  # Nemotron "thinks" before answering: room for that (no token cap here)
        "timeout": 150,             # thinking takes longer than a plain answer
        "bulk": True,               # the big pool: high-volume work goes here first
    },
    "github": {  # retired by GitHub on 2026-07-30 (endpoint now just answers "OK"); kept so old .env files don't break
        "base_url": "https://models.github.ai/inference",
        "key_env": "GITHUB_MODELS_TOKEN",
        "window": "rolling",
    },
    "ollama": {
        "base_url": os.environ.get("OLLAMA_URL", "http://localhost:11434/v1"),
        "key_env": "",  # no key needed
    },
}

# Model used for cheap, fast bulk triage ("provider:model")
TRIAGE_MODEL = os.environ.get("TRIAGE_MODEL", "nvidia:nvidia/nemotron-3.5-lightning-30b-a3b")

# The council: several different models that each analyse important stories.
COUNCIL_MODELS = _list(
    "COUNCIL_MODELS",
    "nvidia:nvidia/nemotron-3.5-super-vl-120b-a12b,gemini:gemini-3.5-flash-lite,groq:openai/gpt-oss-120b",
)

# Only stories with triage relevance >= this go to the council
COUNCIL_MIN_RELEVANCE = int(os.environ.get("COUNCIL_MIN_RELEVANCE", "6"))
# Cap per cycle to stay inside free-tier rate limits
COUNCIL_MAX_ITEMS = int(os.environ.get("COUNCIL_MAX_ITEMS", "12"))
TRIAGE_BATCH = int(os.environ.get("TRIAGE_BATCH", "10"))
# After scoring, ask the AI whether a new story card is really a repeat of a recent story (see dedupe.py)
DEDUPE_ENABLED = os.environ.get("DEDUPE_ENABLED", "1") == "1"

# --- Alerts (optional) -------------------------------------------------------
# Install the free "ntfy" app on your phone and subscribe to this topic.
NTFY_SERVER = os.environ.get("NTFY_SERVER", "https://ntfy.sh")
NTFY_TOPIC = os.environ.get("NTFY_TOPIC", "")
ALERT_MIN_SEVERITY = int(os.environ.get("ALERT_MIN_SEVERITY", "8"))

# --- Sources -----------------------------------------------------------------
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")  # optional, raises rate limit
USER_AGENT = "RadarNewsBot/1.0 (personal security news aggregator)"

FEEDS = [
    # Cybersecurity
    {"name": "The Hacker News", "url": "https://feeds.feedburner.com/TheHackersNews", "kind": "security"},
    {"name": "BleepingComputer", "url": "https://www.bleepingcomputer.com/feed/", "kind": "security"},
    {"name": "Krebs on Security", "url": "https://krebsonsecurity.com/feed/", "kind": "security"},
    {"name": "Dark Reading", "url": "https://www.darkreading.com/rss.xml", "kind": "security"},
    {"name": "SecurityWeek", "url": "https://www.securityweek.com/feed/", "kind": "security"},
    {"name": "The Record", "url": "https://therecord.media/feed", "kind": "security"},
    {"name": "Schneier on Security", "url": "https://www.schneier.com/feed/atom/", "kind": "security"},
    {"name": "Ars Technica Security", "url": "https://arstechnica.com/security/feed/", "kind": "security"},
    {"name": "The Register Security", "url": "https://www.theregister.com/security/headlines.atom", "kind": "security"},
    {"name": "CyberScoop", "url": "https://cyberscoop.com/feed/", "kind": "security"},
    {"name": "SecurityAffairs", "url": "https://securityaffairs.com/feed", "kind": "security"},
    # Threat research: where many stories break before the news sites write them up
    {"name": "Unit 42", "url": "https://unit42.paloaltonetworks.com/feed/", "kind": "security"},
    {"name": "Microsoft Security", "url": "https://www.microsoft.com/en-us/security/blog/feed/", "kind": "security"},
    {"name": "CISA Advisories", "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml", "kind": "security"},
    {"name": "Canadian Centre for Cyber Security", "url": "https://www.cyber.gc.ca/api/cccs/rss/v1/get?feed=alerts_advisories&lang=en", "kind": "security"},
    # CBC's "Technology & Science" also carries weather, space and climate: "general" keeps only AI/cyber stories
    {"name": "CBC Technology", "url": "https://www.cbc.ca/webfeed/rss/rss-technology", "kind": "general"},
    # Global News: Canadian national news (cyberattacks on Ottawa, banks, breaches...) and its tech section.
    # "general": only the stories that mention AI or cyber topics are kept.
    {"name": "Global News", "url": "https://globalnews.ca/canada/feed/", "kind": "general"},
    {"name": "Global News Tech", "url": "https://globalnews.ca/tech/feed/", "kind": "general"},
    {"name": "CTV News", "url": "https://www.ctvnews.ca/arc/outboundfeeds/rss/category/canada/?outputType=xml", "kind": "general"},
    # More government cyber agencies (official feeds; everything they publish is cyber)
    {"name": "UK NCSC", "url": "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml", "kind": "security"},
    # Australia's ACSC isn't listed: cyber.gov.au hangs up on every automated request (even ones that look
    # like a browser), and a Google News search for it pulled in unrelated stories. Its big alerts still
    # reach Radar through news coverage and the agent team.
    {"name": "CERT/CC Vulnerability Notes", "url": "https://www.kb.cert.org/vulfeed/", "kind": "security"},
    {"name": "FBI IC3 Industry Alerts", "url": "https://www.ic3.gov/CSA/RSS", "kind": "security"},
    {"name": "NIST Cybersecurity Insights", "url": "https://www.nist.gov/blogs/cybersecurity-insights/rss.xml", "kind": "security"},
    # AI
    {"name": "Simon Willison", "url": "https://simonwillison.net/atom/everything/", "kind": "ai"},
    {"name": "Ars Technica AI", "url": "https://arstechnica.com/ai/feed/", "kind": "ai"},
    {"name": "The Verge AI", "url": "https://www.theverge.com/rss/ai-artificial-intelligence/index.xml", "kind": "ai"},
    {"name": "TechCrunch AI", "url": "https://techcrunch.com/category/artificial-intelligence/feed/", "kind": "ai"},
    {"name": "Embrace The Red", "url": "https://embracethered.com/blog/index.xml", "kind": "ai"},
]
# Add your own feeds without editing code: EXTRA_FEEDS="Name|url|kind,Name2|url2|ai"
for _entry in _list("EXTRA_FEEDS"):
    _parts = _entry.split("|")
    if len(_parts) >= 2:
        FEEDS.append({"name": _parts[0], "url": _parts[1],
                      "kind": _parts[2] if len(_parts) > 2 else "security"})

# AI / ML packages watched in the GitHub Advisory Database (ecosystem, package)
AI_PACKAGES = [
    ("pip", "langchain"), ("pip", "langchain-core"), ("pip", "langchain-community"),
    ("pip", "llama-index"), ("pip", "llama-index-core"), ("pip", "transformers"),
    ("pip", "vllm"), ("pip", "gradio"), ("pip", "mlflow"), ("pip", "torch"),
    ("pip", "keras"), ("pip", "openai"), ("pip", "litellm"), ("pip", "haystack-ai"),
    ("pip", "ray"), ("pip", "bentoml"), ("pip", "onnx"), ("pip", "lmdeploy"),
    ("pip", "mcp"), ("pip", "crewai"), ("pip", "autogen-agentchat"), ("pip", "sglang"),
    ("pip", "open-webui"), ("pip", "langflow"), ("pip", "dify-client"),
    ("npm", "langchain"), ("npm", "@langchain/core"), ("npm", "ai"),
    ("npm", "@modelcontextprotocol/sdk"), ("npm", "n8n"), ("npm", "flowise"),
    ("go", "github.com/ollama/ollama"),
]
AI_PACKAGES += [tuple(p.split(":", 1)) for p in _list("EXTRA_AI_PACKAGES") if ":" in p]

# Agencies with no usable feed: Radar searches the news for them every hour (no AI needed).
# Only results that name the agency AND are about cybersecurity or AI security are kept.
# Format: (label, search, words the result must mention; any one is enough)
AGENCY_WATCH = [
    ("NSA", 'NSA (cybersecurity OR advisory OR "information sheet" OR hackers)',
     ["nsa", "national security agency"]),
    ("FBI", "FBI (cyber OR ransomware OR hackers OR malware OR warns)", ["fbi"]),
    ("ENISA", "ENISA cybersecurity", ["enisa"]),
    ("UK AI Security Institute", '"AI Security Institute"', ["ai security institute", "aisi"]),
    ("US CAISI (NIST)", '"Center for AI Standards and Innovation" OR CAISI', ["caisi", "center for ai standards"]),
    ("Europol", "Europol (cybercrime OR ransomware OR botnet OR hackers)", ["europol"]),
    ("Germany BSI", "BSI Germany (cybersecurity OR warns OR vulnerability)", ["bsi"]),
]
# What counts as in scope for the agency watch (on top of the AI-security words)
AGENCY_SCOPE_WORDS = [   # (SECURITY_KEYWORDS is added further down, once it's defined)
    "cyber", "hack", "hacker", "hackers", "hacking", "advisory", "threat", "attack", "espionage", "intrusion",
    "security", "spyware", "infostealer", "credential", "ddos", "encryption", "post-quantum", "quantum",
    "ai model", "frontier ai", "ai safety", "ai security", "jailbreak", "prompt injection", "red team",
]

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

AI_KEYWORDS = [
    "ai", "llm", "gpt", "chatgpt", "claude", "gemini", "openai", "anthropic",
    "copilot", "machine learning", "model", "prompt injection", "jailbreak",
    "agent", "agentic", "deepfake", "hugging face", "langchain", "mcp",
    "neural", "generative", "diffusion", "llama", "mistral", "deepseek", "grok",
]
SECURITY_KEYWORDS = [
    "cve", "vulnerability", "exploit", "zero-day", "0-day", "ransomware",
    "breach", "malware", "phishing", "rce", "patch", "backdoor", "apt",
    "supply chain", "leak", "botnet", "cisa", "kev", "data exposure",
]
AGENCY_SCOPE_WORDS = SECURITY_KEYWORDS + AGENCY_SCOPE_WORDS

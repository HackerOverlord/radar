"""Smarter search for the Radar feed.

* Every word must appear somewhere (title, summary, article text, tags or source), in any order.
* "Quoted phrases" are matched exactly.
* Words are expanded with related terms: "hack" also finds breach / compromised / intrusion,
  "ai" also finds LLM / ChatGPT / Gemini..., "bug" also finds vulnerability / flaw / CVE.
* Simple word endings are handled: "exploits" / "exploited" / "exploiting" match "exploit".
* A story group matches if ANY of its articles matches, so you find the story even when the words
  are only in an older article of the thread.
"""
import re

SYNONYMS = [
    {"hack", "hacked", "hacker", "hackers", "breach", "breached", "compromise", "compromised", "intrusion",
     "cyberattack", "attack"},
    {"ai", "llm", "llms", "chatgpt", "gemini", "claude", "copilot", "grok", "genai", "generative",
     "machine learning", "language model"},
    {"bug", "vulnerability", "vulnerabilities", "flaw", "flaws", "cve", "weakness"},
    {"exploit", "exploited", "exploitation", "zero-day", "0-day", "zeroday"},
    {"leak", "leaked", "exposed", "exposure", "data breach"},
    {"ransomware", "extortion", "encrypt"},
    {"malware", "trojan", "infostealer", "stealer", "backdoor", "botnet", "spyware"},
    {"phishing", "scam", "smishing", "fraud"},
    {"patch", "patched", "update", "fix", "fixed"},
    {"prompt injection", "jailbreak", "jailbroken"},
    {"agent", "agents", "agentic", "mcp"},
    {"deepfake", "deepfakes", "voice clone", "synthetic media"},
    {"canada", "canadian", "ontario", "toronto", "quebec", "ottawa"},
    {"government", "federal", "agency", "regulator", "regulation", "law", "policy"},
]
_INDEX = {}
for group in SYNONYMS:
    for w in group:
        _INDEX.setdefault(w, set()).update(group)

MAX_ALTERNATIVES = 16


def _stem(word):
    for suffix in ("ing", "ed", "es", "s"):
        if len(word) > len(suffix) + 3 and word.endswith(suffix):
            return word[: -len(suffix)]
    return word


def parse(q):
    """'"prompt injection" microsoft hack' -> [['prompt injection', 'jailbreak', ...], ['microsoft'], ['hack', 'breach', ...]]"""
    q = (q or "").strip()[:200]
    phrases = re.findall(r'"([^"]+)"', q)
    rest = re.sub(r'"[^"]*"', " ", q)
    terms = [p.strip().lower() for p in phrases if p.strip()] + \
            [w.lower() for w in re.findall(r"[\w.+#@-]+", rest) if len(w) > 1 or w.isdigit()]
    groups = []
    for t in terms[:8]:
        alts = {t}
        alts |= _INDEX.get(t, set())
        stem = _stem(t)
        alts.add(stem)
        alts |= _INDEX.get(stem, set())
        # short words like "ai" must match as whole words, or they'd hit "said", "email", "maintain"
        groups.append(sorted(alts, key=lambda a: (a != t, a))[:MAX_ALTERNATIVES])
    return groups


FIELDS = ("title", "summary", "content", "tags", "source")


def _word_clause(alias, alt, args):
    cols = [f"COALESCE({alias}.{c}, '')" for c in FIELDS]
    hay = " || ' ' || ".join(cols)
    if len(alt) <= 3 and alt.isalnum():
        # whole-word match for short terms: pad with spaces and look for " ai " / " ai-" / " ai," etc.
        padded = f"(' ' || LOWER({hay}) || ' ')"
        parts = []
        for left in (" ", "(", "-", "/"):
            for right in (" ", ",", ".", ":", "-", "'", ")", "/", "?"):
                parts.append(f"{padded} LIKE ?")
                args.append(f"%{left}{alt}{right}%")
        return "(" + " OR ".join(parts) + ")"
    args.append(f"%{alt}%")
    return f"(LOWER({hay}) LIKE ?)"


def clause(q, alias="items"):
    """SQL condition (and args) matching items whose story group contains the query."""
    groups = parse(q)
    if not groups:
        return None, []
    args, ands = [], []
    for alts in groups:
        ands.append("(" + " OR ".join(_word_clause("m", a, args) for a in alts) + ")")
    inner = " AND ".join(ands)
    sql = (f"({alias}.id IN (SELECT m.id FROM items m WHERE {inner}) OR "
           f"{alias}.cluster_id IN (SELECT m.cluster_id FROM items m WHERE m.cluster_id IS NOT NULL AND {inner}))")
    return sql, args + args


def explain(q):
    """Human-readable version, e.g. 'hack (or breach, compromised…) + microsoft'"""
    out = []
    for alts in parse(q):
        main, extra = alts[0], [a for a in alts[1:] if a != alts[0]][:3]
        out.append(main + (f" (or {', '.join(extra)}…)" if extra else ""))
    return " + ".join(out)

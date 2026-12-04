"""GitHub Advisory Database (AI/ML packages) + CISA Known Exploited Vulnerabilities."""
import re
from datetime import datetime, timedelta, timezone

import requests

from . import config, health

GH_API = "https://api.github.com/advisories"
SEVERITY_MAP = {"critical": 9, "high": 7, "moderate": 5, "medium": 5, "low": 3}
AI_TEXT_RE = re.compile(
    r"\b(llm|large language model|prompt injection|langchain|llama|openai|anthropic|"
    r"hugging ?face|transformers|model context protocol|mcp server|ai agent|agentic|"
    r"inference server|vector (store|database)|embedding|ollama|gradio|mlflow)\b",
    re.I,
)


def _gh_headers():
    h = {"Accept": "application/vnd.github+json", "User-Agent": config.USER_AGENT,
         "X-GitHub-Api-Version": "2022-11-28"}
    if config.GITHUB_TOKEN:
        h["Authorization"] = f"Bearer {config.GITHUB_TOKEN}"
    return h


def _first_patched(v):
    fp = v.get("first_patched_version")
    if isinstance(fp, dict):
        return fp.get("identifier")
    return fp


def _refs(adv):
    refs = adv.get("references") or []
    return [r["url"] if isinstance(r, dict) else r for r in refs]


def normalise_advisory(adv):
    """Turn a GitHub global advisory JSON object into our item dict + extra details."""
    watched = {(e.lower(), p.lower()) for e, p in config.AI_PACKAGES}
    vulns = []
    for v in adv.get("vulnerabilities") or []:
        pkg = v.get("package") or {}
        vulns.append({
            "ecosystem": (pkg.get("ecosystem") or "").lower(),
            "package": pkg.get("name") or "",
            "vulnerable_range": v.get("vulnerable_version_range") or "",
            "first_patched": _first_patched(v),
            "vulnerable_functions": v.get("vulnerable_functions") or [],
        })
    text = f"{adv.get('summary', '')} {adv.get('description', '')}"
    is_watched = any((x["ecosystem"], x["package"].lower()) in watched for x in vulns)
    if not is_watched and not AI_TEXT_RE.search(text):
        return None

    cvss = adv.get("cvss") or {}
    sev = SEVERITY_MAP.get((adv.get("severity") or "").lower(), 5)
    if cvss.get("score"):
        sev = max(sev, round(float(cvss["score"])))
    ghsa = adv.get("ghsa_id")
    pkgs = ", ".join(sorted({x["package"] for x in vulns})) or "unknown package"
    return {
        "uid": ghsa,
        "kind": "advisory",
        "source": "GitHub Advisory DB",
        "title": f"[{pkgs}] {adv.get('summary') or ghsa}",
        "url": adv.get("html_url") or f"https://github.com/advisories/{ghsa}",
        "content": (adv.get("description") or "")[:4000],
        "published": adv.get("published_at"),
        "category": "ai-security",
        "severity": min(sev, 10),
        "extra": {
            "ghsa_id": ghsa,
            "cve_id": adv.get("cve_id"),
            "severity_label": adv.get("severity"),
            "cvss": cvss.get("score"),
            "cvss_vector": cvss.get("vector_string"),
            "cwes": [c.get("cwe_id") + " " + (c.get("name") or "") for c in (adv.get("cwes") or []) if c.get("cwe_id")],
            "vulnerabilities": vulns,
            "references": _refs(adv),
            "source_code_location": adv.get("source_code_location"),
            "watched_package": is_watched,
        },
    }


def fetch_github_advisories(log, session=None):
    s = session or requests
    out = []
    for eco in sorted({e for e, _ in config.AI_PACKAGES}):
        try:
            r = s.get(GH_API, headers=_gh_headers(), timeout=25, params={
                "ecosystem": eco, "per_page": 100, "sort": "published", "direction": "desc",
            })
            r.raise_for_status()
            found = [a for a in (normalise_advisory(x) for x in r.json()) if a]
            out += found
            log(f"ghsa ok   {eco}: {len(found)} AI-related of {len(r.json())}")
            health.source_ok(f"advisories:GitHub {eco}")
        except Exception as exc:
            log(f"ghsa FAIL {eco}: {exc.__class__.__name__}: {str(exc)[:120]}")
            health.source_fail(f"advisories:GitHub {eco}", f"{exc.__class__.__name__}: {str(exc)[:150]}")
    return out


def normalise_kev(v):
    return {
        "uid": f"KEV:{v['cveID']}",
        "kind": "kev",
        "source": "CISA KEV",
        "title": f"Actively exploited: {v['cveID']} — {v.get('vendorProject', '')} {v.get('product', '')}: {v.get('vulnerabilityName', '')}",
        "url": f"https://nvd.nist.gov/vuln/detail/{v['cveID']}",
        "content": f"{v.get('shortDescription', '')} Required action: {v.get('requiredAction', '')} "
                   f"Due: {v.get('dueDate', '')}. Ransomware use: {v.get('knownRansomwareCampaignUse', 'Unknown')}.",
        "published": f"{v.get('dateAdded')}T00:00:00+00:00" if v.get("dateAdded") else None,
        "category": "kev",
        "severity": 9 if v.get("knownRansomwareCampaignUse") == "Known" else 8,
        "extra": {"cve_id": v["cveID"], "vendor": v.get("vendorProject"),
                  "product": v.get("product"), "due": v.get("dueDate"),
                  "notes": v.get("notes")},
    }


def fetch_kev(log, days=14, session=None):
    s = session or requests
    try:
        r = s.get(config.CISA_KEV_URL, timeout=30, headers={"User-Agent": config.USER_AGENT})
        r.raise_for_status()
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).date().isoformat()
        recent = [v for v in r.json().get("vulnerabilities", []) if v.get("dateAdded", "") >= cutoff]
        log(f"kev ok    {len(recent)} added in last {days} days")
        health.source_ok("advisories:CISA KEV")
        return [normalise_kev(v) for v in recent]
    except Exception as exc:
        log(f"kev FAIL  {exc.__class__.__name__}: {str(exc)[:120]}")
        health.source_fail("advisories:CISA KEV", f"{exc.__class__.__name__}: {str(exc)[:150]}")
        return []

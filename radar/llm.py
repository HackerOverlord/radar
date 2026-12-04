"""Tiny multi-provider client for OpenAI-compatible chat APIs (Groq, Gemini, Mistral, xAI, OpenRouter, Ollama)."""
import json
import os
import re
import time

import requests

from . import budget, config

_available_cache = {}


class LLMError(Exception):
    pass


class OutOfBudget(LLMError):
    """The daily budget (or pacing) says this model can't be used right now."""


def split_spec(spec):
    """'groq:openai/gpt-oss-120b' -> ('groq', 'openai/gpt-oss-120b')"""
    provider, _, model = spec.partition(":")
    if not model:
        raise ValueError(f"Model spec must look like provider:model, got {spec!r}")
    if provider not in config.PROVIDERS:
        raise ValueError(f"Unknown provider {provider!r}")
    return provider, model


def provider_key(provider):
    env = config.PROVIDERS[provider]["key_env"]
    return os.environ.get(env, "") if env else "local"


def is_configured(spec):
    try:
        provider, _ = split_spec(spec)
    except ValueError:
        return False
    return bool(provider_key(provider))


def _headers(provider):
    key = provider_key(provider)
    h = {"Content-Type": "application/json"}
    if key and key != "local":
        h["Authorization"] = f"Bearer {key}"
    if provider == "openrouter":
        h["X-Title"] = "Radar"
    return h


def available_models(provider):
    """Ask the provider which models exist, so deprecated ones are skipped automatically."""
    if provider in _available_cache and time.time() - _available_cache[provider][0] < 6 * 3600:
        return _available_cache[provider][1]
    base = config.PROVIDERS[provider]["base_url"]
    try:
        r = requests.get(f"{base}/models", headers=_headers(provider), timeout=15)
        r.raise_for_status()
        ids = set()
        for m in r.json().get("data", []):
            mid = m.get("id", "")
            ids.add(mid)
            ids.add(mid.removeprefix("models/"))  # Gemini prefixes ids with models/
        _available_cache[provider] = (time.time(), ids)
        return ids
    except Exception:
        return None  # unknown -> don't filter


def usable(specs, log=lambda *_: None):
    out = []
    for spec in specs:
        if not is_configured(spec):
            log(f"llm skip  {spec}: no API key configured")
            continue
        provider, model = split_spec(spec)
        avail = available_models(provider)
        if avail is not None and model not in avail:
            log(f"llm skip  {spec}: provider says this model is not available (deprecated?)")
            continue
        out.append(spec)
    return out


JSON_BLOCK_RE = re.compile(r"\{.*\}|\[.*\]", re.S)


def extract_json(text):
    if not text:
        raise LLMError("empty response")
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.S)  # reasoning models
    text = re.sub(r"^```(?:json)?|```$", "", text.strip(), flags=re.M).strip()
    try:
        return json.loads(text)
    except ValueError:
        m = JSON_BLOCK_RE.search(text)
        if m:
            try:
                return json.loads(m.group(0))
            except ValueError:
                pass
    raise LLMError(f"could not parse JSON from model output: {text[:200]!r}")


def estimate_tokens(system, user, max_tokens):
    return (len(system) + len(user)) // 4 + max_tokens // 2


# --- per-minute throttle ---------------------------------------------------------------
# Free tiers limit tokens PER MINUTE as well as per day (Groq free: a few thousand tokens/min
# per model). Several agents firing at once blow through that in seconds. So calls to the same
# model are queued one at a time, and we wait out the provider's per-minute window instead of
# failing.
import threading
from collections import defaultdict

_BASE_KEYS = {"model", "messages", "temperature", "max_tokens", "response_format"}
_refused_params = set()  # (spec, param) a provider rejected: never sent again
_model_locks = defaultdict(threading.Lock)
_gate_locks = defaultdict(threading.Lock)
_next_ok = {}
MAX_THROTTLE_WAIT = 75  # seconds; longer than this -> hand the job to another model


def _reserve_slot(spec):
    """Providers with a requests-per-minute limit get evenly spaced calls. For NVIDIA the limit is
    per ACCOUNT, so all its models share one queue of time slots. Returns seconds to wait, or None
    if the queue is too long (then another model takes the job)."""
    provider = spec.partition(":")[0]
    p = config.PROVIDERS.get(provider, {})
    gap = p.get("min_gap")
    if not gap:
        return 0.0
    key = provider if p.get("gap_scope") == "provider" else spec
    with _gate_locks[key]:
        now = time.time()
        slot = max(now, _next_ok.get(("gate", key), 0))
        if slot - now > MAX_THROTTLE_WAIT:
            return None
        _next_ok[("gate", key)] = slot + gap
        return slot - now


# Which job a call belongs to (for the "AI work by job" table on Health), from its system prompt
_JOBS = []


def tag_job(prompt_prefix, job):
    _JOBS.append((prompt_prefix[:60], job))


def job_for(system):
    for prefix, job in _JOBS:
        if system.startswith(prefix):
            return job
    return "other"


def _parse_wait(text):
    """'try again in 1m2.5s' / '7.66s' / '450ms' -> seconds"""
    m = re.search(r"(?:try again|retry) in ((?:[\d.]+(?:ms|h|m|s))+)", text or "", re.I)
    raw = m.group(1) if m else (text or "")
    total = 0.0
    for num, unit in re.findall(r"([\d.]+)(ms|h|m|s)", raw):
        total += float(num) * {"h": 3600, "m": 60, "s": 1, "ms": 0.001}[unit]
    return total or None


def _learn_minute_window(spec, headers, upcoming_est):
    """If the provider says the per-minute token window is nearly empty, wait for its reset."""
    rem = headers.get("x-ratelimit-remaining-tokens")
    if rem is not None and str(rem).isdigit() and int(rem) < upcoming_est:
        wait = _parse_wait(headers.get("x-ratelimit-reset-tokens")) or 15
        _next_ok[spec] = time.time() + wait


def chat(spec, system, user, json_mode=True, temperature=0.2, max_tokens=1800, retries=3, priority="high"):
    est = estimate_tokens(system, user, max_tokens)
    if not budget.allow(spec, est, priority):
        raise OutOfBudget(f"{spec}: daily budget/pacing says wait")
    with _model_locks[spec]:  # one call per model at a time
        wait = _next_ok.get(spec, 0) - time.time()
        if wait > MAX_THROTTLE_WAIT:
            raise OutOfBudget(f"{spec}: per-minute limit, free again in {int(wait)}s")
        if wait > 0:
            time.sleep(wait)
        slot = _reserve_slot(spec)
        if slot is None:
            raise OutOfBudget(f"{spec}: requests-per-minute queue is full right now")
        if slot > 0:
            time.sleep(slot)
        try:
            return _chat_unlocked(spec, system, user, json_mode, temperature, max_tokens, retries, est, priority)
        except OutOfBudget:
            raise
        except LLMError as exc:
            from . import health
            health.count(f"llmerr:{spec}")
            budget.note_error(spec, str(exc))   # the latest reason is shown under the model on Health
            raise


def _chat_unlocked(spec, system, user, json_mode, temperature, max_tokens, retries, est, priority="high"):
    provider, model = split_spec(spec)
    base = config.PROVIDERS[provider]["base_url"]
    payload = {
        "model": model,
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        "temperature": temperature,
        # reasoning models spend tokens thinking before the answer: add room so the answer isn't cut off
        "max_tokens": max_tokens + int(config.PROVIDERS[provider].get("reasoning_headroom", 0)),
    }
    if json_mode:
        payload["response_format"] = {"type": "json_object"}
    # provider-specific extras (e.g. Groq gpt-oss: reasoning_effort=low), unless the provider refused them
    for prefix, extra in (config.PROVIDERS[provider].get("extra_params") or {}).items():
        if model.startswith(prefix):
            payload.update({k: v for k, v in extra.items() if (spec, k) not in _refused_params})
    grew = False  # reply allowance already enlarged once after a reply ran out of room

    for attempt in range(retries + 1):
        try:
            r = requests.post(f"{base}/chat/completions", headers=_headers(provider),
                              json=payload, timeout=config.PROVIDERS[provider].get("timeout", 90))
        except requests.RequestException as exc:
            if attempt < retries:
                time.sleep(3 * (attempt + 1))
                continue
            raise LLMError(f"{spec}: network error {exc}") from exc

        if r.status_code == 429:
            text = r.text or ""
            try:
                wait = float(r.headers.get("retry-after") or 0) or _parse_wait(text) or 15
            except ValueError:
                wait = _parse_wait(text) or 15
            daily = re.search(r"per ?day|\(TPD\)|\(RPD\)", text, re.I)  # Groq + Gemini ("PerDay")
            if daily:
                budget.sync_from_error(spec, text)  # trust the provider's own numbers from now on
            if daily or wait > MAX_THROTTLE_WAIT:
                # The day's quota is gone (or a long cooldown): park this model, others take over
                if daily:
                    pause = budget.seconds_to_reset(spec) or max(wait, 300)  # calendar day: until reset
                    if budget.window(spec) == "rolling":
                        pause = max(wait, 300)  # rolling day: until the provider says it frees up
                    budget.park(spec, pause, f"daily limit reached: {_short(text)}")
                else:
                    budget.park(spec, max(wait, 300), f"rate limited for {int(wait)}s: {_short(text)}")
                raise OutOfBudget(f"{spec}: rate limited, parked")
            if attempt >= retries:
                _next_ok[spec] = time.time() + wait
                raise OutOfBudget(f"{spec}: per-minute limit, still busy after {retries} retries")
            time.sleep(wait + 0.5)  # per-minute window: just wait it out and retry
            continue
        if r.status_code == 400:
            refused = [k for k in list(payload) if k not in _BASE_KEYS and k in (r.text or "")]
            if refused:  # a provider that doesn't know an optional setting: drop it from now on
                for k in refused:
                    payload.pop(k, None)
                    _refused_params.add((spec, k))
                continue
            if json_mode and "response_format" in payload:
                payload.pop("response_format")  # some models don't support JSON mode
                continue
        if r.status_code >= 400:
            if r.status_code in (401, 402, 403, 404):
                # The provider refuses this model outright (bad key, no plan/payment, model name):
                # retrying won't help. Pause the model and show the provider's reason on Health.
                what = {401: "API key rejected", 402: "needs a paid plan", 403: "not allowed on this plan",
                        404: "model not found"}[r.status_code]
                budget.park(spec, 3600 if r.status_code != 404 else 1800,
                            f"provider error {r.status_code} ({what}): {_short(r.text)}")
            raise LLMError(f"{spec}: HTTP {r.status_code} {r.text[:200]}")

        try:
            body = r.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            # Not the usual OpenAI-style JSON (e.g. a plain-text answer): use the text itself
            body = {"choices": [{"message": {"content": r.text or ""}}]}
        usage = body.get("usage") or {}
        budget.record(spec, usage.get("total_tokens") or est, priority, job=job_for(system))
        budget.note_headers(spec, r.headers)
        _learn_minute_window(spec, r.headers, est)
        choice = (body.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        content = (msg.get("content") or "").strip()
        if not content:
            thinking = (msg.get("reasoning_content") or msg.get("reasoning") or "")
            ran_out = choice.get("finish_reason") == "length"
            if ran_out and not grew and attempt < retries:
                # The model spent its whole reply allowance thinking: try once more with double the room
                grew = True
                payload["max_tokens"] = min(int(payload["max_tokens"] * 2) + 2000, 16000)
                continue
            if json_mode and thinking:
                try:  # sometimes the answer ends up at the end of the "thinking" text
                    return extract_json(thinking[-6000:])
                except LLMError:
                    pass
            r_tok = ((usage.get("completion_tokens_details") or {}).get("reasoning_tokens"))
            why = ("ran out of room while thinking" if ran_out else f"stopped: {choice.get('finish_reason') or 'unknown'}")
            raise LLMError(f"{spec}: empty response ({why}"
                           + (f" after {r_tok:,} thinking tokens" if isinstance(r_tok, int) else "")
                           + f", allowance {payload['max_tokens']:,})")
        return extract_json(content) if json_mode else content
    raise LLMError(f"{spec}: gave up after retries")


def _short(text):
    """The useful part of a provider error, for the Team/Health pages."""
    try:
        msg = json.loads(text).get("error", {})
        msg = msg.get("message") if isinstance(msg, dict) else str(msg)
    except (ValueError, AttributeError):
        msg = text
    msg = re.sub(r"\s+", " ", str(msg or text))
    msg = re.sub(r"in organization `[^`]+` ", "", msg)  # don't show account ids
    return msg[:220]


def as_dict(data, list_key=None):
    """Models don't always follow the requested JSON shape. Gemini sometimes returns a bare list
    ([...]) instead of {"stories": [...]}, or wraps one object in a list. Normalise so callers can
    always use .get() safely."""
    if isinstance(data, dict):
        if list_key and list_key not in data:
            # {"results": [...]} or similar: take the first list value
            lists = [v for v in data.values() if isinstance(v, list)]
            if lists:
                return {**data, list_key: lists[0]}
        return data
    if isinstance(data, list):
        if list_key:
            return {list_key: data}
        dicts = [d for d in data if isinstance(d, dict)]
        return dicts[0] if dicts else {}
    return {}


def chat_any(specs, system, user, priority="high", log=lambda *_: None, share=True, **kw):
    """Try models until one has budget and answers. Returns (spec, result).
    With share=True the list is re-ordered so models with plenty of room go first (load sharing)."""
    errors = []
    for spec in (budget.rank(list(specs), priority) if share and len(specs) > 1 else specs):
        try:
            return spec, chat(spec, system, user, priority=priority, **kw)
        except OutOfBudget as exc:
            errors.append(str(exc))
        except LLMError as exc:
            errors.append(str(exc))
            log(f"  model {spec} failed, trying next: {str(exc)[:120]}")
    raise OutOfBudget("; ".join(errors) or "no models configured")

"""What a reply with the person's OWN key cost, for the app's cost line (Kryex Chat).

Two kinds of money, never mixed (the desktop's price_book.py and stream.js applyTurnCost use the same split):
  * billed -- OpenRouter says what each call cost (usage.cost, in dollars, net of cache discounts): shown exactly;
  * calculated -- a provider that sends no cost (Anthropic, OpenAI, Google Gemini, DeepSeek, Mistral, xAI, Cohere,
    Perplexity): the exact tokens the provider returned (fresh input, cache reads, cache writes, output) times that
    model's public list price. OpenRouter sells these models at the provider's own list price, so its public model list
    (gateway._openrouter_catalogue, refreshed every 6 h, never blocking) doubles as the price list. Shown as "≈".
Never a guess: a host that sets its own prices (Groq, Together, Fireworks, DeepInfra, Cerebras, NVIDIA), a model the
list doesn't have, or a price marked variable -> no figure (the call counts as unpriced and the amount shows a "+").
"""
from __future__ import annotations

import re

# The provider's own API -> OpenRouter's id prefix for that vendor (first-party list prices only).
PREFIX = {"anthropic": "anthropic/", "openai": "openai/", "gemini": "google/", "deepseek": "deepseek/",
          "mistral": "mistralai/", "xai": "x-ai/", "cohere": "cohere/", "perplexity": "perplexity/"}
# The provider's own API hosts (the desktop's price_book _OFFICIAL_HOSTS): a key pointed anywhere else (a proxy or a
# reseller) may be billed differently, so it gets no calculation. Chat's own keys always use these today
# (ownkey.PROVIDERS); the check keeps it that way if custom addresses ever come.
_OFFICIAL_HOSTS = {"anthropic": ("api.anthropic.com",), "openai": ("api.openai.com",),
                   "gemini": ("generativelanguage.googleapis.com",), "deepseek": ("api.deepseek.com",),
                   "mistral": ("api.mistral.ai",), "xai": ("api.x.ai",), "cohere": ("api.cohere.ai", "api.cohere.com"),
                   "perplexity": ("api.perplexity.ai",)}


def _num(v):
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    return f if f >= 0 else None                      # OpenRouter's -1 = variable: never priced


# List prices ($/token, OpenRouter's format) for the provider models Kryex itself serves as free models, used ONLY when
# OpenRouter's live list has no entry for them -- a server that just started (the list loads in the background) or
# OpenRouter not answering. Without them such a call fell to free_credit's fallback rate ($0.5/$2 per M): a Claude
# Sonnet reply charged about a quarter of its real cost. OpenRouter's live figures always win. (2026-12-01)
BUILTIN = {
    "anthropic/claude-sonnet-5.5": {"pricing": {"prompt": "0.000002", "completion": "0.00001",
                                                "input_cache_read": "0.0000001", "input_cache_write": "0.0000025"}},
    "anthropic/claude-haiku-5.5": {"pricing": {"prompt": "0.0000001", "completion": "0.0000005",
                                               "input_cache_read": "0.00000001", "input_cache_write": "0.000000125",
                                               "overrides": [{"min_prompt_tokens": 100000, "prompt": "0.0000005",
                                                              "completion": "0.0000025", "input_cache_read": "0.00000005",
                                                              "input_cache_write": "0.000000625"}]}},
    "anthropic/claude-opus-5.5": {"pricing": {"prompt": "0.000004", "completion": "0.00002",
                                              "input_cache_read": "0.0000002", "input_cache_write": "0.000005"}},
}


def _table(catalogue: dict | None) -> dict:
    if catalogue is None:
        try:
            from .. import gateway as _gw
            catalogue = _gw._openrouter_catalogue() or {}
        except Exception:
            catalogue = {}
    return {**BUILTIN, **{str(k).lower(): v for k, v in (catalogue or {}).items()}}


def _for_length(p: dict, prompt_tokens: int) -> dict:
    """The rates for a prompt of this length. A model can have a second price list for long prompts (OpenRouter's
    "overrides"): Claude Haiku 5.5 costs five times as much, on everything, once the whole prompt -- cache reads and
    writes included -- is over 100,000 tokens."""
    best, rates = -1, p
    for o in p.get("overrides") or []:
        try:
            least = int(o.get("min_prompt_tokens") or 0)
        except (AttributeError, TypeError, ValueError):
            continue
        if best < least < prompt_tokens:
            best, rates = least, {**p, **o}
    return rates


def resolve(provider: str, model_id: str, catalogue: dict | None = None, base_url: str = "") -> str | None:
    """OpenRouter's id for this own-key model, or None. Tries the id as saved, with digit-dash-digit read as a version
    (claude-opus-5-5 -> claude-opus-5.5), without a date or '-latest' suffix, and without Gemini's 'models/' prefix."""
    provider = str(provider or "").strip().lower()
    prefix = PREFIX.get(provider)
    mid = str(model_id or "").strip().lower()
    if not prefix or not mid:
        return None
    host = re.sub(r"^https?://", "", str(base_url or "").strip().lower()).split("/")[0]
    if host and host not in _OFFICIAL_HOSTS.get(provider, ()):
        return None
    mid = mid.split("/", 1)[1] if mid.startswith("models/") else mid
    mid = mid.split("/", 1)[1] if mid.startswith(prefix) else mid
    table = _table(catalogue)
    cands = []
    for b in (mid, re.sub(r"[@-](\d{8}|\d{4}-\d{2}-\d{2}|latest)$", "", mid)):
        for v in (b, re.sub(r"(?<=\d)-(?=\d)", ".", b)):
            if v and v not in cands:
                cands.append(v)
    for c in cands:
        if prefix + c in table:
            return prefix + c
    return None


def calculated(provider: str, model_id: str, usage: dict, catalogue: dict | None = None,
               base_url: str = "") -> float | None:
    """Dollars for one call from its OpenAI-style usage (prompt_tokens = the whole prompt; prompt_tokens_details:
    cached_tokens = read from the cache, cache_write_tokens = written, cache_write_1h_tokens = the 1-hour part of the
    writes), or None. Anthropic's 1-hour cache writes cost twice the input price."""
    if not isinstance(usage, dict):
        return None
    if str(provider or "").strip().lower() == "hopscotch":
        # Hopscotch sets each model's price itself (its own list, per host): its rates, exactly as it bills them.
        from . import hopscotch as _hs
        return _hs.cost(model_id, usage)
    table = _table(catalogue)
    pid = resolve(provider, model_id, table, base_url)
    if not pid:
        return None
    p = (table.get(pid) or {}).get("pricing") or {}
    try:
        p = _for_length(p, int(usage.get("prompt_tokens") or 0))
    except (TypeError, ValueError):
        return None
    prompt, completion = _num(p.get("prompt")), _num(p.get("completion"))
    if prompt is None or completion is None:
        return None
    d = usage.get("prompt_tokens_details") if isinstance(usage.get("prompt_tokens_details"), dict) else {}
    try:
        total_in = max(0, int(usage.get("prompt_tokens") or 0))
        out = max(0, int(usage.get("completion_tokens") or 0))
        read = max(0, int(d.get("cached_tokens") or 0))
        write = max(0, int(d.get("cache_write_tokens") or 0))
        write_1h = min(write, max(0, int(d.get("cache_write_1h_tokens") or 0)))
    except (TypeError, ValueError):
        return None
    if total_in == 0 and out == 0:
        return None
    fresh = max(0, total_in - read - write)
    read_price = _num(p.get("input_cache_read"))
    write_price = _num(p.get("input_cache_write"))
    read_price = prompt if read_price is None else read_price          # unknown cache price: priced as input
    write_price = prompt if write_price is None else write_price
    usd = (fresh * prompt + read * read_price + (write - write_1h) * write_price + write_1h * 2 * prompt
           + out * completion + (_num(p.get("request")) or 0.0))
    return round(usd, 10)


def billed(usage: dict) -> float | None:
    """What OpenRouter says the call cost (usage.cost), or None."""
    try:
        v = (usage or {}).get("cost")
        if v is None or isinstance(v, bool):
            return None
        v = float(v)
        return v if 0 <= v < 10_000 else None
    except (TypeError, ValueError):
        return None

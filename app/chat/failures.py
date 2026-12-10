"""Why a model call with the person's OWN key failed, in plain words, and what they can do next -- one shape for Chat
and Code (web and desktop). The app draws it as a failure card: a short title, one or two sentences, and the actions
that fit (use a free model instead, add credit, connect again, retry), with the provider's own words one click away.

People connected OpenRouter, picked a paid model (Claude Opus) without knowing it was paid, and saw "I hit an error"
or a raw `HTTP 402 ... Prompt tokens limit exceeded: 16149 > 7933` (2026-11-24). So:
  * describe()          the failure dict the app shows (kind, title, message, credit link, free models to switch to);
  * free_alternatives() the person's OpenRouter free models that can take the same request (tools included), best
                        first -- the ones they picked on their key, then OpenRouter's other free models;
  * fallback_ok()       whether Kryex answers with a free model instead (ownkey.complete): a paid model with no credit
                        or over its key's limit, or a free model that is busy / gone / can't use tools. Never for
                        today's free requests used up (every free model shares that limit) or a refused key.

Nothing here calls a model or logs a key; the provider's words are scrubbed of anything key-shaped before they go out.
"""
from __future__ import annotations

import json
import re

OR_CREDITS_URL = "https://openrouter.ai/settings/credits"
# What to do when OpenRouter needs money (Deepak, 2026-12-01: no amounts -- OpenRouter takes small top-ups too).
TOP_UP = ("Top up your OpenRouter account to keep going, or get a key from any provider and add it in Settings › Models "
          "(choose your provider, then Connect).")
OR_KEYS_URL = "https://openrouter.ai/settings/keys"
CREDIT_URLS = {"openrouter": OR_CREDITS_URL, "anthropic": "https://console.anthropic.com/settings/billing",
               "openai": "https://platform.openai.com/settings/organization/billing"}
PROVIDER_NAMES = {"openrouter": "OpenRouter", "anthropic": "Anthropic", "openai": "OpenAI", "gemini": "Google",
                  "google": "Google", "xai": "xAI", "deepseek": "DeepSeek", "mistral": "Mistral", "groq": "Groq",
                  "together": "Together AI", "fireworks": "Fireworks", "cohere": "Cohere", "perplexity": "Perplexity",
                  "cerebras": "Cerebras", "deepinfra": "DeepInfra", "nvidia": "NVIDIA", "hopscotch": "Hopscotch"}

# OpenRouter's own wording (2026-11): "Prompt tokens limit exceeded: 16149 > 7933. To increase, visit
# https://openrouter.ai/settings/credits and upgrade to a paid account" / "This request requires more credits, or
# fewer max_tokens ... can only afford 2381" / "Insufficient credits" -- all a paid model the account can't pay for.
_NO_CREDIT = re.compile(r"prompt tokens limit exceeded|requires more credits|can only afford|insufficient[_ ]credits|"
                        r"insufficient[_ ]quota|credit balance|payment required|negative balance|out of credits|"
                        r"add more credits|upgrade to a paid account|exceeded your current quota|spend(?:ing)? limit", re.I)
_KEY_LIMIT = re.compile(r"key limit exceeded|key'?s? (?:credit |spending )?limit", re.I)
# "This request would exceed your available credits given your current in-flight requests. Retry after in-flight
# requests settle, or add credits." (in_flight_budget_exhausted): other replies still running hold the credit. A pause,
# not an empty account -- the gateway already waited and sent it again (gateway._own_credit_retry), so it reads as busy
# (the person's key, never a free stand-in for a paid model).
_IN_FLIGHT = re.compile(r"in[-_ ]flight (?:requests|budget)", re.I)
# "Rate limit exceeded: free-models-per-day. Add 10 credits to unlock 1000 free model requests per day"
_FREE_DAY = re.compile(r"free-models-per-day|free model requests per day", re.I)
_BUSY = re.compile(r"rate-limited upstream|temporarily rate.?limited|rate.?limit|too many requests|overloaded|"
                   r"at capacity|over capacity|try again (?:later|shortly|in)|retry shortly|free-models-per-min|"
                   r"service unavailable|temporarily unavailable|upstream (?:error|timeout)", re.I)
_TOOLS = re.compile(r"support tool use|does(?: not|n't) support tools|tools? (?:are|is) not supported|"
                    r"tool use is not supported|function calling is not supported", re.I)
_IMAGES = re.compile(r"support image input|does(?: not|n't) support images?|image input is not supported|"
                     r"no endpoints found that support image", re.I)
_GONE = re.compile(r"no endpoints found|model[^\n]{0,40}(?:not found|does not exist|is not available|deprecated|retired)|"
                   r"is not a valid model|no such model|unknown model|not_found", re.I)
_CONTEXT = re.compile(r"prompt is too long|context_length_exceeded|maximum context length|context window|"
                      r"too many (?:input )?tokens|input is too long|reduce the length", re.I)
_REFUSED = ("invalid api key", "invalid_api_key", "incorrect api key", "invalid x-api-key", "api key not valid",
            "no auth credentials", "user not found", "key not found", "unauthorized", "authentication", "revoked",
            "disabled", "expired")
_SECRET = re.compile(r"(?:sk|pk|rk)-[A-Za-z0-9_\-]{8,}|Bearer\s+[A-Za-z0-9._\-]{8,}", re.I)

# Kinds Kryex answers anyway with a free model (ownkey.complete). no_credit / key_limit: from a paid model. The rest:
# only when the model that failed is itself free (a paid model that is busy stays the person's choice: retry it).
FALLBACK_FROM_PAID = ("no_credit", "key_limit")
FALLBACK_FROM_FREE = ("busy", "model_gone", "tools_unsupported", "images_unsupported")
# A free model tried as the stand-in failed like this: try the next one (anything else stops the fallback).
TRY_NEXT = ("busy", "model_gone", "tools_unsupported", "images_unsupported", "other")
FALLBACK_TRIES = 3

# What recent calls taught (this server instance; best effort): a free model that just said it is busy rests a while
# before it is tried again as a stand-in, and the stand-in that last answered for a person is tried first next time.
# 2026-12-01: a Code session sent every step to Claude Haiku (no credit) -> Nemotron 3 Ultra (can't read the chat's
# images) -> Gemma (busy) before the one that worked: two failures per answer, for hours.
BUSY_REST_S = 600
GOOD_FOR_S = 1800
_BUSY_UNTIL: dict = {}
_LAST_GOOD: dict = {}


def note_busy(model: str, now: float | None = None) -> None:
    import time as _t
    t = now or _t.time()
    if model:
        _BUSY_UNTIL[str(model)] = t + BUSY_REST_S
        if len(_BUSY_UNTIL) > 500:
            for k in [k for k, v in list(_BUSY_UNTIL.items()) if v < t]:
                _BUSY_UNTIL.pop(k, None)


def resting(now: float | None = None) -> set:
    import time as _t
    t = now or _t.time()
    return {m for m, until in list(_BUSY_UNTIL.items()) if until > t}


def note_good(uid: str, model: str, now: float | None = None) -> None:
    import time as _t
    if uid and model:
        _LAST_GOOD[str(uid)] = (str(model), (now or _t.time()) + GOOD_FOR_S)
        if len(_LAST_GOOD) > 5000:
            _LAST_GOOD.pop(next(iter(_LAST_GOOD)), None)


def last_good(uid: str, now: float | None = None) -> str:
    import time as _t
    m, until = _LAST_GOOD.get(str(uid or ""), ("", 0))
    return m if until > (now or _t.time()) else ""


def kind_of(status, text: str) -> str:
    """no_credit | key_limit | free_daily_limit | busy | key_rejected | tools_unsupported | images_unsupported |
    model_gone | context_too_long | other."""
    s = int(status or 0)
    low = str(text or "").lower()
    if _FREE_DAY.search(low):
        return "free_daily_limit"
    if _KEY_LIMIT.search(low):
        return "key_limit"
    if _IN_FLIGHT.search(low):
        return "busy"
    if s == 402 or _NO_CREDIT.search(low):
        # Gemini's per-minute 429 says "exceeded your current quota ... retry in 12s": a pause, not an empty wallet.
        if s == 429 and re.search(r"retry in \d", low):
            return "busy"
        return "no_credit"
    if s == 401 or (s == 403 and any(t in low for t in _REFUSED)):
        return "key_rejected"
    if _TOOLS.search(low):
        return "tools_unsupported"
    if _IMAGES.search(low):
        return "images_unsupported"
    if s in (400, 413) and _CONTEXT.search(low):
        return "context_too_long"
    if s in (429, 503, 529) or _BUSY.search(low):
        return "busy"
    if s == 404 or _GONE.search(low):
        return "model_gone"
    return "other"


def is_free_model(model: str, entry: dict | None = None) -> bool:
    """An OpenRouter model that costs nothing: a ":free" id, or a catalogue price of 0 in and out."""
    m = str(model or "")
    if m.endswith(":free") or m == "openrouter/free":
        return True
    p = (entry or {}).get("pricing") if isinstance(entry, dict) else None
    if not isinstance(p, dict):
        return False
    try:
        return float(p.get("prompt", 1) or 0) == 0 and float(p.get("completion", 1) or 0) == 0
    except (TypeError, ValueError):
        return False


def fallback_ok(kind: str, model: str, entry: dict | None = None) -> bool:
    if kind in FALLBACK_FROM_PAID:
        return not is_free_model(model, entry)
    return kind in FALLBACK_FROM_FREE and is_free_model(model, entry)


def short_name(label: str, model: str = "") -> str:
    """"Anthropic: Claude Opus 5" -> "Claude Opus 5"; "NVIDIA: Nemotron 3 Ultra (free)" -> "Nemotron 3 Ultra (free)"."""
    s = str(label or model or "").strip()
    if ": " in s and len(s.split(": ", 1)[1]) >= 3:
        s = s.split(": ", 1)[1]
    elif "/" in s and " " not in s:             # a bare id ("anthropic/claude-sonnet-4.5"): the model's own part
        s = s.rsplit("/", 1)[1] or s
    return s[:80] or str(model or "")[:80]


def scrub(text: str, limit: int = 400) -> str:
    """The provider's words for the details: its own message (and the upstream's, when it passed one on) rather than
    the JSON around them, one line, nothing key-shaped, trimmed."""
    raw = str(text or "")
    try:
        j = json.loads(raw)
        err = j.get("error") if isinstance(j, dict) else None
        if isinstance(err, dict) and err.get("message"):
            meta = err.get("metadata") if isinstance(err.get("metadata"), dict) else {}
            up = str(meta.get("raw") or "")
            raw = str(err["message"]) + (f" — {up}" if up and up not in str(err["message"]) else "")
    except Exception:
        pass
    s = " ".join(raw.split())
    return _SECRET.sub("[hidden]", s)[:limit]


# ── free models the request can go to instead ───────────────────────────────────────────────────────────────────────
# Strong general models first (when OpenRouter offers them free), then the rest newest first; tiny models last, and
# OpenRouter's own free router (it picks whichever free model is up) as the very last resort.
_PREFER = [re.compile(p) for p in (r"nemotron-3-ultra", r"deepseek", r"qwen3", r"gemma-4-31b", r"llama-4", r"gpt-oss",
                                   r"glm", r"kimi", r"nemotron-3\.5-super", r"mistral", r"gemma-4")]
_TINY = re.compile(r"(?<![0-9.])(?:0\.\d|1(?:\.\d)?|2|3|4)b\b|nano|tiny|\bmini\b|lightning|flash-lite")
ROUTER = "openrouter/free"


def _text_model(entry: dict | None) -> bool:
    arch = (entry or {}).get("architecture") if isinstance(entry, dict) else None
    if not isinstance(arch, dict):
        return True
    ins, outs = arch.get("input_modalities"), arch.get("output_modalities")
    if isinstance(outs, list) and outs and "text" not in [str(x).lower() for x in outs]:
        return False
    if isinstance(ins, list) and ins and "text" not in [str(x).lower() for x in ins]:
        return False
    return True


def _takes_images(entry: dict | None) -> bool:
    """Reads images, as OpenRouter's list says (input_modalities has "image"). Unknown = no: a chat with an image only
    goes to a model known to read it (a text-only one answers 404 "No endpoints found that support image input")."""
    arch = (entry or {}).get("architecture") if isinstance(entry, dict) else None
    ins = arch.get("input_modalities") if isinstance(arch, dict) else None
    return isinstance(ins, list) and "image" in [str(x).lower() for x in ins]


def _takes_tools(entry: dict | None) -> bool:
    sp = (entry or {}).get("supported_parameters") if isinstance(entry, dict) else None
    return not isinstance(sp, list) or "tools" in sp          # unknown: assume yes (the call will say otherwise)


def _rank(model: str, entry: dict | None, picked: bool) -> tuple:
    m = model.lower()
    pref = next((i for i, rx in enumerate(_PREFER) if rx.search(m)), len(_PREFER))
    try:
        created = -float((entry or {}).get("created") or 0)
    except (TypeError, ValueError):
        created = 0.0
    # The router last; tiny models after every real one; the person's own picks before OpenRouter's others.
    return (m == ROUTER, bool(_TINY.search(m)), not picked, pref, created, m)


def free_alternatives(catalogue: dict, picked, exclude=(), needs_tools: bool = True, limit: int = 6,
                      needs_images: bool = False, prefer: str = "", resting_models=()) -> list:
    """[{model, label, picked}], best first: chat-capable text models that are free on OpenRouter (and take tools when
    the request has tools, and read images when it has images) -- the one that last answered for this person first
    (`prefer`), then the person's own picks (on their key) before OpenRouter's other free models, tiny models after every
    real one, OpenRouter's free router last; a model resting after it said it was busy (`resting_models`) after all of
    them."""
    from .ownkey import openrouter_chat_capable
    cat = catalogue or {}
    skip = {str(x) for x in exclude or ()}
    mine = [str(m) for m in picked or [] if m]
    pool = mine + [m for m in cat if m not in mine] + ([ROUTER] if ROUTER not in cat and ROUTER not in mine else [])
    seen, cands = set(), []
    for m in pool:
        e = cat.get(m) if isinstance(cat.get(m), dict) else None
        if m in skip or m in seen or not is_free_model(m, e):
            continue
        if not openrouter_chat_capable(m, e) or not _text_model(e) or (needs_tools and not _takes_tools(e)):
            continue
        if needs_images and (m == ROUTER or not _takes_images(e)):
            continue
        seen.add(m)
        cands.append((m, e, m in mine))
    rest = {str(x) for x in resting_models or ()}
    cands.sort(key=lambda x: (x[0] in rest, x[0] != prefer, *_rank(x[0], x[1], x[2])))
    out = []
    for m, e, own in cands[:limit]:
        label = str((e or {}).get("name") or ("OpenRouter free models" if m == ROUTER else m))
        out.append({"model": m, "label": short_name(label, m), "picked": own})
    return out


# ── the failure the app shows ───────────────────────────────────────────────────────────────────────────────────────
def _tried_note(tried: list) -> str:
    """One sentence on the free models Kryex tried instead, when they failed too."""
    if not tried:
        return ""
    kinds = {t.get("kind") for t in tried}
    names = [re.sub(r"\s*\(free\)\s*$", "", t.get("label") or t.get("model") or "", flags=re.I) for t in tried]
    names = [n for n in names if n]
    if len(names) > 2:
        who = f"the free models {names[0]}, {names[1]} and others"
    elif len(names) == 2:
        who = f"the free models {names[0]} and {names[1]}"
    else:
        who = f"the free model {names[0]}" if names else "a free model"
    if "free_daily_limit" in kinds:
        return " Kryex tried a free model too, but today's free OpenRouter requests are used up."
    if kinds <= {"busy"}:
        return f" Kryex tried {who} too, but they're busy right now." if len(names) > 1 else                f" Kryex tried {who} too, but it's busy right now."
    return f" Kryex tried {who} too, but {'they' if len(names) > 1 else 'it'} couldn't answer either."


def describe(status, text: str, provider: str, model: str, label: str = "", *, paid=None, tried=None,
             alternatives=None, reason: str = "") -> dict:
    """{kind, title, message, model, model_label, provider, provider_name, paid, credit_url, keys_url,
    alternatives, said, status}. `reason` -- Kryex's own refusal text (e.g. a batch-only model) -- wins when given."""
    kind = kind_of(status, text) if not reason else "not_chat"
    prov = str(provider or "").lower()
    pname = PROVIDER_NAMES.get(prov, "your provider")
    name = short_name(label, model)
    is_or = prov == "openrouter"
    tried = [t for t in (tried or []) if isinstance(t, dict)]
    out = {"kind": kind, "model": model, "model_label": name, "provider": prov or None, "provider_name": pname,
           "paid": paid, "status": int(status or 0) or None, "said": scrub(text), "alternatives": []}
    if kind == "no_credit":
        if is_or and is_free_model(model):
            # A FREE model refused for credit (2026-12-10): OpenRouter caps how long a request may be on an account
            # without credit ("Prompt tokens limit exceeded: 16149 > 7933 ... upgrade to a paid account"). Since chats
            # move to the free model that stood in, this is the likely next failure there -- never call it a paid
            # model, never promise that free models keep working.
            out["title"] = f"{name} needs OpenRouter credit for this reply"
            if re.search(r"prompt tokens limit", str(text or ""), re.I):
                out["message"] = ("It's a free model, but OpenRouter limits how long a request can be on an account "
                                  f"without credit, and this chat is now longer than that. {TOP_UP} Or start a new chat.")
            else:
                out["message"] = f"OpenRouter wants credit on your account for this reply, even for a free model. {TOP_UP}"
        elif is_or:
            out["title"] = f"{name} needs OpenRouter credit"
            out["message"] = (f"{name} is a paid model, and your OpenRouter account doesn't have enough credit for this "
                              f"reply. {TOP_UP} Free models keep working without credit.")
        else:
            out["title"] = f"Your {pname} account is out of credit"
            out["message"] = (f"{pname} needs more credit on your account for this reply (or its spending limit is "
                              f"reached). Add credit with {pname}, then try again.")
        out["credit_url"] = CREDIT_URLS.get(prov)
    elif kind == "key_limit":
        out["title"] = f"Your {pname} key reached its spending limit"
        out["message"] = (f"The key Kryex uses has a spending limit set on {pname}, and this reply would go past it. "
                          f"Raise or remove the limit on {pname}, or connect again.")
        out["credit_url"] = OR_KEYS_URL if is_or else CREDIT_URLS.get(prov)
    elif kind == "free_daily_limit":
        out["title"] = "Today's free OpenRouter requests are used up"
        out["message"] = ("OpenRouter allows only a limited number of free-model requests a day on an account without "
                          f"credit; they come back after midnight UTC. {TOP_UP}")
        out["credit_url"] = OR_CREDITS_URL
    elif kind == "busy" and _IN_FLIGHT.search(str(text or "")):
        out["title"] = f"{pname} is holding your credit for other replies"
        out["message"] = (f"Replies that are still running hold part of your {pname} credit, so there wasn't enough "
                          "free for this one. Try again in a moment.")
        out["credit_url"] = CREDIT_URLS.get(prov)
    elif kind == "busy":
        free = is_free_model(model)
        out["title"] = f"{name} is busy right now"
        out["message"] = (f"{pname} has more requests for this model than it can serve at the moment"
                          + (" (free models fill up at busy times)" if free else "") + ". Try again in a minute, or "
                          "pick another model.")
    elif kind == "key_rejected":
        out["title"] = f"{pname} didn't accept your key"
        out["message"] = (f"It may have been revoked, or the account closed. Connect {pname} again in Settings › "
                          f"Models.")
        out["keys_url"] = OR_KEYS_URL if is_or else None
    elif kind == "not_chat":
        out["title"] = f"{name} can't reply in a chat"
        out["message"] = str(reason)[:400]
    elif kind == "tools_unsupported":
        out["title"] = f"{name} can't use tools"
        out["message"] = ("Kryex needs a model that can use tools (search, files, documents) for this. Pick another "
                          "model.")
    elif kind == "images_unsupported":
        out["title"] = f"{name} can't read images"
        out["message"] = "Send it without the image, or pick a model that reads images."
    elif kind == "model_gone":
        out["title"] = f"{name} isn't available right now"
        out["message"] = (f"{pname} isn't serving this model at the moment (it may have been retired). Pick another "
                          f"model.")
    elif kind == "context_too_long":
        out["title"] = f"This chat is too long for {name}"
        out["message"] = "Start a new chat, or pick a model with a bigger context window."
    else:
        out["title"] = f"{pname} couldn't answer with {name}"
        out["message"] = f"{pname} returned an error for this reply. Try again, or pick another model."
    out["message"] += _tried_note(tried) if kind in FALLBACK_FROM_PAID + FALLBACK_FROM_FREE else ""
    tried_models = {t.get("model") for t in tried}
    if kind not in ("free_daily_limit", "key_rejected", "context_too_long"):
        out["alternatives"] = [a for a in (alternatives or []) if a.get("model") not in tried_models
                               and a.get("model") != model][:2]
    return out


def fallback_note(reason: str, from_label: str, to_label: str, kryex: bool = False) -> str:
    """The line shown above a reply a free model gave instead of the one picked (apps from before 2026-12-10 show it as
    it is; newer ones say the chat switched -- fallback_because / fallback_hint). kryex=True: one of Kryex's own free
    models answered (it comes out of the person's daily free usage), not an OpenRouter free model."""
    f, t = short_name(from_label), short_name(to_label)
    if kryex:
        t = f"{t} (Kryex free usage)"
    else:
        t = t if "free" in t.lower() else f"{t} (free)"
    if reason == "free_daily_limit":
        return (f"Today's free OpenRouter requests are used up, so {t} answered instead. Top up your OpenRouter account, "
                f"or add a key from any provider in Settings › Models.")
    if reason == "no_credit":
        return (f"Your OpenRouter key is out of credit for {f}, so {t} answered instead. Top up your OpenRouter account, "
                f"or add a key from any provider in Settings › Models.")
    if reason == "key_limit":
        return f"Your OpenRouter key reached its spending limit, so {t} answered instead."
    if reason == "busy":
        return f"{f} was busy, so {t} answered instead."
    if reason == "tools_unsupported":
        return f"{f} can't use tools, so {t} answered instead."
    if reason == "images_unsupported":
        return f"{f} can't read images, so {t} answered instead."
    if reason == "model_gone":
        return f"{f} isn't available right now, so {t} answered instead."
    return f"{f} couldn't answer, so {t} answered instead."


def fallback_because(reason: str, from_label: str) -> str:
    """Why the chat switched, as the end of "Switched to X because ..." (the app's one calm line, 2026-12-10)."""
    f = short_name(from_label)
    return {"free_daily_limit": "today's free OpenRouter requests are used up",
            "no_credit": f"your OpenRouter key is out of credit for {f}",
            "key_limit": "your OpenRouter key reached its spending limit",
            "busy": f"{f} was busy",
            "tools_unsupported": f"{f} can't use tools",
            "images_unsupported": f"{f} can't read images",
            "model_gone": f"{f} isn't available right now"}.get(reason, f"{f} couldn't answer")


def fallback_hint(reason: str) -> str:
    """What brings the picked model back, when it's something the person does (never an amount, never a refill time)."""
    if reason in ("no_credit", "free_daily_limit"):
        return "Top up your OpenRouter account or add a key in Settings › Models, then switch back."
    if reason == "key_limit":
        return "Raise the key's limit on OpenRouter, then switch back."
    return ""


def app_model_id(model_key: str) -> str:
    """The id the apps give a model the gateway knows by `model_key`: own-key ids as they are, a Kryex model
    "kryex-<name>" (app/chat/api.app_model_id, the desktop's kryex_account synced entries)."""
    k = str(model_key or "")
    if not k or k.startswith(("own:", "byo:")) or "/" not in k:
        return k
    return "kryex-" + k.split("/", 1)[-1].replace("/", "-")


def exc_upstream(e) -> tuple[int, str]:
    """(upstream status, provider's words) from an own-key HTTPException (gateway._own_key_error keeps both);
    else the exception's own status and detail text."""
    st = getattr(e, "kryex_status", None)
    said = getattr(e, "kryex_said", None)
    if st is not None:
        return int(st or 0), str(said or "")
    d = getattr(e, "detail", "")
    if isinstance(d, dict):
        d = d.get("message") or json.dumps(d)
    return int(getattr(e, "status_code", 0) or 0), str(d or "")

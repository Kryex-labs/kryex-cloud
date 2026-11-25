"""Hopscotch (api.hopscotchlabs.ai, Kryex's model partner): one key, ~700 chat models from many hosts behind one
OpenAI-compatible endpoint. Model ids are "<host>/<model>" (anthropic/claude-sonnet-5-5, openai-main/gpt-4o-mini,
atlas-cloud/qwen3.6-plus); an id without a host Hopscotch has pinned is refused (400 model_id_not_pinned).

Everything here was measured against the live API on 2026-11-25 (38 models, every family people use):

Prompt caching -- the engine (one strategy per family, each measured in a 4-step agent tool loop, 2026-11-25)
  * Claude (anthropic/, atlas-cloud/) caches ONLY with Anthropic `cache_control` breakpoints: one on the system prompt
    (a content block) and one on the newest message -- at MESSAGE level when it's a tool result (atlas-cloud ignores a
    block-level one there and stopped caching the conversation), block level otherwise. anthropic/ then read all but
    ~2 tokens of every step's prompt; atlas-cloud read everything up to the previous step. A top-level cache_control
    is not supported; a one-hour cache (ttl "1h") is refused ("does not meter yet").
  * Qwen on atlas-cloud (3.5 Plus, 3.6 Plus -- Alibaba's explicit cache) caches only with breakpoints too: none sent ->
    0 read on every step; marked -> everything before the newest message read.
  * GPT (any host), Grok, Gemini: automatic, steadier with `prompt_cache_key` = the conversation (Grok without it read
    the system prompt on one step and 1,152 tokens on the next; with it the whole conversation; Gemini 3 Flash went
    from nothing to its first ~2k).
  * DeepSeek V4, Mistral / Codestral / Devstral, Kimi K3, GLM 5.x, Llama 4, MiniMax M3, Nemotron 3: automatic, plain
    string content. Content arrays made Fireworks refuse the call (400 "Input should be a valid string") and kept
    Mistral Large from caching; sent plain, both cached.
  * Never cached, either way: DeepInfra's Claude and Gemini, atlas-cloud's Gemini 3.1 Pro preview.
  * Every earlier message keeps the same bytes between steps (the same conversion every time), so a step's prefix is
    the previous step's request.
Tools
  * GPT-5.5+ / GPT-6 reasoning models take function tools on the chat endpoint only with reasoning_effort "none"
    (OpenAI: "use /v1/responses or set reasoning_effort to 'none'"): sent so when a call has tools (GPT-5.6 Terra /
    Luna, atlas GPT-6 Luna then ran the loop with every step cached). GPT-6 Astra / 6.2 Astra refuse "none" (their
    tools work only on Hopscotch's /v1/responses), atlas-cloud's GPT-6 Sol / Astra / 6.1 Terra refuse tools outright:
    a clear message instead of the provider's bare 400.
Usage
  * Anthropic hosts answer in Anthropic's shape: prompt_tokens EXCLUDES the cache (25 fresh + cache_read_input_tokens
    + cache_creation_input_tokens); other hosts send OpenAI's (prompt_tokens includes prompt_tokens_details.cached_tokens,
    writes in prompt_tokens_details.cache_write_tokens). normalize_usage() makes both OpenAI's, which Kryex reads.
Cost
  * GET /v1/models carries each model's rates in thousandths of a dollar per million tokens (input, output, cache read,
    cache write; "not priced separately" = billed at the input rate). fresh*in + read*cache_read + write*cache_write +
    out*out reproduced Hopscotch's own charge (/v1/usage) for all 26 models checked, to the millionth of a dollar --
    so a reply's cost is exact, not an estimate.
Speed
  * Through Cloudflare's nearest edge; Hopscotch's gateway adds ~0.6-0.9 s before the model's first byte, and a new
    connection ~0.65 s more -- calls reuse one kept-alive connection (SESSION).
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import threading
import time

import requests
from requests.adapters import HTTPAdapter

BASE = "https://api.hopscotchlabs.ai/v1"
HOST = "api.hopscotchlabs.ai"
NAME = "Hopscotch"
log = logging.getLogger("kryex.chat")

# One kept-alive connection pool for every call to Hopscotch (a new TLS + gateway connection costs ~0.65 s a call).
SESSION = requests.Session()
SESSION.mount("https://", HTTPAdapter(pool_connections=4, pool_maxsize=64))
# Hopscotch is behind Cloudflare, which refuses some default client agents (urllib's got a 403, 2026-11-25): name Kryex.
SESSION.headers["User-Agent"] = "Kryex-Cloud"


def is_hopscotch(base_url) -> bool:
    return HOST in str(base_url or "").lower()


# ── the model list (GET /v1/models needs a key; prices are Hopscotch's list prices, the same for every key) ─────────
CAT_TTL_S = 6 * 3600
_CAT = {"at": 0.0, "data": {}}
_CAT_LOCK = threading.Lock()


def _rate(u: dict, key: str):
    """Dollars per token, or None ('not priced separately', missing)."""
    v = u.get(key)
    if isinstance(v, bool) or not isinstance(v, (int, float)) or v < 0:
        return None
    return float(v) / 1e9                       # thousandths of a dollar per million tokens


_WORDS = {"gpt": "GPT", "glm": "GLM", "ai": "AI", "oss": "OSS", "vl": "VL", "moe": "MoE", "it": "IT",
          "deepseek": "DeepSeek", "minimax": "MiniMax", "fp8": "FP8", "nvidia": "NVIDIA", "aws": "AWS"}


def _pretty(name: str, model_id: str) -> str:
    """Hopscotch names some models only by an id ("claude-opus-5-5", or atlas-cloud's "openai/gpt-6-luna"): make that
    readable ("Claude Opus 5.5", "GPT-6 Luna") so the same model reads the same on every host. A real display name
    (with spaces) is kept as it is."""
    n = str(name or model_id)
    if ": " in n:                                     # "DeepSeek: DeepSeek V4 Flash" -> "DeepSeek V4 Flash"
        n = n.split(": ", 1)[1]
    if " " in n:
        return n
    n = n.rsplit("/", 1)[-1]
    s = re.sub(r"(?<=\d)-(?=\d)", ".", n)
    words = [_WORDS.get(w.lower(), w[:1].upper() + w[1:]) for w in s.split("-") if w]
    if len(words) > 1 and words[0] == "GPT":
        words[:2] = [f"GPT-{words[1]}"]               # GPT-4o Mini, GPT-6 Luna
    return " ".join(words)


def _when(v):
    """A catalogue date (epoch milliseconds or seconds, or an ISO date) as epoch seconds, or None."""
    if v in (None, "", 0):
        return None
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return float(v) / 1000 if v > 1e11 else float(v)
    try:
        from datetime import datetime
        return datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _entry(m: dict) -> dict | None:
    """One chat model as Kryex keeps it, or None (not a chat model, deprecated, shut down)."""
    if not isinstance(m, dict) or not m.get("id"):
        return None
    u = m.get("uniblock") if isinstance(m.get("uniblock"), dict) else {}
    fams = u.get("endpoint_families") or []
    # A chat model: on the OpenAI-style endpoint, or a Claude Hopscotch serves only on Anthropic's Messages API (Claude
    # Sonnet 5, Opus 5, Fable 5, the 4.x line) -- Kryex calls those through its own Claude path (uses_messages).
    native = "messages" in fams and "claude" in str(m["id"]).lower()
    # deprecated_at / shutdown_date are SCHEDULED dates (milliseconds or seconds): a model is left out only once its
    # date has passed. Before 2026-11-25 any date at all hid the model -- Claude Sonnet 5 (retiring mid-2027) included.
    now = time.time()
    deprecated, shutdown = _when(u.get("deprecated_at")), _when(m.get("shutdown_date") or u.get("shutdown_date"))
    if ("chat_completions" not in fams and not native) or (deprecated and deprecated <= now) or (shutdown and shutdown <= now):
        return None
    caps = u.get("capabilities") if isinstance(u.get("capabilities"), dict) else {}
    tools = caps.get("tools")
    mods = u.get("modalities_in") or (m.get("architecture") or {}).get("input_modalities") or []
    vision = caps.get("vision")
    if vision not in (True, False):
        vision = any("image" in str(x).lower() for x in mods) if mods else None
    speed = u.get("speed_24h") if isinstance(u.get("speed_24h"), list) and len(u.get("speed_24h")) >= 2 else None
    return {"id": str(m["id"]), "name": _pretty(u.get("display_name") or m.get("name") or m["id"], m["id"]),
            "host": str(m["id"]).split("/", 1)[0],
            "context_window": u.get("context_window_tokens") or m.get("context_length"),
            "max_output_tokens": u.get("max_output_tokens"),
            "in": _rate(u, "input_rate_thousandths"), "out": _rate(u, "output_rate_thousandths"),
            "cache_read": _rate(u, "cache_read_rate_thousandths"), "cache_write": _rate(u, "cache_write_rate_thousandths"),
            "tools": True if tools in (True, "yes") else (False if tools in (False, "no") else None),
            "messages": "messages" in fams, "chat": "chat_completions" in fams, "responses": "responses" in fams,
            "retires": min([t for t in (deprecated, shutdown) if t] or [0]) or None,
            "vision": vision,
            "first_token_ms": speed[0] if speed else None, "tokens_per_s": speed[1] if speed else None}


def refresh(key: str, timeout: float = 20) -> dict:
    """Read the model list with this key and keep it (6 h). {} when Hopscotch can't be reached or refuses the key."""
    try:
        r = SESSION.get(f"{BASE}/models", headers={"Authorization": f"Bearer {key}"}, timeout=timeout)
        if r.status_code != 200:
            return {}
        data = {}
        for m in (r.json() or {}).get("data") or []:
            e = _entry(m)
            if e:
                data[e["id"]] = e
    except (requests.RequestException, ValueError) as e:
        log.info("hopscotch: model list not read: %s", type(e).__name__)
        return {}
    if data:
        with _CAT_LOCK:
            _CAT["data"], _CAT["at"] = data, time.time()
    return data


def catalogue(key: str = "") -> dict:
    """{model id: entry}. Read again with `key` when older than 6 h (or never read); without a key, what's kept."""
    if key and (not _CAT["data"] or time.time() - _CAT["at"] > CAT_TTL_S):
        refresh(key)
    return _CAT["data"]


def model(model_id: str, key: str = "") -> dict | None:
    return catalogue(key).get(str(model_id or ""))


# ── Claude on Anthropic's own Messages API ────────────────────────────────────────────────────────────────────────────
# On the OpenAI-style endpoint Hopscotch drops Claude's thinking text whatever is asked (measured 2026-11-25: empty
# deltas, with every reasoning / thinking switch). For the Claude models it also serves on /v1/messages (Claude Sonnet
# 5, Opus 5, Fable 5, the 4.x line -- not the 5.5 family, which it lists for chat_completions only) the Messages API
# streams the summarized thinking, caches with cache_control (8,336 written, then read), and takes tools: Kryex sends
# those through its own Claude path (readable thinking under "Show thinking", Anthropic's cache breakpoints, thinking
# kept across tool calls).
def uses_messages(model_id: str, key: str = "") -> bool:
    m = str(model_id or "")
    if "claude" not in m.lower():
        return False
    e = model(m, key)
    return bool(e and e.get("messages"))


def thinking_visible(model_id: str, key: str = "") -> bool | None:
    """Does this model's thinking text reach Kryex through Hopscotch? True: Claude on the Messages API, and the
    families that stream reasoning_content (DeepSeek, Qwen, GLM, Kimi, Grok, MiniMax -- measured); False: other Claude
    (5.5), GPT, Gemini (they think, Hopscotch passes no text); None: not known."""
    m = str(model_id or "").lower()
    if "claude" in m:
        return uses_messages(model_id, key)
    if re.search(r"deepseek|qwen|glm|kimi|grok|minimax|nemotron", m):     # Nemotron as `reasoning` (read the same)
        return True
    if re.search(r"(^|/)(gpt-|o[1-9])|gemini", m):
        return False
    return None


def price_native(model_id: str, usage: dict, key: str = "") -> float | None:
    """Exact cost of a call made through Kryex's Claude path, from its usage: input_tokens = the whole prompt,
    cache_read_tokens / cache_write_tokens, output_tokens."""
    if not isinstance(usage, dict):
        return None
    return cost(model_id, {"prompt_tokens": _int(usage.get("input_tokens")), "completion_tokens": _int(usage.get("output_tokens")),
                           "prompt_tokens_details": {"cached_tokens": _int(usage.get("cache_read_tokens")),
                                                     "cache_write_tokens": _int(usage.get("cache_write_tokens"))}}, key)


# ── prompt caching ────────────────────────────────────────────────────────────────────────────────────────────────
# Hosts measured not to cache at all (with or without breakpoints).
NO_CACHE = ("deepinfra/claude-", "deepinfra/gemini-", "atlas-cloud/gemini-3.1-pro-preview",
            # 2026-11-25, the same ~8k-token prefix sent again and again (and a 4-step tool loop): 0% read every
            # time on these GLM 5.3 Flash hosts (DeepInfra, Fireworks, W&B, Relace and Arcee read 96-99%) and on
            # Baseten's "-Fast" DeepSeek V4.1 Flash (the plain Baseten one reads 99%).
            "z-ai/glm-5.3-flash", "baseten/glm-5.3-flash", "atlas-cloud/glm-5.3-flash", "novita/glm-5.3-flash",
            "novita-ai/glm-5.3-flash", "baseten/deepseek-v4.1-flash-fast", "baseten/deepseek-v4.1-flash-1017-fast")
# Families measured caching by themselves on a repeated prefix (any host but the ones above).
_AUTO = re.compile(r"(gpt-[4-9]|gpt-oss|(^|/)o[1-9]|deepseek|qwen|mistral|codestral|devstral|magistral|kimi|glm|grok|"
                   r"llama-4|minimax|nemotron|gemini-[3-9][.0-9]*-flash)", re.I)
# Qwen on Alibaba's own cache (atlas-cloud): breakpoints, like Claude.
_QWEN_MARKS = re.compile(r"^atlas-cloud/qwen", re.I)
# Families whose automatic cache follows `prompt_cache_key` (the conversation) to the same server.
_CACHE_KEY = re.compile(r"(gpt-|(^|/)o[1-9]|grok|gemini)", re.I)
_MARK = {"type": "ephemeral"}


def marks_style(model_id: str) -> str:
    """'claude' (breakpoints, a tool result marked at message level), 'block' (breakpoints on content blocks: Qwen on
    atlas-cloud) or '' (no breakpoints: the host caches by itself, or not at all)."""
    m = str(model_id or "").lower()
    if m.startswith(NO_CACHE):
        return ""
    if "claude" in m:
        return "claude"
    if _QWEN_MARKS.search(m):
        return "block"
    return ""


def wants_marks(model_id: str) -> bool:
    return bool(marks_style(model_id))


def wants_cache_key(model_id: str) -> bool:
    m = str(model_id or "").lower()
    return not m.startswith(NO_CACHE) and bool(_CACHE_KEY.search(m))


def caching_label(model_id: str, marks_on: bool = True) -> str:
    """'on' (Kryex adds the breakpoints), 'auto' (the host caches by itself) or 'unknown' (not seen to cache)."""
    m = str(model_id or "").lower()
    if m.startswith(NO_CACHE):
        return "unknown"
    if wants_marks(m):
        return "on" if marks_on else "unknown"
    return "auto" if _AUTO.search(m) else "unknown"


def _no_ttl(cc):
    return {k: v for k, v in cc.items() if k != "ttl"} if isinstance(cc, dict) else cc


def _strip_ttl(msg):
    """A message with any one-hour ttl dropped from its breakpoints (Hopscotch refuses those)."""
    if not isinstance(msg, dict):
        return msg
    if isinstance(msg.get("cache_control"), dict) and "ttl" in msg["cache_control"]:
        msg = dict(msg, cache_control=_no_ttl(msg["cache_control"]))
    c = msg.get("content")
    if isinstance(c, list) and any(isinstance(b, dict) and isinstance(b.get("cache_control"), dict) and "ttl" in b["cache_control"] for b in c):
        msg = dict(msg, content=[dict(b, cache_control=_no_ttl(b["cache_control"])) if isinstance(b, dict) and "cache_control" in b else b
                                 for b in c])
    return msg


def _plain(content):
    """Content without breakpoints: text-only blocks become one string (what every non-Claude host takes); blocks with
    an image stay blocks, without cache_control."""
    if not isinstance(content, list):
        return content
    if all(isinstance(b, dict) and b.get("type") == "text" for b in content):
        return "".join(str(b.get("text") or "") for b in content)
    return [{k: v for k, v in b.items() if k != "cache_control"} if isinstance(b, dict) else b for b in content]


def _block_mark(msg: dict):
    """A copy of the message with a breakpoint on its last text block, or None (nothing to carry one)."""
    c = msg.get("content")
    if isinstance(c, str):
        return dict(msg, content=[{"type": "text", "text": c, "cache_control": dict(_MARK)}]) if c.strip() else None
    if isinstance(c, list):
        blocks = list(c)
        for i in range(len(blocks) - 1, -1, -1):
            b = blocks[i]
            if isinstance(b, dict) and b.get("type") == "text" and str(b.get("text") or "").strip():
                blocks[i] = dict(b, cache_control=dict(_MARK))
                return dict(msg, content=blocks)
    return None


def add_marks(messages: list, style: str, tail: bool = True) -> list:
    """Two breakpoints (Anthropic allows four): the system prompt (tools + instructions) and the newest message that
    can carry one (so the next step reads the whole conversation so far). style 'claude': a tool result is marked at
    message level. tail=False for one-off calls (a title) whose conversation is never sent again."""
    out = list(messages or [])
    if out and isinstance(out[0], dict) and out[0].get("role") == "system":
        m0 = _block_mark(out[0])
        if m0:
            out[0] = m0
    if tail:
        for i in range(len(out) - 1, max(0, len(out) - 4), -1):
            m = out[i]
            if not isinstance(m, dict) or m.get("role") == "system":
                continue
            if style == "claude" and m.get("role") == "tool" and m.get("content"):
                out[i] = dict(m, cache_control=dict(_MARK))
                break
            mm = _block_mark(m)
            if mm:
                out[i] = mm
                break
    return out


def prepare_messages(messages: list, model_id: str, mark=True, tail: bool = True) -> list:
    """The messages as this model's host caches them best. Breakpoint models (marks_style): Kryex's breakpoints when
    `mark` is truthy and the caller placed none of its own; a one-hour ttl is always dropped. Everyone else: plain
    content, no breakpoints. Deterministic (the same conversation gives the same bytes on every step); the input is
    never modified."""
    if not isinstance(messages, list):
        return messages
    style = marks_style(model_id)
    if style:
        out = [_strip_ttl(m) for m in messages]
        if mark and not _has_marks(out):
            out = add_marks(out, style, tail=tail)
        return out
    out = []
    for msg in messages:
        if isinstance(msg, dict):
            msg = {k: v for k, v in msg.items() if k != "cache_control"}
            if isinstance(msg.get("content"), list):
                msg["content"] = _plain(msg["content"])
        out.append(msg)
    return out


def _has_marks(messages) -> bool:
    for m in messages or []:
        if isinstance(m, dict):
            if "cache_control" in m:
                return True
            c = m.get("content")
            if isinstance(c, list) and any(isinstance(b, dict) and "cache_control" in b for b in c):
                return True
    return False


def cache_key(conversation: str) -> str:
    """A key for one conversation (kept for callers that want one); stable, says nothing about it."""
    return "kx-" + hashlib.sha256(str(conversation).encode("utf-8")).hexdigest()[:32] if conversation else ""


# prompt_cache_key for MANY people on one key (Kryex Pass) and for one person's many chats. Measured 2026-11-25 on GPT-6
# Luna, 6 people x 3-step tool conversations on one Hopscotch key, the same ~34k-token system prompt:
#   a key per conversation      -> a new conversation's first step read 0% from the cache, later steps 99.6%   $0.0211
#   one key per shared prompt   -> first steps 83% (100% for everyone after the first), later steps 99.6%     $0.0074
#   no key at all               -> the same as one shared key
# So the key names the shared prompt (model + the start of the system prompt), not the conversation: everyone's chats
# reuse the cached instructions and each conversation still reads its own history. OpenAI spreads one key + prefix over
# more machines above ~15 requests a minute, which lowers hits -- KRYEX_HOPSCOTCH_CACHE_GROUPS > 1 then splits the
# conversations into that many groups (each conversation always in the same group).
CACHE_GROUPS = max(1, int(os.environ.get("KRYEX_HOPSCOTCH_CACHE_GROUPS", "1") or 1))


def _system_text(messages) -> str:
    if not isinstance(messages, list) or not messages or not isinstance(messages[0], dict) or messages[0].get("role") != "system":
        return ""
    c = messages[0].get("content")
    if isinstance(c, list):
        return "".join(str(b.get("text") or "") for b in c if isinstance(b, dict))
    return str(c or "")


def group_cache_key(model_id: str, messages, conversation: str = "") -> str:
    """prompt_cache_key shared by every conversation that starts with the same instructions on the same model."""
    shared = hashlib.sha256(f"{model_id}\n{_system_text(messages)[:4000]}".encode("utf-8")).hexdigest()[:24]
    if CACHE_GROUPS == 1:
        return f"kx-{shared}"
    conv = conversation or json.dumps((messages or [])[:2], sort_keys=True, default=str)
    return f"kx-{shared}-{int(hashlib.sha256(conv.encode('utf-8')).hexdigest(), 16) % CACHE_GROUPS}"


# GPT-5.5+ / GPT-6: function tools on the chat endpoint only with reasoning off.
_TOOLS_NO_REASONING = re.compile(r"(^|/)gpt-(5\.[5-9]|6)", re.I)


# Measured refusing function tools on the chat endpoint whatever is sent (2026-11-25): GPT-6 Astra on OpenAI's own host
# and novita (tools only on /v1/responses), and atlas-cloud's GPT-6 except Luna.
# (OpenAI's own GPT-6 Astra / 6.1 Sol / 6.2 now go through the Responses API instead: uses_responses.)
_TOOLS_REFUSED = re.compile(r"^(novita/gpt-6(\.[0-9]+)?-astra|atlas-cloud/gpt-6[.0-9a-z-]*)$", re.I)


def tools_refused(model_id: str) -> bool:
    return bool(_TOOLS_REFUSED.match(str(model_id or "")))


def tools_need_no_reasoning(model_id: str) -> bool:
    return bool(_TOOLS_NO_REASONING.search(str(model_id or "")))


def tools_refused_message(model_id: str) -> str:
    e = model(model_id)
    name = f"{e['name']} ({e['host']})" if e else model_id
    # "doesn't support tools": the words Kryex's failure card (app/chat/failures.py) reads as tools_unsupported.
    return (f"{name} doesn't support tools through Hopscotch's chat endpoint (OpenAI allows tools there only with "
            f"reasoning off, and this model or host doesn't take that). Pick another model for this chat: GPT-5.6 "
            f"Terra, Claude or Qwen work with tools on Hopscotch.")


# ── Hopscotch's Responses API, for the GPT-6 models its chat endpoint refuses with tools ───────────────────────────
# Measured 2026-11-25: GPT-6 Astra, GPT-6.1 Sol, GPT-6.2 Astra and GPT-6.2 Sol (OpenAI's own host) take no reasoning
# 'none', and the chat endpoint takes function tools only at 'none' -- so with tools it refused them whatever was sent.
# The same models on /v1/responses take tools at any effort (low ... max), cache the conversation (a tool loop's second
# step read 99% of its prompt from the cache) and need no reasoning items passed back. Kryex sends such a call there in
# the Responses shape and reads the answer back in Chat Completions' shape, so everything after it -- usage, cost,
# caching, the failure card, both apps -- is the same code. GPT-6 Luna / Sol and GPT-6.1 Terra stay on the chat
# endpoint (they take 'none' with tools there; Luna is a Kryex model and was measured there).
_RESPONSES_WITH_TOOLS = re.compile(r"^openai-main/(gpt-6-astra|gpt-6\.1-sol|gpt-6\.2-(astra|sol))$", re.I)


def uses_responses(model_id: str, tools: bool = False, key: str = "") -> bool:
    """Should this call go to /v1/responses? A measured model, with tools in the request, that Hopscotch serves there
    (the model list says so; an unknown list is trusted to the measurement)."""
    if not tools or not _RESPONSES_WITH_TOOLS.search(str(model_id or "")):
        return False
    e = model(model_id, key)
    return e is None or bool(e.get("responses"))


def _text_of(content) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(str(p.get("text") or "") for p in content
                       if isinstance(p, dict) and p.get("type") in (None, "text", "input_text", "output_text"))
    return ""


def _input_parts(content):
    if isinstance(content, str):
        return content
    parts = []
    for p in content or []:
        if not isinstance(p, dict):
            continue
        t = p.get("type")
        if t in (None, "text", "input_text") and p.get("text") is not None:
            parts.append({"type": "input_text", "text": str(p["text"])})
        elif t == "image_url":
            u = p.get("image_url")
            u = u.get("url") if isinstance(u, dict) else u
            if u:
                parts.append({"type": "input_image", "image_url": str(u)})
        elif t in ("input_image", "input_file"):
            parts.append({k: v for k, v in p.items() if k != "cache_control"})
    return parts or ""


def responses_body(body: dict, model_id: str = "") -> dict:
    """A Chat Completions request (after prepare_body and the effort fields) as /v1/responses takes it: system text as
    `instructions`, an assistant's tool calls and the tool results as their own items, tools / limits / effort renamed.
    A reasoning 'none' is left out (these models refuse it; no field = no reasoning, measured). Nothing is stored."""
    sys_txt, items = [], []
    for m in body.get("messages") or []:
        if not isinstance(m, dict):
            continue
        role = m.get("role")
        if role in ("system", "developer"):
            t = _text_of(m.get("content"))
            if t:
                sys_txt.append(t)
        elif role == "tool":
            c = m.get("content")
            out = c if isinstance(c, str) else (_text_of(c) or json.dumps(c))
            items.append({"type": "function_call_output", "call_id": str(m.get("tool_call_id") or ""), "output": out})
        elif role == "assistant":
            t = _text_of(m.get("content"))
            if t:
                items.append({"role": "assistant", "content": t})
            for tc in m.get("tool_calls") or []:
                f = (tc or {}).get("function") or {}
                items.append({"type": "function_call", "call_id": str(tc.get("id") or ""), "name": str(f.get("name") or ""),
                              "arguments": f.get("arguments") if isinstance(f.get("arguments"), str) else json.dumps(f.get("arguments") or {})})
        else:
            items.append({"role": "user", "content": _input_parts(m.get("content"))})
    out = {"model": body.get("model") or model_id, "input": items, "store": False}
    if sys_txt:
        out["instructions"] = "\n\n".join(sys_txt)
    if body.get("stream"):
        out["stream"] = True
    mt = body.get("max_completion_tokens") or body.get("max_tokens")
    if mt:
        out["max_output_tokens"] = int(mt)
    tools = []
    for t in body.get("tools") or []:
        f = (t or {}).get("function") if isinstance(t, dict) and isinstance(t.get("function"), dict) else t
        if isinstance(f, dict) and f.get("name"):
            tools.append({"type": "function", "name": f["name"],
                          **({"description": f["description"]} if f.get("description") else {}),
                          "parameters": f.get("parameters") or {"type": "object", "properties": {}}})
    if tools:
        out["tools"] = tools
    tc = body.get("tool_choice")
    if isinstance(tc, str):
        out["tool_choice"] = tc
    elif isinstance(tc, dict) and ((tc.get("function") or {}).get("name") or tc.get("name")):
        out["tool_choice"] = {"type": "function", "name": (tc.get("function") or {}).get("name") or tc.get("name")}
    if "parallel_tool_calls" in body:
        out["parallel_tool_calls"] = bool(body["parallel_tool_calls"])
    eff = body.get("reasoning_effort")
    if isinstance(body.get("reasoning"), dict) and body["reasoning"].get("effort"):
        eff = body["reasoning"]["effort"]
    if eff and eff != "none":
        out["reasoning"] = {"effort": str(eff)}
    for k in ("prompt_cache_key", "temperature", "top_p", "user"):
        if body.get(k) is not None:
            out[k] = body[k]
    return out


def responses_usage(u) -> dict:
    """/v1/responses usage in Chat Completions' shape (prompt_tokens = the whole prompt, cached / written inside it)."""
    if not isinstance(u, dict):
        return {}
    itd = u.get("input_tokens_details") if isinstance(u.get("input_tokens_details"), dict) else {}
    otd = u.get("output_tokens_details") if isinstance(u.get("output_tokens_details"), dict) else {}
    inp, out = _int(u.get("input_tokens")), _int(u.get("output_tokens"))
    d = {"cached_tokens": _int(itd.get("cached_tokens"))}
    if itd.get("cache_write_tokens") is not None:
        d["cache_write_tokens"] = _int(itd.get("cache_write_tokens"))
    res = {"prompt_tokens": inp, "completion_tokens": out, "total_tokens": _int(u.get("total_tokens")) or inp + out,
           "prompt_tokens_details": d, "completion_tokens_details": {"reasoning_tokens": _int(otd.get("reasoning_tokens"))}}
    if u.get("cost") is not None:
        res["cost"] = u["cost"]
    return res


def _finish_of(resp: dict, n_calls: int) -> str:
    if n_calls:
        return "tool_calls"
    why = ((resp or {}).get("incomplete_details") or {}).get("reason") if isinstance(resp, dict) else None
    return "length" if why in ("max_output_tokens", "max_tokens") else "stop"


def responses_to_chat_lines(lines, model_id: str = ""):
    """/v1/responses server-sent events -> Chat Completions ones (bytes lines, b"" between events): the text, each
    function call (its id, name, then its arguments as they come), the finish reason, the usage in the chat shape, and
    an error as {"error": {...}}. Ends with [DONE]."""
    rid, calls, sent_args, n_calls, done = "resp", {}, set(), 0, False

    def ev_line(obj):
        return b"data: " + json.dumps(obj).encode()

    def chunk(delta, finish=None):
        return ev_line({"id": rid, "object": "chat.completion.chunk", "model": model_id,
                        "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]})
    for raw in lines:
        if not raw:
            continue
        line = (raw if isinstance(raw, (bytes, bytearray)) else str(raw).encode()).strip()
        if not line.startswith(b"data:"):
            continue
        data = line[5:].strip()
        if not data or data == b"[DONE]":
            continue
        try:
            ev = json.loads(data)
        except Exception:
            continue
        t = str(ev.get("type") or "")
        if t == "response.created":
            rid = str((ev.get("response") or {}).get("id") or rid)
        elif t == "response.output_text.delta":
            if ev.get("delta"):
                yield chunk({"content": ev["delta"]}); yield b""
        elif t in ("response.reasoning_summary_text.delta", "response.reasoning_text.delta"):
            if ev.get("delta"):
                yield chunk({"reasoning_content": ev["delta"]}); yield b""
        elif t == "response.output_item.added" and (ev.get("item") or {}).get("type") == "function_call":
            it = ev["item"]
            key = it.get("id") or ev.get("output_index")
            calls[key] = idx = n_calls
            n_calls += 1
            first = it.get("arguments") or ""
            if first:
                sent_args.add(idx)
            yield chunk({"tool_calls": [{"index": idx, "id": str(it.get("call_id") or it.get("id") or f"call_{idx}"), "type": "function",
                                         "function": {"name": str(it.get("name") or ""), "arguments": first}}]}); yield b""
        elif t == "response.function_call_arguments.delta":
            idx = calls.get(ev.get("item_id"), calls.get(ev.get("output_index")))
            if idx is not None and ev.get("delta"):
                sent_args.add(idx)
                yield chunk({"tool_calls": [{"index": idx, "function": {"arguments": ev["delta"]}}]}); yield b""
        elif t == "response.output_item.done" and (ev.get("item") or {}).get("type") == "function_call":
            it = ev["item"]
            idx = calls.get(it.get("id"), calls.get(ev.get("output_index")))
            if idx is not None and idx not in sent_args and it.get("arguments"):
                sent_args.add(idx)
                yield chunk({"tool_calls": [{"index": idx, "function": {"arguments": it["arguments"]}}]}); yield b""
        elif t in ("response.completed", "response.incomplete"):
            resp = ev.get("response") or {}
            yield chunk({}, finish=_finish_of(resp, n_calls) if t == "response.completed" else
                        ("tool_calls" if n_calls else "length")); yield b""
            u = responses_usage(resp.get("usage"))
            if u:
                yield ev_line({"id": rid, "object": "chat.completion.chunk", "model": model_id, "choices": [], "usage": u}); yield b""
            done = True
        elif t in ("response.failed", "error"):
            err = (ev.get("response") or {}).get("error") if t == "response.failed" else (ev.get("error") or ev)
            msg = (err or {}).get("message") if isinstance(err, dict) else str(err or "")
            yield ev_line({"error": {"message": str(msg or "The model stopped with an error.")[:800]}}); yield b""
            done = True
    if not done:
        yield chunk({}, finish="tool_calls" if n_calls else "stop"); yield b""
    yield b"data: [DONE]"; yield b""


def responses_to_chat_json(obj: dict, model_id: str = "") -> dict:
    """A whole /v1/responses answer as a Chat Completions one."""
    text, calls = "", []
    for it in (obj or {}).get("output") or []:
        if not isinstance(it, dict):
            continue
        if it.get("type") == "message":
            text += "".join(str(c.get("text") or "") for c in it.get("content") or []
                            if isinstance(c, dict) and c.get("type") in ("output_text", "text"))
        elif it.get("type") == "function_call":
            calls.append({"id": str(it.get("call_id") or it.get("id") or f"call_{len(calls)}"), "type": "function",
                          "function": {"name": str(it.get("name") or ""), "arguments": it.get("arguments") or "{}"}})
    msg = {"role": "assistant", "content": text or None}
    if calls:
        msg["tool_calls"] = calls
    return {"id": str((obj or {}).get("id") or "resp"), "object": "chat.completion", "model": model_id,
            "choices": [{"index": 0, "message": msg, "finish_reason": _finish_of(obj, len(calls))}],
            "usage": responses_usage((obj or {}).get("usage"))}


class _ResponsesAsChat:
    """A /v1/responses answer that reads like a Chat Completions one to gateway._proxy_openai: the same status, text and
    errors; a 200 stream's lines and a whole answer's JSON in the chat shape."""

    def __init__(self, r, model_id: str):
        self._r, self._model = r, model_id
        self.status_code, self.headers = r.status_code, r.headers

    @property
    def text(self):
        return self._r.text

    def json(self):
        j = self._r.json()
        return responses_to_chat_json(j, self._model) if self.status_code == 200 else j

    def iter_lines(self, decode_unicode=False, **kw):
        it = responses_to_chat_lines(self._r.iter_lines(), self._model)
        return (l.decode() for l in it) if decode_unicode else it

    def close(self):
        self._r.close()

    def __getattr__(self, name):
        return getattr(self._r, name)


def responses_post(url: str, headers=None, json=None, stream=False, timeout=None, allow_redirects=False, **kw):
    """SESSION.post for a call that goes to /v1/responses: the Chat Completions body in, a chat-shaped answer out."""
    body = responses_body(json or {}, (json or {}).get("model") or "")
    u = url.rsplit("/chat/completions", 1)[0] + "/responses" if url.endswith("/chat/completions") else url
    r = SESSION.post(u, headers=headers, json=body, stream=stream, timeout=timeout, allow_redirects=allow_redirects, **kw)
    return _ResponsesAsChat(r, body.get("model") or "")


def prepare_body(body: dict, model_id: str, conversation: str = "", marks_on: bool = True, tail: bool = True) -> dict:
    """The whole request as Hopscotch serves this model best: messages (prepare_messages), prompt_cache_key for the
    families that follow it, reasoning off for a GPT-5.5+/6 call that brings tools (unless the caller set an effort).
    A new dict; the input is never modified."""
    out = dict(body)
    if isinstance(out.get("messages"), list):
        out["messages"] = prepare_messages(out["messages"], model_id, mark=marks_on, tail=tail)
    if wants_cache_key(model_id) and not out.get("prompt_cache_key") and isinstance(out.get("messages"), list):
        out["prompt_cache_key"] = group_cache_key(model_id, out["messages"], conversation)
    # GPT-5.5+ / 6: reasoning off unless the caller set an effort. With tools it is the only way the chat endpoint takes
    # them; without, the model thinks unseen (Kryex offers no effort for it and shows no thinking) -- a chat title cost
    # 4x and took 1.8 s longer for the same words (GPT-6 Luna, 2026-11-25).
    if tools_need_no_reasoning(model_id) and "reasoning_effort" not in out and "reasoning" not in out:
        # GPT-6 Astra / 6.1 Sol / 6.2 take no 'none' at all: 'low' is their least (0 reasoning tokens, measured)
        out["reasoning_effort"] = "low" if _RESPONSES_WITH_TOOLS.search(str(model_id or "")) else "none"
    return out


# ── usage and cost ────────────────────────────────────────────────────────────────────────────────────────────────
_ANTHROPIC_USAGE_KEYS = ("cache_read_input_tokens", "cache_creation_input_tokens", "cache_write_1h_input_tokens",
                         "claude_cache_creation_5_m_tokens", "claude_cache_creation_1_h_tokens")


def _int(v) -> int:
    try:
        return max(0, int(v or 0))
    except (TypeError, ValueError):
        return 0


def normalize_usage(u):
    """Hopscotch's usage in OpenAI's shape: prompt_tokens = the whole prompt, prompt_tokens_details.cached_tokens =
    read from the cache, .cache_write_tokens = written. Anthropic-shaped usage (prompt_tokens without the cache) is
    folded in; the Anthropic-only keys are dropped so nothing downstream counts the cache twice. Non-dicts unchanged."""
    if not isinstance(u, dict):
        return u
    d = dict(u.get("prompt_tokens_details") or {}) if isinstance(u.get("prompt_tokens_details"), dict) else {}
    anthropic = "cache_read_input_tokens" in u or "cache_creation_input_tokens" in u
    prompt, out = _int(u.get("prompt_tokens")), _int(u.get("completion_tokens"))
    if anthropic:
        read = _int(u.get("cache_read_input_tokens"))
        write = _int(u.get("cache_creation_input_tokens"))
        total_in = prompt + read + write
    else:
        read = _int(d.get("cached_tokens"))
        write = _int(d.get("cache_write_tokens")) or _int(u.get("claude_cache_creation_5_m_tokens"))
        total_in = prompt
        tot = u.get("total_tokens")
        # a host that reports the cache outside prompt_tokens without Anthropic's key names: total_tokens tells
        if isinstance(tot, int) and (read or write) and tot == prompt + out + read + write and prompt < read + write:
            total_in = prompt + read + write
    res = {k: v for k, v in u.items() if k not in _ANTHROPIC_USAGE_KEYS}
    res["prompt_tokens"] = total_in
    d["cached_tokens"] = min(read, total_in)
    if write:
        d["cache_write_tokens"] = min(write, total_in)
    res["prompt_tokens_details"] = d
    return res


def cost(model_id: str, usage: dict, key: str = "") -> float | None:
    """Dollars for one call from OpenAI-shaped usage (normalize_usage), at the model's Hopscotch rates -- what Hopscotch
    charges for it. None when the model or a rate isn't known."""
    e = model(model_id, key)
    if not e or e.get("in") is None or e.get("out") is None or not isinstance(usage, dict):
        return None
    d = usage.get("prompt_tokens_details") if isinstance(usage.get("prompt_tokens_details"), dict) else {}
    total_in, out = _int(usage.get("prompt_tokens")), _int(usage.get("completion_tokens"))
    read, write = min(_int(d.get("cached_tokens")), total_in), _int(d.get("cache_write_tokens"))
    fresh = max(0, total_in - read - write)
    cr = e["in"] if e.get("cache_read") is None else e["cache_read"]
    cw = e["in"] if e.get("cache_write") is None else e["cache_write"]
    return round(fresh * e["in"] + read * cr + write * cw + out * e["out"], 10)


# ── the model picker ──────────────────────────────────────────────────────────────────────────────────────────────
_FIRST_PARTY = ("anthropic", "openai-main", "google", "google-ai-studio", "deepseek", "mistral", "xai", "moonshot")


def _per_m(v) -> str:
    if v is None:
        return ""
    x = v * 1e6                                   # dollars per million tokens: $4, $0.20, $2.50, $0.006
    if x >= 0.01:
        s = f"{x:.2f}"
        return "$" + (s[:-3] if s.endswith(".00") else s)
    if x == 0:
        return "$0"
    import math
    places = max(4, -int(math.floor(math.log10(x))) + 1)       # two significant digits: $0.006, $0.00004
    return "$" + (f"{x:.{places}f}".rstrip("0").rstrip(".") or "0")


# Every model id names the HOST serving it. The same model is often offered by its maker's own servers AND by other
# companies that resell it (atlas-cloud, deepinfra, eachlabs, novita, baseten, arcee, ...): same model, usually the
# same price, but different speed and reliability (Hopscotch's own 24 h figures: GPT-6 Luna first word 0.86 s on
# OpenAI's servers vs 1.85 s on Atlas Cloud's, 378 vs 166 tokens a second). The picker says which is which.
_HOST_NAMES = {"openai-main": "OpenAI", "anthropic": "Anthropic", "google": "Google", "google-ai-studio": "Google AI Studio",
               "atlas-cloud": "Atlas Cloud", "deepinfra": "DeepInfra", "eachlabs": "Eachlabs", "baseten": "Baseten",
               "novita": "Novita", "arcee": "Arcee", "fireworks-ai": "Fireworks", "together": "Together AI",
               "groq": "Groq", "deepseek": "DeepSeek", "mistral": "Mistral", "xai": "xAI", "moonshot": "Moonshot",
               "cerebras": "Cerebras", "novita-ai": "Novita AI", "byteplus": "BytePlus", "wandb": "W&B",
               "relace": "Relace", "wafer": "Wafer", "z-ai": "Z.ai", "moonshot-kimi": "Moonshot",
               "google-aistudio": "Google AI Studio", "vertex-ai": "Google Vertex AI", "cohere": "Cohere",
               "morph": "Morph", "makora": "Makora", "akash": "Akash", "darkbloom": "Darkbloom"}
# A host that IS the model's maker, and the maker's model names.
_MAKER_HOSTS = {"openai-main": re.compile(r"^(gpt-|o[1-9]|chatgpt)", re.I), "anthropic": re.compile(r"claude", re.I),
                "google": re.compile(r"gemini|gemma", re.I), "google-ai-studio": re.compile(r"gemini|gemma", re.I),
                "deepseek": re.compile(r"deepseek", re.I), "xai": re.compile(r"grok", re.I),
                "mistral": re.compile(r"mistral|codestral|devstral|magistral|ministral|pixtral", re.I),
                "moonshot": re.compile(r"kimi", re.I), "moonshot-kimi": re.compile(r"kimi", re.I),
                "z-ai": re.compile(r"glm", re.I), "google-aistudio": re.compile(r"gemini|gemma", re.I),
                "vertex-ai": re.compile(r"gemini|gemma", re.I), "cohere": re.compile(r"command|aya|c4ai", re.I)}


def host_name(host: str) -> str:
    return _HOST_NAMES.get(host) or str(host).replace("-", " ").title()


def official(model_id: str) -> bool:
    """The model runs on its maker's own servers (openai-main/gpt-6-luna, anthropic/claude-...)."""
    host, _, name = str(model_id or "").partition("/")
    pat = _MAKER_HOSTS.get(host)
    return bool(pat and pat.search(name))


def tools_ok(e: dict):
    """True / False / None: can Kryex use tools with this model here. Kryex turns reasoning off for a GPT-5.5+/6 call
    with tools (the only way that endpoint takes them -- measured working on GPT-5.6 Luna even where Hopscotch's list
    says "no"); the ones measured refusing tools anyway are False; otherwise the list's own word."""
    mid = e.get("id") or ""
    if tools_refused(mid):
        return False
    if tools_need_no_reasoning(mid):
        return True
    return e.get("tools")


# What one agent step costs, per token of its prompt: in a tool loop ~90% of the prompt is read from the cache and the
# reply is short (~5% of the prompt) -- so a host without a cache discount costs several times more in real use even
# at the same list price. Used only to rank hosts of the same model and say how they compare.
AGENT_CACHED, AGENT_OUT = 0.9, 0.05


def agent_cost(e: dict):
    """Dollars per prompt token of a typical agent step on this host, or None without prices. A host that doesn't
    cache (or prices no cache read) pays the full input rate for the cached part."""
    if e.get("in") is None or e.get("out") is None:
        return None
    no_cache = str(e.get("id") or "").lower().startswith(NO_CACHE) or caching_label(e.get("id") or "") == "unknown"
    cr = e["in"] if (no_cache or e.get("cache_read") is None) else e["cache_read"]
    return (1 - AGENT_CACHED) * e["in"] + AGENT_CACHED * cr + AGENT_OUT * e["out"]


def _recommend(rows: list) -> None:
    """Among the hosts of the same model, the one to recommend: the lowest cost of a real agent step (agent_cost --
    prompt caching counted), and within 5% of that the maker's own servers (same price as the maker's list, 21 of 21
    checked against OpenRouter on 2026-11-25, and the most reliable in the tests), then the fastest to its first word.
    Its note starts "Recommended"; every other host says how its cost compares ("costs 33% more", "about 4x the cost",
    "40% cheaper"), so nothing cheaper is ever hidden."""
    groups: dict = {}
    for r in rows:
        groups.setdefault(r["_name"], []).append(r)
    for g in groups.values():
        if len(g) < 2:
            continue
        priced = [r for r in g if r["_eff"] is not None]
        # Kryex sends tools on every Chat and Code step: a host that refuses them is never the one to pick.
        usable = [r for r in priced if r.get("tools") is not False] or priced
        if not usable:
            continue
        low = min(r["_eff"] for r in usable)
        near = [r for r in usable if r["_eff"] <= low * 1.05]
        best = min(near, key=lambda r: (0 if r["official"] else 1, r["_first"] or 1e9, r["_eff"]))
        best["recommended"] = True
        for r in g:
            if r is best:
                continue
            why = ("no_tools" if r.get("tools") is False else "no_caching" if r["caching"] == "unknown"
                   else "cost" if r["_eff"] is not None and r["_eff"] >= 1.5 * best["_eff"] else "")
            if why:
                r["better"] = {"id": best["id"], "label": best.get("label") or best["id"], "why": why}
        for r in g:
            if r is best:
                head = "Recommended"
            elif r["_eff"] is not None and best["_eff"]:
                d = r["_eff"] / best["_eff"] - 1
                head = (f"about {d + 1:.0f}x the cost" if d >= 0.95 else f"costs {d * 100:.0f}% more" if d >= 0.01
                        else f"{-d * 100:.0f}% cheaper" if d <= -0.01 else "same cost")
            else:
                head = ""
            r["note"] = " · ".join(x for x in (head, r["note"]) if x)


def picker_entries(key: str = "") -> list:
    """Chat models for the app's model picker (the desktop's /models/discover shape): {id, label, context_window,
    max_output_tokens, free, vision, tools, caching, extra: "in $2/M · out $10/M · cached $0.10/M"}, the model's own
    host first among its namesakes (Claude on anthropic/ before resellers)."""
    out = []
    for e in catalogue(key).values():
        extra = []
        if e.get("in") is not None:
            extra.append(f"in {_per_m(e['in'])}/M")
        if e.get("out") is not None:
            extra.append(f"out {_per_m(e['out'])}/M")
        if e.get("cache_read") is not None and not e["id"].lower().startswith(NO_CACHE):   # measured never caching
            extra.append(f"cached {_per_m(e['cache_read'])}/M")
        cache = caching_label(e["id"])
        if cache == "unknown" and e["id"].lower().startswith(NO_CACHE):
            extra.append("no prompt caching")
        if e.get("retires"):
            extra.append("retires " + time.strftime("%b %Y", time.gmtime(e["retires"])))
        tools = tools_ok(e)
        if tools is False:
            extra.append("no tools on Hopscotch" if tools_refused(e["id"]) else "no tools")
        first, tps = e.get("first_token_ms"), e.get("tokens_per_s")
        speed = []
        if isinstance(first, (int, float)) and first > 0:
            speed.append(f"{first / 1000:.1f}s to first word")
        if isinstance(tps, (int, float)) and tps > 0:
            speed.append(f"{tps:.0f} tok/s")
        mine = official(e["id"])
        free = (e.get("in") == 0 and e.get("out") == 0) if e.get("in") is not None and e.get("out") is not None else None
        out.append({"id": e["id"], "label": f"{e['name']} · {'by' if mine else 'via'} {host_name(e['host'])}",
                    "context_window": e.get("context_window"), "max_output_tokens": e.get("max_output_tokens"),
                    "free": free, "vision": e.get("vision"), "tools": tools, "caching": cache, "official": mine,
                    "host": e["host"], "host_name": host_name(e["host"]),
                    # the line under the name: Hopscotch's measured speed for this host (the name already says
                    # "by <maker>" for the maker's own servers or "via <host>" for a reseller); prices on the right
                    "note": " · ".join(speed), "extra": " · ".join(extra),
                    "_name": str(e["name"]).lower(), "_first": first if isinstance(first, (int, float)) else None,
                    "_eff": agent_cost(e),
                    "_sort": (str(e["name"]).lower(), 0 if mine else 1, 0 if cache != "unknown" else 1,
                              first if isinstance(first, (int, float)) and first > 0 else 1e9,
                              e.get("in") if e.get("in") is not None else 1e9)})
    _recommend(out)
    out.sort(key=lambda x: (x["_sort"][0], 0 if x.get("recommended") else 1) + x["_sort"][1:])
    for x in out:
        for k in ("_sort", "_name", "_first", "_eff"):
            x.pop(k, None)
    return out



_BETTER = {"at": -1.0, "map": {}}


def better_for(model_id: str) -> dict | None:
    """The same model on a host that caches / takes tools / costs far less ({id, label, why}), from the picker's own
    recommendation; None when this host is the one to use or nothing is known yet. Never reads the model list."""
    if not _CAT["data"]:
        return None
    if _BETTER["at"] != _CAT["at"]:
        _BETTER["map"] = {e["id"]: e["better"] for e in picker_entries() if e.get("better")}
        _BETTER["at"] = _CAT["at"]
    return _BETTER["map"].get(str(model_id or ""))

# ── the account: what's left, what was spent ──────────────────────────────────────────────────────────────────────
def check_key(key: str) -> dict:
    """{ok, error?}: GET /v1/key answers only a working key."""
    try:
        r = SESSION.get(f"{BASE}/key", headers={"Authorization": f"Bearer {key}"}, timeout=12)
    except requests.RequestException:
        return {"ok": False, "error": "Hopscotch didn't answer. Try again in a moment."}
    return {"ok": True} if r.status_code == 200 else {"ok": False, "error": "Hopscotch didn't accept that key."}


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def account(key: str, days: int = 7) -> dict:
    """The desktop's /models/openrouter-account shape, from Hopscotch's live figures: the key (spend today / this
    week / this month / in all, its limit and what's left), the account's balance, and the charges per model for the
    last `days` days (exact, as Hopscotch bills them). Never includes the key."""
    hdr = {"Authorization": f"Bearer {key}"}
    try:
        r = SESSION.get(f"{BASE}/key", headers=hdr, timeout=12)
    except requests.RequestException:
        return {"ok": False, "error": "Hopscotch didn't answer. Try again in a moment."}
    if r.status_code != 200:
        return {"ok": False, "error": "Hopscotch didn't accept this key (revoked, or the account is closed). Add it again."}
    d = (r.json() or {}).get("data") or {}
    info = {k: d.get(k) for k in ("label", "usage", "usage_daily", "usage_weekly", "usage_monthly", "limit",
                                   "limit_remaining", "limit_reset", "is_free_tier")}
    info["label"] = "Hopscotch key"               # Hopscotch's own label is an internal id
    balance = credits = None
    try:
        b = SESSION.get(f"{BASE}/balance", headers=hdr, timeout=12)
        if b.status_code == 200:
            bj = b.json() or {}
            balance = {"available": _num(bj.get("available_balance")), "settled": _num(bj.get("settled_balance")),
                       "reserved": _num(bj.get("outstanding_reservations")), "currency": bj.get("currency") or "USD"}
            if balance["available"] is not None:
                credits = {"total_credits": balance["available"], "total_usage": 0, "balance_only": True}
    except (requests.RequestException, ValueError):
        pass
    by_model = []
    try:
        u = SESSION.get(f"{BASE}/usage", headers=hdr, timeout=15)
        if u.status_code == 200:
            since = time.strftime("%Y-%m-%d", time.gmtime(time.time() - (days - 1) * 86400))
            for row in (u.json() or {}).get("data") or []:
                if str(row.get("day") or "") >= since:
                    by_model.append({"day": row.get("day"), "model": row.get("model"), "requests": row.get("requests"),
                                     "tokens": row.get("total_tokens"), "charge": _num(row.get("charge"))})
            by_model.sort(key=lambda x: (str(x["day"]), x["charge"] or 0), reverse=True)
    except (requests.RequestException, ValueError):
        pass
    return {"ok": True, "provider": "hopscotch", "key": info, "credits": credits, "balance": balance,
            "usage_by_model": by_model[:200], "checked_at": int(time.time()), "account_saved": True}


def warm(key: str) -> None:
    """Read the model list in the background when it's older than 6 h (or never read): prices for the reply's cost,
    names and context windows for the lists. Returns at once."""
    if not key or (_CAT["data"] and time.time() - _CAT["at"] <= CAT_TTL_S) or _WARMING.is_set():
        return
    _WARMING.set()

    def run():
        try:
            refresh(key)
        finally:
            _WARMING.clear()
    threading.Thread(target=run, name="hopscotch-models", daemon=True).start()


_WARMING = threading.Event()

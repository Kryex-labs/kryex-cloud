"""Effort levels: what each model supports and how to ask for it.

ONE copy of this file lives in the desktop app (app/backend/effort_caps.py) and an
identical copy in the cloud (app/effort_caps.py) — the desktop decides what a person
can pick for their own keys, the gateway decides (and enforces) it for Kryex models.
Keep the two byte-identical; tests compare them.

Canonical levels, lowest to highest:
    off < low < medium < high < xhigh < max      ("xhigh" is shown as "Extra")
plus "on" for models that can only switch thinking on or off.

A model's *spec* is a small dict:
    {"style": "...",            # how the level is sent (see wire_* below)
     "levels": [...],           # what the person can choose, low to high
     "default": "...",          # what the provider does when we send nothing
     ...style-specific keys}
or None when the model has no effort control we trust. Unknown models get None:
the picker hides Effort and the request is byte-for-byte what it was before.

Facts come from the providers' own docs (checked 2026-10-19) and, for OpenRouter,
its live /api/v1/models metadata. When a provider still rejects a level we sent,
the caller retries once without it and remembers (see is_effort_rejection).
"""
from __future__ import annotations

import re

LEVELS = ("off", "low", "medium", "high", "xhigh", "max")
TOGGLE = ("off", "on")
RANK = {"off": 0, "low": 1, "on": 2, "medium": 2, "high": 3, "xhigh": 4, "max": 5}
LABELS = {"off": "Off", "on": "On", "low": "Low", "medium": "Medium", "high": "High",
          "xhigh": "Extra", "max": "Max"}

# Output-token floor for the higher levels: thinking shares max_tokens with the reply,
# so a deep think inside the old 8k budget ends in an empty, cut-off answer.
_OUTPUT_FLOOR = {"high": 16000, "xhigh": 32000, "max": 64000}
# Stream time limits (seconds): a max-effort turn can legitimately think for minutes.
_HARD_TIMEOUT = {"high": 600, "xhigh": 900, "max": 1200}


def normalize_level(v) -> str:
    """Anything a client or provider might say -> a canonical level, or ''."""
    s = str(v or "").strip().lower()
    alias = {"none": "off", "disabled": "off", "false": "off", "minimal": "low",
             "extra": "xhigh", "x-high": "xhigh", "ultra": "max", "maximum": "max",
             "enabled": "on", "true": "on", "default": ""}
    s = alias.get(s, s)
    return s if (s in LEVELS or s == "on") else ""


def clamp(spec: dict | None, level: str, cap: str | None = None) -> str:
    """The level we will actually send: `level` if the model supports it and it's within
    `cap`, else the nearest supported level below it (or the lowest one). '' = send nothing."""
    level = normalize_level(level)
    if not spec or not level:
        return ""
    levels = list(spec.get("levels") or [])
    if not levels:
        return ""
    cap = normalize_level(cap)
    limit = RANK[cap] if cap else 99
    allowed = [l for l in levels if RANK[l] <= limit] or levels[:1]
    if level in allowed:
        return level
    below = [l for l in allowed if RANK[l] <= RANK[level]]
    return below[-1] if below else allowed[0]


def output_floor(spec: dict | None, level: str) -> int:
    if not spec or not level:
        return 0
    return min(_OUTPUT_FLOOR.get(level, 0), int(spec.get("max_out") or 32000))


def hard_timeout(level: str, default: int = 280) -> int:
    return max(default, _HARD_TIMEOUT.get(level or "", 0))


# ── model id normalisation ───────────────────────────────────────────────────
def _norm(model_id: str) -> str:
    s = str(model_id or "").strip().lower()
    s = s.split("@", 1)[0]                                   # vertex "claude-opus-4-5@20251101"
    s = re.sub(r"^(models/|publishers/[^/]+/models/)", "", s)
    s = re.sub(r"^((global|us|eu|jp|apac)\.)?(anthropic|openai|google|xai|x-ai|deepseek)[./]", "", s)
    s = re.sub(r"-v\d+(:\d+)?$", "", s)                      # bedrock "-v1:0"
    return s


def _claude_key(model_id: str) -> str:
    s = _norm(model_id).replace(".", "-")
    s = re.sub(r"-(\d{8})$", "", s)                           # "-20251101"
    return s


# ── Anthropic (direct, Vertex, Foundry, and the gateway's anthropic kind) ─────
# off: how thinking is switched off. "disabled"/"between_tools" are only accepted at effort
# <= high, which our "off" (no effort sent -> model default, never above high) satisfies.
# optin: thinking only happens when we send {"type":"adaptive"} (older 4.6-4.8 models).
_CLAUDE = [
    # (prefix,                levels,                                        default,  off,             optin)
    ("claude-opus-5-5",      ("low", "medium", "high", "xhigh", "max"),     "medium", None,            False),
    ("claude-fable-5-1",     ("low", "medium", "high", "xhigh", "max"),     "high",   None,            False),
    ("claude-mythos-5-1",    ("low", "medium", "high", "xhigh", "max"),     "high",   None,            False),
    ("claude-fable-5",       ("low", "medium", "high", "xhigh", "max"),     "high",   None,            False),
    ("claude-mythos-5",      ("low", "medium", "high", "xhigh", "max"),     "high",   None,            False),
    ("claude-mythos-preview", ("low", "medium", "high", "max"),             "high",   None,            False),
    ("claude-sonnet-5-5",    ("off", "low", "medium", "high", "xhigh", "max"), "high", "between_tools", False),
    ("claude-haiku-5-5",     ("off", "low", "medium", "high", "xhigh", "max"), "medium", "disabled",   False),
    ("claude-opus-5",        ("off", "low", "medium", "high", "xhigh", "max"), "high", "disabled",     False),
    ("claude-sonnet-5",      ("off", "low", "medium", "high", "xhigh", "max"), "high", "disabled",     False),
    ("claude-opus-4-8",      ("off", "low", "medium", "high", "xhigh", "max"), "off",  "omit",         True),
    ("claude-opus-4-7",      ("off", "low", "medium", "high", "xhigh", "max"), "off",  "omit",         True),
    ("claude-opus-4-6",      ("off", "low", "medium", "high", "max"),       "off",    "omit",          True),
    ("claude-sonnet-4-6",    ("off", "low", "medium", "high", "max"),       "off",    "omit",          True),
    # Opus 4.5: effort only (low/medium/high). Its thinking is the budget kind, which needs
    # thinking blocks echoed back in tool loops — not offered.
    ("claude-opus-4-5",      ("low", "medium", "high"),                     "high",   None,            False),
]


def anthropic_spec(model_id: str) -> dict | None:
    k = _claude_key(model_id)
    for prefix, levels, default, off, optin in _CLAUDE:
        # Longer ids come first in the table, so "claude-opus-5" never swallows "claude-opus-5-5".
        if k == prefix or k.startswith(prefix + "-"):
            return {"style": "anthropic", "levels": list(levels), "default": default,
                    "off": off, "optin": optin, "max_out": 64000}
    return None


def wire_anthropic(spec: dict, level: str) -> dict:
    """Fields to merge into a Messages API body (thinking / output_config)."""
    if not spec or not level:
        return {}
    if level == "off":
        off = spec.get("off")
        if off in ("disabled", "between_tools"):
            return {"thinking": {"type": off}}
        return {}                                   # "omit" -> opt-in models don't think by default
    out = {"output_config": {"effort": level}}
    if spec.get("optin"):
        out["thinking"] = {"type": "adaptive"}
    return out


# ── Gemini (native generateContent: AI Studio key and Vertex) ─────────────────
_GEMINI_BUDGETS = {
    "pro":   {"low": 128, "medium": 8192, "high": 24576, "max": 32768},
    "flash": {"off": 0, "low": 1024, "medium": 8192, "high": 24576},
}


def gemini_spec(model_id: str) -> dict | None:
    m = _norm(model_id)
    m = re.sub(r"^google[./]", "", m)
    if "image" in m or "tts" in m or "embedding" in m or "live" in m:
        return None
    if m.startswith("gemini-2.5-pro"):
        return {"style": "gemini_budget", "levels": ["low", "medium", "high", "max"], "default": "low",
                "budgets": _GEMINI_BUDGETS["pro"], "max_out": 32768}
    if m.startswith("gemini-2.5-flash"):
        return {"style": "gemini_budget", "levels": ["off", "low", "medium", "high"], "default": "off",
                "budgets": _GEMINI_BUDGETS["flash"], "max_out": 32768}
    mv = re.match(r"^gemini-(\d+)(?:\.(\d+))?-(pro|flash-lite|flash)", m)
    if not mv:
        return None
    major, minor, kind = int(mv.group(1)), int(mv.group(2) or 0), mv.group(3)
    if major < 3:
        return None
    if kind == "pro":
        levels = ["low", "high"] if (major, minor) == (3, 0) else ["low", "medium", "high"]
        return {"style": "gemini_level", "levels": levels, "default": "high", "max_out": 32768}
    default = "low" if kind == "flash-lite" else ("high" if (major, minor) < (3, 5) else "medium")
    return {"style": "gemini_level", "levels": ["low", "medium", "high"], "default": default, "max_out": 32768}


def wire_gemini(spec: dict, level: str) -> dict:
    """The thinkingConfig to send — exactly one of thinkingBudget / thinkingLevel."""
    if not spec or not level:
        return {}
    if spec["style"] == "gemini_budget":
        b = spec["budgets"].get(level)
        return {} if b is None else {"thinkingBudget": b}
    return {"thinkingLevel": level}


# ── OpenAI-compatible routes ─────────────────────────────────────────────────
def _effort_spec(levels, default, max_out=32000, values=None) -> dict:
    return {"style": "reasoning_effort", "levels": list(levels), "default": default,
            "values": dict(values or {}), "max_out": max_out}


def openai_spec(model_id: str) -> dict | None:
    """OpenAI's own API and Azure OpenAI, over Chat Completions with tools. GPT-5.4 and later
    only allow tools on Chat Completions at reasoning 'none', so they get no control here."""
    m = _norm(model_id)
    if re.match(r"^o1-mini", m):
        return None
    if re.match(r"^(o1|o3|o3-mini|o3-pro|o4-mini)(\b|-|$)", m):
        return _effort_spec(("low", "medium", "high"), "medium")
    if re.match(r"^gpt-5(-mini|-nano|-codex)?(-\d{4}-\d{2}-\d{2})?$", m):
        return _effort_spec(("low", "medium", "high"), "medium")
    if re.match(r"^gpt-5[.-]1-codex-max", m):
        return _effort_spec(("off", "low", "medium", "high", "xhigh"), "medium", values={"off": "none"})
    if re.match(r"^gpt-5[.-]1(-codex(-mini)?|-chat)?(-\d{4}-\d{2}-\d{2})?$", m):
        return _effort_spec(("off", "low", "medium", "high"), "off", values={"off": "none"})
    if re.match(r"^gpt-5[.-][23](-codex)?(-\d{4}-\d{2}-\d{2})?$", m):
        return _effort_spec(("off", "low", "medium", "high", "xhigh"), "off", values={"off": "none"})
    return None


def gpt_oss_spec(model_id: str) -> dict | None:
    m = _norm(model_id)
    if re.search(r"(^|/|\.)gpt-oss", m) or m.startswith("gpt-oss"):
        return _effort_spec(("low", "medium", "high"), "medium")
    return None


def xai_spec(model_id: str) -> dict | None:
    mv = re.match(r"^grok-(\d+)\.(\d+)", _norm(model_id))
    if not mv:
        return None
    ver = (int(mv.group(1)), int(mv.group(2)))
    if ver < (4, 5) or "multi-agent" in model_id.lower():
        return None
    levels = ("low", "medium", "high", "xhigh") if ver >= (4, 6) else ("low", "medium", "high")
    return _effort_spec(levels, "high")


def deepseek_spec(model_id: str) -> dict | None:
    """api.deepseek.com: thinking on/off plus low/high/max. Thinking is on by default."""
    m = _norm(model_id)
    if not m.startswith("deepseek"):
        return None
    return {"style": "deepseek", "levels": ["off", "low", "high", "max"], "default": "high", "max_out": 32000}


def hopscotch_spec(model_id: str) -> dict | None:
    """Hopscotch (api.hopscotchlabs.ai, "<host>/<model>" ids), measured 2026-11-25 with tools in the request (Chat and
    Code always send them):
      * GPT-5.4+ / GPT-6: tools only at reasoning 'none' (anything else, even leaving it out, is refused) -- no control;
        app/chat/hopscotch.prepare_body sends 'none'. Except OpenAI's own GPT-6 Astra / 6.1 Sol / 6.2 (no 'none' at all):
        they go through the Responses API with tools, where low ... max work -- a real effort dial.
      * DeepSeek V4.x, NVIDIA Nemotron 3.5: only 'none' does the same thing every time (no thinking). low / medium /
        high changed nothing reliably (a DeepSeek 'low' thought 1,894 tokens and a 'high' 100; a Nemotron 'low' once ran
        to the token cap with no answer) -- so thinking on (the model's own default) / off, nothing pretending to be more.
      * GLM 5.3 Flash: no switch changed its short thinking -- no control.
      * gpt-oss: reasoning_effort as on every host. Anything else: no control until measured."""
    m = str(model_id or "").strip().lower()
    name = m.split("/", 1)[-1]
    if m.startswith("openai-main/") and re.match(r"^(gpt-6-astra|gpt-6\.1-sol|gpt-6\.2-(astra|sol))$", name):
        # served with tools through the Responses API (app/chat/hopscotch.uses_responses), where effort works with
        # tools: low 0 reasoning tokens, medium ~19, high ~35-65, xhigh ~110-144, the same on a second run (2026-11-25)
        return _effort_spec(("low", "medium", "high", "xhigh", "max"), "low")
    if re.match(r"^(gpt-5[.-]([4-9]|\d\d)|gpt-([6-9]|\d\d))", name):
        return None
    if re.search(r"deepseek-v4|nemotron-3\.5", name):
        return {"style": "omit_toggle", "levels": list(TOGGLE), "default": "on", "toggle": True, "max_out": 32000}
    return gpt_oss_spec(name)


def wire_openai_body(spec: dict, level: str) -> dict:
    """Fields to merge into a Chat Completions body for styles that ride that wire."""
    if not spec or not level:
        return {}
    style = spec["style"]
    if style == "reasoning_effort":
        v = (spec.get("values") or {}).get(level, level)
        if level == "on":
            v = "high"
        return {"reasoning_effort": v}
    if style == "omit_toggle":                     # Hopscotch DeepSeek V4 / Nemotron: off = none, on = the model's default
        return {} if level == "on" else {"reasoning_effort": "none"}
    if style == "toggle_effort":                   # e.g. Cohere compat: none | high
        return {"reasoning_effort": "high" if level == "on" else "none"}
    if style == "openrouter":
        if level in ("on", "off") and spec.get("toggle"):
            return {"reasoning": {"enabled": level == "on"}}
        return {"reasoning": {"effort": "none" if level == "off" else level}}
    if style == "deepseek":
        if level == "off":
            return {"thinking": {"type": "disabled"}}
        return {"thinking": {"type": "enabled"}, "reasoning_effort": level}
    if style == "gemini_compat":                   # Google's OpenAI-compatible endpoint
        return {"reasoning_effort": level}
    return {}


def openrouter_spec(meta: dict | None) -> dict | None:
    """Spec from one entry of OpenRouter's /api/v1/models (its `reasoning` block)."""
    if not isinstance(meta, dict):
        return None
    mid = str(meta.get("id") or "")
    r = meta.get("reasoning")
    params = meta.get("supported_parameters") or []
    if not isinstance(r, dict) or "reasoning" not in params:
        return None
    mandatory = bool(r.get("mandatory"))
    efforts = [normalize_level(e) for e in (r.get("supported_efforts") or [])]
    efforts = [e for e in efforts if e in LEVELS]
    if efforts:
        levels = [l for l in LEVELS if l in efforts and not (l == "off" and mandatory)]
        if not levels:
            return None
        default = normalize_level(r.get("default_effort")) or ("medium" if "medium" in levels else levels[-1])
        if default not in levels:
            default = levels[0]
        return {"style": "openrouter", "levels": levels, "default": default, "max_out": 32000}
    if mandatory:
        return None                                # always thinks, no levels -> nothing to choose
    if mid.startswith("anthropic/"):
        # Budget-style Claude thinking needs its blocks echoed back across tool calls.
        return None
    default = "on" if r.get("default_enabled") else "off"
    return {"style": "openrouter", "levels": list(TOGGLE), "default": default, "toggle": True, "max_out": 32000}


def openrouter_lookup(catalogue: dict | None, model_id: str) -> dict | None:
    """That model's entry in an {id: entry} OpenRouter catalogue; a ':variant' id falls back
    to its base model when the variant itself isn't listed."""
    if not catalogue:
        return None
    mid = str(model_id or "").strip()
    return catalogue.get(mid) or catalogue.get(mid.split(":", 1)[0])


# ── per-route resolution (desktop "provider" values) ─────────────────────────
OPENAI_COMPAT_GPT_OSS = ("groq", "cerebras", "together", "fireworks", "deepinfra", "nvidia",
                         "bedrock-key", "ollama", "lmstudio")


def spec_for(provider: str, model_id: str, openrouter_meta: dict | None = None) -> dict | None:
    """The spec for a person's own model entry. `openrouter_meta` is that model's entry from
    OpenRouter's catalogue (the caller fetches and caches it)."""
    p = str(provider or "").lower()
    if p in ("anthropic", "vertex-anthropic"):
        return anthropic_spec(model_id)
    if p in ("gemini", "vertex-gemini"):
        return gemini_spec(model_id)
    if p in ("openai", "azure-openai"):
        return openai_spec(model_id)
    if p == "openrouter":
        return openrouter_spec(openrouter_meta)
    if p == "hopscotch":
        return hopscotch_spec(model_id)
    if p == "deepseek":
        return deepseek_spec(model_id)
    if p == "xai":
        return xai_spec(model_id)
    if p == "cohere":
        if "reasoning" in str(model_id).lower():
            return {"style": "toggle_effort", "levels": list(TOGGLE), "default": "on", "max_out": 32000}
        return None
    if p in OPENAI_COMPAT_GPT_OSS:
        return gpt_oss_spec(model_id)
    return None


def spec_for_gateway(kind: str, provider: str, base_url: str, upstream_model: str,
                     openrouter_meta: dict | None = None) -> dict | None:
    """The spec for a Kryex gateway model (cloud side). `kind` decides the wire format the
    gateway speaks upstream; base_url/provider tell which service is behind an openai kind."""
    kind = str(kind or "").lower()
    host = str(base_url or "").lower()
    if kind == "anthropic":
        return anthropic_spec(upstream_model)
    if kind == "gemini":
        return gemini_spec(upstream_model)
    if kind == "azure-openai":
        return openai_spec(upstream_model)
    if "openrouter.ai" in host or provider == "openrouter":
        return openrouter_spec(openrouter_meta)
    if "hopscotchlabs.ai" in host or provider == "hopscotch":
        return hopscotch_spec(upstream_model)
    if "generativelanguage.googleapis.com" in host:
        s = gemini_spec(upstream_model)
        if s and s["style"] == "gemini_level":
            return {**s, "style": "gemini_compat"}
        return None
    if "api.openai.com" in host or provider == "openai":
        return openai_spec(upstream_model)
    if "api.deepseek.com" in host:
        return deepseek_spec(upstream_model)
    if "api.x.ai" in host:
        return xai_spec(upstream_model)
    return gpt_oss_spec(upstream_model)


# ── who may use which level ──────────────────────────────────────────────────
# Admins don't set a single maximum: they choose the SET of levels people may use (e.g.
# low/medium/high, or just one level to lock everyone to it), per organization, per person and
# per model. Every restriction is a list of canonical levels; an empty list means "no limit".
FREE_LEVELS = ("off", "low", "medium")      # Kryex's free models, unless Kryex staff set otherwise


def clean_levels(v) -> list:
    """A restriction list from config/UI -> canonical, de-duplicated, low to high ([] = no limit).
    "on" is kept too: an on/off-only model's own setting is written as off / on."""
    if not isinstance(v, (list, tuple)):
        return []
    got = {normalize_level(x) for x in v}
    return [l for l in ("off", "on") + LEVELS[1:] if l in got]


def _toggle_view(restriction: list) -> list:
    """An admin's level list as seen by an on/off-only model: thinking is allowed if any
    thinking level is; off only if off is."""
    out = ["off"] if "off" in restriction else []
    if any(l in restriction for l in ("on", "low", "medium", "high", "xhigh", "max")):
        out.append("on")
    return out


def allowed_levels(spec: dict | None, *restrictions) -> list:
    """The levels a person may use on this model: what it supports, narrowed by every non-empty
    restriction. If they leave nothing in common, the one supported level nearest below the
    lowest "highest level" among the lists (a lock to one level must still lock)."""
    if not spec:
        return []
    levels = list(spec.get("levels") or [])
    toggle = "on" in levels
    lists = [clean_levels(r) for r in restrictions]
    lists = [(_toggle_view(r) if toggle else [l for l in r if l != "on"]) for r in lists if r]
    lists = [r for r in lists if r]                 # "on" alone means nothing to a level-based model
    out = [l for l in levels if all(l in r for r in lists)]
    if out or not lists:
        return out
    top = min(max(RANK[l] for l in r) for r in lists)
    below = [l for l in levels if RANK[l] <= top]
    return [below[-1] if below else levels[0]]


def pick(allowed: list, requested: str) -> str:
    """`requested` if allowed, else the nearest allowed level below it, else the lowest allowed."""
    requested = normalize_level(requested)
    if not allowed or not requested:
        return ""
    if requested in allowed:
        return requested
    below = [l for l in allowed if RANK[l] <= RANK[requested]]
    return below[-1] if below else allowed[0]


def default_level(spec: dict | None, allowed: list, preferred: str = "") -> str:
    """What someone who never picked a level gets: an admin's preferred default (if allowed),
    else the model's own default, moved into the allowed set if it falls outside it."""
    if not spec or not allowed:
        return ""
    preferred = normalize_level(preferred)
    if preferred and preferred in allowed:
        return preferred
    return pick(allowed, spec.get("default") or allowed[0])


def public_spec(spec: dict | None, allowed: list | None = None, default: str = "",
                reason: str = "") -> dict | None:
    """What a UI needs: every level the model has, the ones this person may use (only when
    narrower), the level they get by default, and who narrowed it ("free" / "org" / "model")."""
    if not spec:
        return None
    levels = list(spec["levels"])
    allowed = [l for l in (allowed if allowed is not None else levels) if l in levels] or levels
    out = {"levels": levels, "default": default if default in allowed else default_level(spec, allowed)}
    if allowed != levels:
        out["allowed"] = allowed
        out["reason"] = reason or "org"
    return out


def stricter(a: str | None, b: str | None) -> str:
    """The lower of two caps ('' = no cap)."""
    a, b = normalize_level(a), normalize_level(b)
    if not a:
        return b
    if not b:
        return a
    return a if RANK[a] <= RANK[b] else b


# ── visible thinking ("show thinking") ───────────────────────────────────────
# What Kryex Code can show of a model's thinking while it works. Asking for it only changes what
# comes back, never what the model does or what it costs; the thinking is shown and never sent
# back to any model.
_CLAUDE_SUMMARY_BY_DEFAULT = ("claude-opus-4-6", "claude-sonnet-4-6")   # summarize unless told not to
_CLAUDE_NO_ADAPTIVE = ("claude-opus-4-5",)                              # budget-style thinking, not used


def _claude_is(model_id: str, prefixes) -> bool:
    k = _claude_key(model_id)
    return any(k == p or k.startswith(p + "-") for p in prefixes)


def anthropic_thinking_display(model_id: str, spec: dict | None, level: str, thinking=None) -> dict:
    """The `thinking` field that makes this call's thinking readable, or {} to leave the body as
    it is. Claude 4.7 and later (5.x included) return empty thinking text unless asked for a
    summary (display "summarized"); 4.6 summarizes on its own. `thinking` is what the body already
    carries (from wire_anthropic). Nothing for a call where the model won't think: level "off",
    thinking disabled / between_tools, or an opt-in model with no level chosen."""
    if not spec or spec.get("style") != "anthropic":
        return {}
    if _claude_is(model_id, _CLAUDE_SUMMARY_BY_DEFAULT + _CLAUDE_NO_ADAPTIVE):
        return {}
    cur = thinking if isinstance(thinking, dict) else {}
    if level == "off" or cur.get("type") in ("disabled", "between_tools", "enabled"):
        return {}
    if not cur and spec.get("optin"):
        return {}
    return {"thinking": {**(cur or {"type": "adaptive"}), "display": "summarized"}}


def gemini_include_thoughts(model_id: str, thinking_config: dict | None) -> dict:
    """thinkingConfig with includeThoughts (thought summaries in the stream) for Gemini 2.5 / 3.x
    when the model is thinking; anything else comes back unchanged."""
    tc = dict(thinking_config or {})
    if not re.match(r"^gemini-(2\.5|3)", _norm(model_id)) or tc.get("thinkingBudget") == 0:
        return tc
    tc["includeThoughts"] = True
    return tc


_THINKING_NAMES = re.compile(r"qwen3|qwq|deepseek|(^|[-_/:])r1([-_:.]|$)|gpt-oss|thinking|reasoner|grok-3-mini", re.I)
# Qwen3-Coder (480B, 30B, Next) and the Qwen3 "-instruct" releases have no thinking mode at all: claiming they show
# thinking promised something that never appears.
_NO_THINKING_NAMES = re.compile(r"qwen3[^/]*(coder|instruct)", re.I)


def _thinks_by_name(m: str) -> bool:
    if _NO_THINKING_NAMES.search(m) and "thinking" not in m.lower():
        return False
    return bool(_THINKING_NAMES.search(m))


def shows_thinking(route: str, model_id: str, openrouter_meta: dict | None = None, base_url: str = "") -> bool:
    """Whether this model's thinking can be shown as it happens -- what the model picker says.
    Claims only what really streams back as readable text: Claude 4.6 and later (summaries),
    Gemini 2.5 / 3 on the native API (thought summaries), and models that stream their reasoning
    as text (DeepSeek, Qwen3 / QwQ, R1, gpt-oss on most hosts, Grok 3 mini, OpenRouter models that
    reason). OpenAI's own GPT-5 / o-series keep their reasoning private over Chat Completions.
    `route` is the desktop provider, or the gateway kind for a Kryex model."""
    r = str(route or "").lower()
    host = str(base_url or "").lower()
    m = _norm(model_id)
    if r in ("anthropic", "vertex-anthropic") or m.startswith("claude"):
        return bool(anthropic_spec(model_id)) and not _claude_is(model_id, _CLAUDE_NO_ADAPTIVE)
    if r in ("gemini", "vertex-gemini"):
        return bool(re.match(r"^gemini-(2\.5|3)", m))
    if r == "openrouter" or "openrouter.ai" in host:
        if openrouter_meta:
            return bool(openrouter_spec(openrouter_meta))
        return bool(_thinks_by_name(m) or re.match(r"^gemini-(2\.5|3)", m))
    if r in ("openai", "azure-openai") or "api.openai.com" in host or "generativelanguage.googleapis.com" in host:
        return False
    if r == "deepseek" or "api.deepseek.com" in host:
        return True
    if r == "hopscotch" or "hopscotchlabs.ai" in host:
        # measured per family (app/chat/hopscotch.thinking_visible); a family not measured yet: by its name
        try:
            try:
                from .chat import hopscotch as _hs           # Kryex Cloud
            except ImportError:
                import hopscotch as _hs                      # the desktop app (same file, its own copy)
            v = _hs.thinking_visible(model_id)
        except Exception:
            v = None
        return bool(v) if v is not None else _thinks_by_name(str(model_id or "").lower().split("/", 1)[-1])
    return _thinks_by_name(m)


# ── provider said no ─────────────────────────────────────────────────────────
_EFFORT_TOKENS = re.compile(
    r"reasoning_effort|reasoning\.effort|\breasoning\b|thinking|budget_tokens|thinkingconfig|"
    r"thinking_?level|thinking_?budget|output_config|\beffort\b|between_tools|adaptive", re.I)
_REJECT_MARKERS = re.compile(
    r"\b(400|422)\b|invalid_request|unsupported[_ ](parameter|value)|not supported|"
    r"extra inputs are not permitted|unrecognized request argument|invalid_argument|"
    r"unknown (field|parameter)|is not allowed|not permitted|does not support", re.I)


def is_effort_rejection(err: str) -> bool:
    """True when a provider error says it refused the effort/thinking fields we sent.
    Callers must only use this for a request that actually carried effort fields."""
    s = str(err or "")
    if not _REJECT_MARKERS.search(s):
        return False
    return bool(_EFFORT_TOKENS.search(s))

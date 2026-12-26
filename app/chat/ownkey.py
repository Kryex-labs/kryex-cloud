"""The person's own provider API keys in Kryex Chat (web and desktop).

Two kinds, the person's choice when they save a key:
  * saved to their Kryex account -> kryex.user_api_keys (migration 092), sealed with their own data key
    (crypto_vault.encrypt_user_secret), usable from any device; model id "own:<key id>:<model>";
  * only on this computer -> the desktop sends it with that one message ({"own_key": {provider, key}}), used for that
    turn and dropped; never stored or logged; model id "byo:<provider>:<model>".
Either way the call goes straight to the provider with the person's key: never counted against Kryex limits
(gateway._record skips "own:" model keys), still under the organization's rules (app/brain.py), and refused when the
organization has turned personal keys off (local_models_enabled).

Only well-known providers at their public endpoints: a custom endpoint would let a person point Kryex's servers at
any address (and a model on their own computer isn't reachable from the cloud anyway). Those keep working in Code.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import time

import requests
from fastapi import HTTPException

PROVIDERS = {
    # id: (name, kind, base url)
    "anthropic":  ("Anthropic", "anthropic", "https://api.anthropic.com/v1/messages"),
    "openai":     ("OpenAI", "openai", "https://api.openai.com/v1"),
    "openrouter": ("OpenRouter", "openai", "https://openrouter.ai/api/v1"),
    "gemini":     ("Google Gemini", "gemini", "https://generativelanguage.googleapis.com"),
    "mistral":    ("Mistral", "openai", "https://api.mistral.ai/v1"),
    "deepseek":   ("DeepSeek", "openai", "https://api.deepseek.com"),
    "groq":       ("Groq", "openai", "https://api.groq.com/openai/v1"),
    "together":   ("Together AI", "openai", "https://api.together.ai/v1"),
    "fireworks":  ("Fireworks AI", "openai", "https://api.fireworks.ai/inference/v1"),
    "cohere":     ("Cohere", "openai", "https://api.cohere.ai/compatibility/v1"),
    "xai":        ("xAI (Grok)", "openai", "https://api.x.ai/v1"),
    "perplexity": ("Perplexity", "openai", "https://api.perplexity.ai"),
    "cerebras":   ("Cerebras", "openai", "https://api.cerebras.ai/v1"),
    "deepinfra":  ("DeepInfra", "openai", "https://api.deepinfra.com/v1/openai"),
    "nvidia":     ("NVIDIA NIM", "openai", "https://integrate.api.nvidia.com/v1"),
    "hopscotch":  ("Hopscotch", "openai", "https://api.hopscotchlabs.ai/v1"),     # app/chat/hopscotch.py
}
ANTHROPIC_VERSION = "2023-06-01"
log = logging.getLogger("kryex.chat")
_MODEL_RE = re.compile(r"^[A-Za-z0-9._:/@+-]{1,200}$")


def _clean_models(models) -> list:
    out = []
    for m in models or []:
        m = str(m or "").strip()
        if m and _MODEL_RE.match(m) and m not in out:
            out.append(m)
    return out[:50]


# OpenRouter lists ~90 ":batch" models (2026-11): they answer only through its batch service (/api/v1/batches, the
# reply comes back later), never in a chat or a Code turn. A person picked one and every message failed with a raw
# 404 (2026-11-24). Never offered, never saved, refused before any call with a plain reason.
BATCH_ONLY_MESSAGE = ("{m} only works through OpenRouter's batch service (answers come back later), so it can't reply "
                      "in a chat. Pick its normal version{alt} in the model picker.")


def openrouter_chat_capable(model_id: str, entry: dict | None = None) -> bool:
    """False for a model OpenRouter serves only in batches: the ":batch" variants, or a catalogue entry whose
    `endpoints` don't include chat completions. Unknown models (no entry, or no `endpoints` listed) count as chat."""
    mid = str(model_id or "")
    if mid.endswith(":batch"):
        return False
    eps = (entry or {}).get("endpoints") if isinstance(entry, dict) else None
    if isinstance(eps, list) and eps and not any("chat/completions" in str(e) for e in eps):
        return False
    return True


def _openrouter_entry(model_id: str) -> dict | None:
    """OpenRouter's cached public entry for a model, or None (cold cache: the ":batch" suffix still decides)."""
    try:
        from .. import gateway as _gw
        return (_gw._openrouter_catalogue() or {}).get(str(model_id or ""))
    except Exception:
        return None


def refuse_batch_models(provider: str, models) -> None:
    """400 own_model_not_chat when an OpenRouter key is given a batch-only model (any save path)."""
    if str(provider or "").lower() != "openrouter":
        return
    bad = [m for m in models or [] if not openrouter_chat_capable(m, _openrouter_entry(m))]
    if bad:
        raise HTTPException(400, detail={"code": "own_model_not_chat", "message": batch_only_reason(bad[0])})


def batch_only_reason(model_id: str) -> str:
    mid = str(model_id or "")
    base = mid[:-len(":batch")] if mid.endswith(":batch") else ""
    return BATCH_ONLY_MESSAGE.format(m=mid, alt=f" ({base})" if base else "")


# How a key reached the account (migration 097, Kryex Admin > Own models): Kryex's Connect OpenRouter sign-in on the
# web (set only by connect_openrouter), the desktop app's Connect OpenRouter, a key the person pasted, or one the
# desktop app copied up from its own model list. Apps may say connect_desktop / desktop / pasted; anything else is pasted.
VIA_FROM_APPS = ("connect_desktop", "desktop", "pasted")


def _via(provider: str, via, default: str = "pasted") -> str:
    v = str(via or "").strip().lower()
    if v == "connect_desktop" and str(provider or "").lower() != "openrouter":
        v = ""
    return v if v in VIA_FROM_APPS else default


def _set_via(con, kid: str, via: str) -> None:
    """Record how the key came in (no-op before migration 097). Never raises."""
    try:
        from .. import client_filter as _cf
        if _cf.has_column(con, "user_api_keys", "via"):
            con.run("update kryex.user_api_keys set via = :v where id = cast(:k as uuid)", v=via, k=kid)
    except Exception as e:
        log.info("key origin not recorded: %s", type(e).__name__)


def _clean_custom_models(models) -> list:
    """A custom connection's model ids are whatever that server calls them (an Azure deployment name with spaces, an
    Ollama tag): any printable text up to 200 characters, at most 50."""
    out = []
    for m in models or []:
        m = str(m or "").strip()
        if m and len(m) <= 200 and m.isprintable() and m not in out:
            out.append(m)
    return out[:50]


def personal_keys_allowed(user: dict) -> bool:
    return user.get("local_models_enabled", True) is not False


def _refuse_if_off(user: dict) -> None:
    if not personal_keys_allowed(user):
        raise HTTPException(403, detail={"code": "personal_keys_off",
                                         "message": "Your organization has turned off personal API keys."})


# ── saved keys ──────────────────────────────────────────────────────────────────────────────────────────────────────
def list_keys(con, uid: str) -> list:
    with_kind = _has_kind_columns(con)
    rows = con.run("select id, provider, label, hint, models, created_at, last_used_at"
                   + (", kind, host" if with_kind else "") + " from kryex.user_api_keys "
                   "where user_id = cast(:u as uuid) order by created_at", u=uid)
    out = []
    for r in rows:
        models = r[4] if isinstance(r[4], list) else json.loads(r[4] or "[]")
        custom = r[1] == CUSTOM
        e = {"id": str(r[0]), "provider": r[1],
             "provider_name": ("Custom connection" if custom else PROVIDERS.get(r[1], (r[1],))[0]), "label": r[2] or "",
             "hint": r[3] or "", "models": models, "created_at": r[5].isoformat() if r[5] else None,
             "last_used_at": r[6].isoformat() if r[6] else None,
             "source": "custom" if custom else ("oauth" if (r[2] or "") in OAUTH_LABELS else "key")}
        if custom:
            e.update(kind=(r[7] if with_kind else "") or "", host=(r[8] if with_kind else "") or "", store_only=True)
        out.append(e)
    return out


# ── keys kept for the person's own computers (provider "custom") ─────────────────────────────────────────────────────
# A desktop connection Kryex's servers never call: a custom address (Ollama, LM Studio, a company proxy, an
# OpenAI-compatible server, Azure, Anthropic at another address, Bedrock, Vertex) -- or one of the 15 providers at a
# non-public address. Kept sealed with the person's data key so their other computers get it (GET .../secret, a
# signed-in desktop only); never used by Chat or the gateway (resolve refuses it), never in the web's model list.
CUSTOM = "custom"
CUSTOM_KINDS = frozenset({"openai", "custom", "azure-openai", "anthropic", "ollama", "lmstudio", "bedrock", "bedrock-key",
                          "vertex-gemini", "vertex-anthropic"}) | frozenset(PROVIDERS)
CONN_FIELDS = ("base_url", "key", "api_version", "extra_headers", "aws_access_key_id", "aws_secret_access_key",
               "aws_session_token", "aws_region", "vertex_region")
CONN_STR_MAX = 16_384
CONN_BLOB_MAX = 32_768


def _has_kind_columns(con) -> bool:
    try:
        from ..client_filter import has_column
        return has_column(con, "user_api_keys", "kind")
    except Exception:
        return False


def _host_of(base_url: str) -> str:
    """host[:port] of an address -- never its path or query (a proxy URL can carry a token there)."""
    from urllib.parse import urlparse
    try:
        u = urlparse(str(base_url or "").strip())
        h = (u.hostname or "")[:120]
        return f"{h}:{u.port}" if h and u.port else h
    except Exception:
        return ""


def _custom_connection(kind: str, connection: dict, key: str = "", base_url: str = "") -> dict:
    conn = {}
    src = dict(connection or {})
    if key and not src.get("key"):
        src["key"] = key
    if base_url and not src.get("base_url"):
        src["base_url"] = base_url
    for f in CONN_FIELDS:
        v = src.get(f)
        if v is None or v == "":
            continue
        if f == "extra_headers":
            if not isinstance(v, dict):
                continue
            hv = {str(k)[:200]: str(x) for k, x in v.items() if isinstance(x, (str, int, float)) and len(str(x)) <= CONN_STR_MAX}
            if hv:
                conn[f] = hv
            continue
        v = str(v)
        if len(v) > CONN_STR_MAX:
            raise HTTPException(400, f"The connection's {f} is too long.")
        conn[f] = v if f in ("key",) else v.strip()        # a Vertex service-account JSON keeps its newlines
    if len(json.dumps(conn)) > CONN_BLOB_MAX:
        raise HTTPException(400, "That connection is too large to keep.")
    return conn


def _custom_hint(kind: str, conn: dict, host: str) -> str:
    """Never a secret: the last 4 of the key (or the AWS secret), else the host, else the Vertex project, else the kind."""
    for f in ("key", "aws_secret_access_key"):
        v = str(conn.get(f) or "").strip()
        if v and not v.lstrip().startswith("{"):
            return v[-4:]
    if host:
        return host
    if kind.startswith("vertex"):
        try:
            pid = json.loads(conn.get("key") or "{}").get("project_id")
            if pid:
                return str(pid)[:60]
        except Exception:
            pass
    return kind


def save_custom(con, user: dict, kind: str, connection: dict, models, label: str = "", key: str = "",
                base_url: str = "", via=None) -> dict:
    from .. import crypto_vault as _vault
    _refuse_if_off(user)
    kind = str(kind or "").strip().lower()
    if kind not in CUSTOM_KINDS:
        raise HTTPException(400, "Unknown connection kind.")
    conn = _custom_connection(kind, connection, key, base_url)
    host = _host_of(conn.get("base_url") or "")
    models = _clean_custom_models(models)
    if not models:
        raise HTTPException(400, "Add at least one model to use with this connection.")
    blob, _ = _vault.encrypt_user_secret(con, user["sub"], {"kind": kind, **conn})
    with_kind = _has_kind_columns(con)
    rows = con.run("insert into kryex.user_api_keys (user_id, provider, label, sealed, hint, models"
                   + (", kind, host" if with_kind else "") + ") values "
                   "(cast(:u as uuid), :p, :l, :s, :h, cast(:m as jsonb)" + (", :k, :ho" if with_kind else "") + ") returning id",
                   u=user["sub"], p=CUSTOM, l=str(label or "")[:80], s=blob, h=_custom_hint(kind, conn, host),
                   m=json.dumps(models), **({"k": kind, "ho": host} if with_kind else {}))
    _set_via(con, str(rows[0][0]), _via("custom", via, default="desktop"))   # kept for the person's computers
    return next(k for k in list_keys(con, user["sub"]) if k["id"] == str(rows[0][0]))


def custom_secret(con, user: dict, kid: str) -> dict:
    """The connection itself, for the owner's own desktop (api.key_secret checks who asks). 404 / 403 otherwise."""
    from .. import crypto_vault as _vault
    rows = con.run("select provider, sealed, models, label from kryex.user_api_keys where id = cast(:k as uuid) "
                   "and user_id = cast(:u as uuid)", k=kid, u=user["sub"])
    if not rows:
        raise HTTPException(404, detail={"code": "own_key_missing", "message": "That saved connection isn't there any more."})
    if rows[0][0] != CUSTOM:
        raise HTTPException(403, detail={"code": "not_store_only", "message": "Only connections kept for your computers can be fetched."})
    try:
        data = _vault.decrypt_user_secret(con, user["sub"], bytes(rows[0][1]))
    except Exception:
        raise HTTPException(409, detail={"code": "own_key_unreadable", "message": "That saved connection can't be read any more. Save it again."})
    models = rows[0][2] if isinstance(rows[0][2], list) else json.loads(rows[0][2] or "[]")
    kind = str(data.pop("kind", "") or "")
    return {"id": kid, "kind": kind, "connection": {k: v for k, v in data.items() if k in CONN_FIELDS},
            "models": models, "label": rows[0][3] or ""}


# An OpenRouter connection made by signing in (web or desktop), rather than a pasted key. One row per account.
OPENROUTER_LABEL = "OpenRouter"
OAUTH_LABELS = {"OpenRouter", "OpenRouter · connected on the web", "OpenRouter · Kryex Code"}


def save_key(con, user: dict, provider: str, key: str, models, label: str = "", via=None) -> dict:
    from .. import crypto_vault as _vault
    _refuse_if_off(user)
    provider = str(provider or "").strip().lower()
    if provider not in PROVIDERS:
        raise HTTPException(400, "Kryex Chat can use keys for: " + ", ".join(v[0] for v in PROVIDERS.values()) +
                            ". Other providers and custom endpoints work in Code.")
    key = str(key or "").strip()
    if len(key) < 8 or len(key) > 400 or any(c.isspace() for c in key):
        raise HTTPException(400, "That doesn't look like an API key.")
    models = _clean_models(models)
    if not models:
        raise HTTPException(400, "Add at least one model to use with this key.")
    refuse_batch_models(provider, models)
    blob, _ = _vault.encrypt_user_secret(con, user["sub"], {"key": key})
    rows = con.run("insert into kryex.user_api_keys (user_id, provider, label, sealed, hint, models) values "
                   "(cast(:u as uuid), :p, :l, :s, :h, cast(:m as jsonb)) returning id",
                   u=user["sub"], p=provider, l=str(label or "")[:80], s=blob, h=key[-4:], m=json.dumps(models))
    _set_via(con, str(rows[0][0]), _via(provider, via))
    return next(k for k in list_keys(con, user["sub"]) if k["id"] == str(rows[0][0]))


def update_models(con, uid: str, kid: str, models) -> bool:
    models = _clean_models(models)
    if not models:
        raise HTTPException(400, "Keep at least one model.")
    prov = con.run("select provider from kryex.user_api_keys where id = cast(:k as uuid) and user_id = cast(:u as uuid)",
                   k=kid, u=uid)
    if prov:
        refuse_batch_models(prov[0][0], models)
    rows = con.run("update kryex.user_api_keys set models = cast(:m as jsonb) where id = cast(:k as uuid) "
                   "and user_id = cast(:u as uuid) returning id", m=json.dumps(models), k=kid, u=uid)
    return bool(rows)


def change_models(con, uid: str, kid: str, add=None, remove=None) -> list | None:
    """Add and/or remove models on a saved key without replacing the rest (two devices picking at once never undo
    each other). At most 50; removing the last model is refused (Disconnect removes the connection). None when the key
    isn't this person's."""
    rows = con.run("select models, provider from kryex.user_api_keys where id = cast(:k as uuid) and user_id = cast(:u as uuid) for update",
                   k=kid, u=uid)
    if not rows:
        return None
    clean = _clean_custom_models if rows[0][1] == CUSTOM else _clean_models
    cur = rows[0][0] if isinstance(rows[0][0], list) else json.loads(rows[0][0] or "[]")
    gone = set(clean(remove or []) if remove else [])
    out = [m for m in cur if m not in gone]
    adding = clean(add or [])
    refuse_batch_models(rows[0][1], adding)
    for m in adding:
        if m not in out:
            out.append(m)
    if len(out) > 50:
        raise HTTPException(400, "A key can hold at most 50 models.")
    if not out and cur:
        raise HTTPException(400, "Keep at least one model, or disconnect to remove this key.")
    con.run("update kryex.user_api_keys set models = cast(:m as jsonb) where id = cast(:k as uuid)", m=json.dumps(out), k=kid)
    return out


def delete_key(con, uid: str, kid: str) -> bool:
    rows = con.run("delete from kryex.user_api_keys where id = cast(:k as uuid) and user_id = cast(:u as uuid) "
                   "returning id", k=kid, u=uid)
    return bool(rows)


def _open_saved(con, user: dict, kid: str) -> tuple[str, str]:
    from .. import crypto_vault as _vault
    rows = con.run("select provider, sealed from kryex.user_api_keys where id = cast(:k as uuid) "
                   "and user_id = cast(:u as uuid)", k=kid, u=user["sub"])
    if not rows:
        raise HTTPException(404, detail={"code": "own_key_missing", "message": "That saved API key isn't there any more."})
    try:
        key = _vault.decrypt_user_secret(con, user["sub"], bytes(rows[0][1])).get("key") or ""
    except Exception:
        raise HTTPException(409, detail={"code": "own_key_unreadable",
                                         "message": "That saved API key can't be read any more. Save it again."})
    con.run("update kryex.user_api_keys set last_used_at = now() where id = cast(:k as uuid)", k=kid)
    return rows[0][0], key


def own_models(con, user: dict) -> list:
    """Models the person can pick from their saved keys (for the model picker)."""
    if not personal_keys_allowed(user):
        return []
    out = []
    for k in list_keys(con, user["sub"]):
        if k["provider"] == CUSTOM:
            continue                     # kept for the person's own computers: Kryex's servers never call it
        for m in k["models"]:
            if k["provider"] == "openrouter" and not openrouter_chat_capable(m, _openrouter_entry(m)):
                continue                 # a batch-only model saved before they were refused (2026-11-24): never offered
            e = {"id": f"own:{k['id']}:{m}", "name": m, "label": _display_name(k["provider"], m), "provider": k["provider"],
                 "provider_name": k["provider_name"], "own_key": True, "saved": True, "key_hint": k["hint"],
                 "prompt_caching": caching(k["provider"], m), "key_id": k["id"], "account_key_id": k["id"],
                 "account_model": True, "source": "account"}
            cw = _context_window(k["provider"], m)
            if cw:
                e["context_window"] = cw
            if k["provider"] == "hopscotch":
                from . import hopscotch as _hs
                _b = _hs.better_for(m)          # the same model on a host that caches / takes tools (the app says so)
                if _b:
                    e["better_host"] = _b
            out.append(e)
    return out


def _display_name(provider: str, model: str) -> str:
    """OpenRouter's name for a model ("GPT-6 Luna", "Anthropic: Claude Sonnet 5.5") when its list knows it; else the id.
    The web's list and the desktop's account models show the same name. Hopscotch: its own name and host
    ("Claude Sonnet 5.5 · anthropic") once its list has been read with any key."""
    if provider == "hopscotch":
        from . import hopscotch as _hs
        e = _hs.model(model)
        return f"{e['name']} · {e['host']}" if e else model
    if provider == "openrouter":
        try:
            from .. import gateway as _gw
            n = ((_gw._openrouter_catalogue() or {}).get(model) or {}).get("name")
            if n:
                return str(n)
        except Exception:
            pass
    return model


def _context_window(provider: str, model: str):
    if provider == "hopscotch":
        from . import hopscotch as _hs
        e = _hs.model(model)
        try:
            return int(e["context_window"]) if e and e.get("context_window") else None
        except (TypeError, ValueError):
            return None
    if provider != "openrouter":
        return None
    try:
        from .. import gateway as _gw
        v = ((_gw._openrouter_catalogue() or {}).get(model) or {}).get("context_length")
        return int(v) if v else None
    except Exception:
        return None


def model_limits(provider: str, model: str) -> dict:
    """{context_window, max_output_tokens} of a model used with the person's own key, as its provider's list says
    (OpenRouter's catalogue, Hopscotch's list); a key that's missing = unknown (other providers: both). Kryex Chat fits a
    conversation into it (app/chat/engine.py). Never raises."""
    out = {}
    cw = _context_window(provider, model)
    if cw:
        out["context_window"] = cw
    try:
        mo = None
        if provider == "hopscotch":
            from . import hopscotch as _hs
            mo = (_hs.model(model) or {}).get("max_output_tokens")
        elif provider == "openrouter":
            from .. import gateway as _gw
            tp = ((_gw._openrouter_catalogue() or {}).get(model) or {}).get("top_provider")
            mo = tp.get("max_completion_tokens") if isinstance(tp, dict) else None
        if mo and int(mo) > 0:
            out["max_output_tokens"] = int(mo)
    except Exception:
        pass
    return out


# ── prompt caching with the person's own key ────────────────────────────────────────────────────────────────────────
# A chat re-sends its whole conversation on every model step (each tool call is one more step). With prompt caching the
# provider keeps the repeated part and bills it at a fraction (Claude: a tenth); without it every step pays full price
# for the whole chat so far, on the person's own bill. Per OpenRouter's prompt-caching page (read 2026-11-23):
#   * Anthropic Claude and some Qwen models cache only with explicit `cache_control` breakpoints -- Kryex adds them
#     (Anthropic's own API: gateway._proxy_anthropic already does; OpenRouter: _mark_cache below);
#   * OpenAI, xAI Grok, DeepSeek, Moonshot, Z.AI, Gemini 2.5+ (and Groq's Kimi K2) cache automatically on longer
#     prompts (OpenAI and Gemini from ~1,024 tokens), nothing to send;
#   * OpenRouter keeps a conversation on the same provider host when the request carries `session_id` (the chat id).
# Everything else: Kryex can't turn it on and can't confirm the provider does it -- the app says so (prompt_caching
# "unknown" -> the notice above the composer, light on the details, with a Read more).
# KRYEX_OWNKEY_CACHE=0 stops the breakpoints and the session id (the "on"/"auto" labels are unaffected).
OWNKEY_CACHE = os.environ.get("KRYEX_OWNKEY_CACHE", "1") != "0"
_CACHE_MARK = {"type": "ephemeral"}
# Qwen models OpenRouter lists as taking explicit breakpoints (not qwen3.5-plus-02-15 / qwen3.5-flash-02-23).
_QWEN_EXPLICIT = ("qwen3-max", "qwen-plus", "qwen3.6-plus", "qwen3-coder-plus", "qwen3-coder-flash")
_QWEN_NOT = ("qwen3.5-plus-02-15", "qwen3.5-flash-02-23")
# OpenRouter model creators whose own API caches automatically.
_OR_AUTO = ("openai/", "x-ai/", "deepseek/", "moonshotai/", "z-ai/")
_GEMINI_AUTO = re.compile(r"gemini-(2\.5|[3-9])")
_OPENAI_AUTO = re.compile(r"^(gpt-4o|gpt-4\.1|gpt-[5-9]|o[1-9]|chatgpt-4o)")


def _or_marks(model: str) -> bool:
    """An OpenRouter model that caches only with cache_control breakpoints (which Kryex then adds)."""
    m = str(model or "").lower()
    if "claude" in m or m.startswith("anthropic/"):
        return True
    return any(q in m for q in _QWEN_EXPLICIT) and not any(q in m for q in _QWEN_NOT)


def _or_cache_price(model: str):
    """True/False from OpenRouter's public model list (a cache-read price means the provider caches), None when the
    list isn't loaded yet or doesn't know the model. Never blocks."""
    try:
        from .. import gateway as _gw
        e = (_gw._openrouter_catalogue() or {}).get(str(model or ""))
    except Exception:
        return None
    if not isinstance(e, dict):
        return None
    try:
        return float((e.get("pricing") or {}).get("input_cache_read") or 0) > 0
    except (TypeError, ValueError):
        return None


def caching(provider: str, model: str) -> str:
    """'on' (Kryex adds the breakpoints), 'auto' (the provider caches by itself) or 'unknown' (neither confirmed)."""
    p, m = str(provider or "").lower(), str(model or "").lower()
    if p == "anthropic":
        from .. import gateway as _gw
        return "on" if _gw.ANTHROPIC_PROMPT_CACHE else "unknown"
    if p == "hopscotch":
        from . import hopscotch as _hs
        return _hs.caching_label(model, marks_on=OWNKEY_CACHE)
    if p == "openrouter":
        if _or_marks(m):
            return "on" if OWNKEY_CACHE else "unknown"
        listed = _or_cache_price(model)
        if listed is not None:
            return "auto" if listed else "unknown"
        if m.startswith(_OR_AUTO) or (m.startswith("google/") and _GEMINI_AUTO.search(m)):
            return "auto"
        return "unknown"
    if p == "openai":
        return "auto" if _OPENAI_AUTO.match(m) else "unknown"
    if p == "gemini":
        return "auto" if _GEMINI_AUTO.search(m) else "unknown"
    if p in ("deepseek", "xai"):
        return "auto"
    if p == "groq":
        return "auto" if "kimi-k2" in m else "unknown"
    return "unknown"


def _with_mark(msg: dict):
    """A copy of one OpenAI-format message with a breakpoint on its last text block, or None when it has no text to
    carry one (an assistant turn that only called tools)."""
    content = msg.get("content")
    if isinstance(content, str):
        return dict(msg, content=[{"type": "text", "text": content, "cache_control": dict(_CACHE_MARK)}]) if content.strip() else None
    if isinstance(content, list):
        blocks = list(content)
        for i in range(len(blocks) - 1, -1, -1):
            b = blocks[i]
            if isinstance(b, dict) and b.get("type") == "text" and str(b.get("text") or "").strip():
                blocks[i] = dict(b, cache_control=dict(_CACHE_MARK))
                return dict(msg, content=blocks)
    return None


def _mark_cache(messages: list, tail: bool = True) -> list:
    """A copy of the messages with two breakpoints: the system prompt (tools + instructions, the stable part) and the
    newest message that can carry one (so the next step reads the whole conversation from the cache). Anthropic allows
    four. tail=False for one-off calls (a title) whose conversation part is never sent again. The input is never
    modified."""
    out = list(messages or [])
    if out and isinstance(out[0], dict) and out[0].get("role") == "system":
        marked = _with_mark(out[0])
        if marked:
            out[0] = marked
    if tail:
        for i in range(len(out) - 1, max(0, len(out) - 4), -1):
            if isinstance(out[i], dict) and out[i].get("role") != "system":
                marked = _with_mark(out[i])
                if marked:
                    out[i] = marked
                    break
    return out


# ── Connect OpenRouter (web Chat): OAuth with PKCE ─────────────────────────────────────────────────────────────────
# The browser makes the code_verifier, sends the person to openrouter.ai/auth and comes back with a one-time code
# (openrouter.ai/docs/use-cases/oauth-pkce, read 2026-11-23). The code + verifier come here and the exchange happens
# on Kryex's servers: the key is created on the PERSON's OpenRouter account (they pay OpenRouter directly), goes
# straight into kryex.user_api_keys sealed with their data key, and never reaches the browser, a URL or a log --
# OpenRouter's own advice is to keep the key server-side, never in browser storage. A starter set of models is picked
# from OpenRouter's public model list (one current flagship per lab); the person changes it in Settings > Models.
OPENROUTER_EXCHANGE_URL = "https://openrouter.ai/api/v1/auth/keys"
CONNECT_LABEL = "OpenRouter · connected on the web"
_PKCE_RE = re.compile(r"^[A-Za-z0-9._~-]{8,512}$")
# (family, pattern): the newest model of each family on OpenRouter's list (by its `created` date). Ids with a ":"
# variant (":free", ":thinking") are left out.
_OR_FAMILIES = [
    ("claude-sonnet", re.compile(r"^anthropic/claude-(sonnet-[0-9][0-9.]*|[0-9][0-9.]*-sonnet)$")),
    ("claude-opus", re.compile(r"^anthropic/claude-(opus-[0-9][0-9.]*|[0-9][0-9.]*-opus)$")),
    ("gpt", re.compile(r"^openai/gpt-[0-9]+(\.[0-9]+)?$")),
    ("gemini-pro", re.compile(r"^google/gemini-[0-9][0-9.]*-pro$")),
    ("gemini-flash", re.compile(r"^google/gemini-[0-9][0-9.]*-flash$")),
    ("deepseek", re.compile(r"^deepseek/deepseek-(chat|v[0-9][0-9.]*)(-[0-9a-z.]+)?$")),
    ("grok", re.compile(r"^x-ai/grok-[0-9][0-9.]*$")),
]
# Used only when OpenRouter's list can't be read at all.
_OR_FALLBACK = ["anthropic/claude-sonnet-4.5", "openai/gpt-5", "google/gemini-2.5-pro", "google/gemini-2.5-flash",
                "deepseek/deepseek-chat-v3.1", "x-ai/grok-4"]


def openrouter_default_models(catalogue: dict | None = None) -> list:
    """One current model per family from OpenRouter's public list, in the families' order."""
    if catalogue is None:
        from .. import gateway as _gw
        catalogue = _gw._openrouter_catalogue() or {}
        if not catalogue:
            try:
                _gw._refresh_openrouter()                  # cold: read it now (public list, no key, ~1 s)
            except Exception:
                pass
            catalogue = _gw._OPENROUTER.get("data") or {}
    picked = []
    for _fam, rx in _OR_FAMILIES:
        best, best_t = None, -1.0
        for mid, e in (catalogue or {}).items():
            if ":" in mid or not rx.match(mid):
                continue
            try:
                t = float((e or {}).get("created") or 0)
            except (TypeError, ValueError):
                t = 0.0
            if t > best_t or (t == best_t and best is not None and mid > best):
                best, best_t = mid, t
        if best:
            picked.append(best)
    return _clean_models(picked) or list(_OR_FALLBACK)


def openrouter_exchange(code: str, verifier: str) -> str:
    """The key for a one-time code (raises HTTPException with a plain reason). Never logs the code or the key."""
    try:
        r = requests.post(OPENROUTER_EXCHANGE_URL, timeout=20, allow_redirects=False,
                          json={"code": code, "code_verifier": verifier, "code_challenge_method": "S256"})
    except requests.RequestException as e:
        log.warning("openrouter connect: exchange unreachable: %s", e.__class__.__name__)
        raise HTTPException(502, detail={"code": "openrouter_unreachable",
                                         "message": "OpenRouter didn't answer. Try connecting again in a moment."})
    if r.status_code != 200:
        log.warning("openrouter connect: exchange refused (%s)", r.status_code)
        if r.status_code in (400, 401, 403):
            raise HTTPException(400, detail={"code": "openrouter_code_invalid",
                                             "message": "That OpenRouter sign-in expired or was already used. Connect again."})
        raise HTTPException(502, detail={"code": "openrouter_failed",
                                         "message": "OpenRouter couldn't finish connecting. Try again in a moment."})
    try:
        key = str((r.json() or {}).get("key") or "").strip()
    except Exception:
        key = ""
    if not key:
        raise HTTPException(502, detail={"code": "openrouter_failed",
                                         "message": "OpenRouter couldn't finish connecting. Try again in a moment."})
    return key


def connect_openrouter(con, user: dict, code: str, verifier: str) -> dict:
    """Exchange the code and keep the key on the account: ONE OpenRouter row per account. An existing one (connected
    on the web or the desktop, or a pasted OpenRouter key) gets the new key and keeps its models; otherwise a new row
    starts with no models -- the person picks them in the app's model picker (nothing is picked for them). Returns
    the row's listing (never the key)."""
    from .. import crypto_vault as _vault
    _refuse_if_off(user)
    code, verifier = str(code or "").strip(), str(verifier or "").strip()
    if not _PKCE_RE.match(code) or not _PKCE_RE.match(verifier):
        raise HTTPException(400, detail={"code": "openrouter_code_invalid",
                                         "message": "That OpenRouter sign-in didn't come back complete. Connect again."})
    key = openrouter_exchange(code, verifier)
    if len(key) < 8 or len(key) > 400 or any(c.isspace() for c in key):
        raise HTTPException(502, detail={"code": "openrouter_failed", "message": "OpenRouter sent back a key Kryex can't use."})
    blob, _ = _vault.encrypt_user_secret(con, user["sub"], {"key": key})
    rows = con.run("select id from kryex.user_api_keys where user_id = cast(:u as uuid) and provider = 'openrouter' "
                   "order by (label = :l) desc, created_at", u=user["sub"], l=OPENROUTER_LABEL)
    if rows:
        kid = str(rows[0][0])
        con.run("update kryex.user_api_keys set sealed = :s, hint = :h, label = :l where id = cast(:k as uuid)",
                s=blob, h=key[-4:], l=OPENROUTER_LABEL, k=kid)
        if len(rows) > 1:          # older duplicates (a web and a desktop connection): their models move to this row
            for (other,) in rows[1:]:
                o = con.run("select models from kryex.user_api_keys where id = cast(:k as uuid)", k=str(other))
                more = (o[0][0] if isinstance(o[0][0], list) else json.loads(o[0][0] or "[]")) if o else []
                change_models(con, user["sub"], kid, add=more)
                con.run("delete from kryex.user_api_keys where id = cast(:k as uuid)", k=str(other))
    else:
        r = con.run("insert into kryex.user_api_keys (user_id, provider, label, sealed, hint, models) values "
                    "(cast(:u as uuid), 'openrouter', :l, :s, :h, '[]'::jsonb) returning id",
                    u=user["sub"], l=OPENROUTER_LABEL, s=blob, h=key[-4:])
        kid = str(r[0][0])
    _set_via(con, kid, "connect_web")              # Kryex's own Connect OpenRouter sign-in made this key
    return next(k for k in list_keys(con, user["sub"]) if k["id"] == kid)


# ── Connect OpenRouter started on the web: the sign-in waiting to finish lives with the account ─────────────────────
# A new OpenRouter user creates an account and answers OpenRouter's questions first, and often never sees the
# Authorize page that tab was waiting for (2026-11-25). So the PKCE verifier and state are kept HERE (profiles.settings
# .openrouter_connect, one at a time): the code that comes back can be finished from any tab, after signing in to Kryex
# again, or hours later, and every device knows a connection didn't finish and offers it again. The verifier never
# leaves the server; the state is compared in constant time; finishing clears it.
OR_AUTH_URL = "https://openrouter.ai/auth"
OR_PENDING_TTL_S = 24 * 3600
_WEB_ORIGINS_DEFAULT = "https://app.kryexlabs.com"


def _allowed_origin(origin: str) -> str:
    """The page the person will come back to: Kryex's own web app (KRYEX_WEB_ORIGINS), or a local test page."""
    o = str(origin or "").strip().rstrip("/")
    allowed = [x.strip().rstrip("/") for x in os.environ.get("KRYEX_WEB_ORIGINS", _WEB_ORIGINS_DEFAULT).split(",") if x.strip()]
    if o in allowed or re.fullmatch(r"http://(127\.0\.0\.1|localhost)(:\d{1,5})?", o):
        return o
    return allowed[0] if allowed else _WEB_ORIGINS_DEFAULT


def _or_pending_get(con, uid: str) -> dict:
    r = con.run("select coalesce(settings->'openrouter_connect', '{}'::jsonb) from kryex.profiles where user_id = cast(:u as uuid)",
                u=uid)
    raw = r[0][0] if r else {}
    if isinstance(raw, str):
        try:
            raw = json.loads(raw or "{}")
        except Exception:
            raw = {}
    return raw if isinstance(raw, dict) else {}


def _or_pending_set(con, uid: str, value: dict) -> None:
    con.run("""update kryex.profiles
                  set settings = jsonb_set(coalesce(settings, '{}'::jsonb), '{openrouter_connect}', cast(:v as jsonb))
                where user_id = cast(:u as uuid)""", v=json.dumps(value), u=uid)


def openrouter_start(con, user: dict, origin: str = "", back: str = "/chat") -> dict:
    """A new sign-in: {auth_url, started_at, expires_at}. Replaces one that didn't finish."""
    import base64, secrets
    _refuse_if_off(user)
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    state = secrets.token_urlsafe(24)
    back = back if back in ("/chat", "/code") else "/chat"
    now = int(time.time())
    _or_pending_set(con, user["sub"], {"state": state, "verifier": verifier, "started": now, "exp": now + OR_PENDING_TTL_S,
                                       "back": back, "done": 0, "dismissed": 0})
    from urllib.parse import urlencode
    url = OR_AUTH_URL + "?" + urlencode({"callback_url": _allowed_origin(origin) + back, "code_challenge": challenge,
                                         "code_challenge_method": "S256", "state": state, "key_label": "Kryex"})
    return {"auth_url": url, "started_at": now, "expires_at": now + OR_PENDING_TTL_S}


def openrouter_complete(con, user: dict, code: str, state: str) -> dict:
    """Finish the waiting sign-in with the code OpenRouter sent back (any tab, any time before it expires)."""
    import hmac
    p = _or_pending_get(con, user["sub"])
    state = str(state or "")
    if (not p.get("state") or not p.get("verifier") or p.get("done")
            or not hmac.compare_digest(str(p["state"]), state)):
        raise HTTPException(400, detail={"code": "openrouter_not_pending",
                                         "message": "That OpenRouter sign-in isn't one Kryex is waiting for. Connect again."})
    if int(time.time()) > int(p.get("exp") or 0):
        raise HTTPException(400, detail={"code": "openrouter_code_invalid",
                                         "message": "That OpenRouter sign-in expired. Connect again."})
    saved = connect_openrouter(con, user, code, p["verifier"])
    _or_pending_set(con, user["sub"], {"done": int(time.time()), "key_id": saved["id"], "started": p.get("started") or 0})
    return saved


def openrouter_pending(con, user: dict) -> dict:
    """{pending: {started_at, expires_at} | None, connected, key_id, connected_at} -- what the app shows on return."""
    p = _or_pending_get(con, user["sub"])
    now = int(time.time())
    rows = con.run("select id from kryex.user_api_keys where user_id = cast(:u as uuid) and provider = 'openrouter' "
                   "order by created_at desc limit 1", u=user["sub"])
    waiting = bool(p.get("state") and not p.get("done") and not p.get("dismissed") and now <= int(p.get("exp") or 0))
    return {"pending": {"started_at": p.get("started") or 0, "expires_at": p.get("exp") or 0} if waiting else None,
            "connected": bool(rows), "key_id": str(rows[0][0]) if rows else "", "connected_at": p.get("done") or 0}


def openrouter_dismiss(con, user: dict) -> dict:
    p = _or_pending_get(con, user["sub"])
    if p.get("state") and not p.get("done"):
        p["dismissed"] = int(time.time())
        p.pop("verifier", None)
        _or_pending_set(con, user["sub"], p)
    return {"ok": True}


def per_million(per_token) -> str:
    """A price OpenRouter lists per token ("0.0000005") as dollars per million tokens ("$0.50/M"), the unit the model
    pickers say they use (and Hopscotch's rows use). "" when it isn't a price."""
    try:
        x = float(per_token) * 1e6
    except (TypeError, ValueError):
        return ""
    if x < 0:
        return ""
    if x >= 0.01:
        s = f"{x:.2f}"
        return "$" + (s[:-3] if s.endswith(".00") else s) + "/M"
    if x == 0:
        return "$0" + "/M"
    import math
    places = max(4, -int(math.floor(math.log10(x))) + 1)       # two significant digits: $0.006, $0.00004
    return "$" + (f"{x:.{places}f}".rstrip("0").rstrip(".") or "0") + "/M"


def openrouter_catalogue_entries() -> list:
    """OpenRouter's public model list as the app's model picker shows it (the desktop's /models/discover entries):
    {id, label, context_window, free, vision, extra: "in $x/tok · out $y/tok"}. No key: the list is public."""
    from .. import gateway as _gw
    cat = _gw._openrouter_catalogue() or {}
    if not cat:
        try:
            _gw._refresh_openrouter()
        except Exception:
            pass
        cat = _gw._OPENROUTER.get("data") or {}
    out = []
    for mid, m in cat.items():
        if not isinstance(m, dict) or not openrouter_chat_capable(m.get("id") or mid, m):
            continue
        pricing = m.get("pricing") or {}
        extra = []
        try:
            free = float(pricing.get("prompt", 1) or 0) == 0 and float(pricing.get("completion", 1) or 0) == 0
        except (TypeError, ValueError):
            free = None
        if per_million(pricing.get("prompt")):
            extra.append(f"in {per_million(pricing.get('prompt'))}")
        if per_million(pricing.get("completion")):
            extra.append(f"out {per_million(pricing.get('completion'))}")
        tp = m.get("top_provider") if isinstance(m.get("top_provider"), dict) else {}
        arch = m.get("architecture") or {}
        mods = arch.get("input_modalities")
        vision = (any("image" in str(x).lower() for x in mods) if isinstance(mods, list)
                  else (("image" in arch["modality"].lower()) if isinstance(arch.get("modality"), str) else None))
        out.append({"id": m.get("id") or mid, "label": m.get("name") or mid,
                    "context_window": m.get("context_length") or tp.get("context_length"),
                    "free": free, "vision": vision, "extra": " · ".join(extra)})
    out.sort(key=lambda e: str(e["label"]).lower())
    return out


# What OpenRouter says about a saved key (GET /api/v1/key) and the account's credit (/api/v1/credits: documented as
# management-key only; tried once per key and not again after a refusal, like the desktop).
_CREDITS_REFUSED: set = set()


def openrouter_account(con, user: dict, kid: str) -> dict:
    """The desktop's /models/openrouter-account shape for a key kept on the account (it never leaves the cloud)."""
    provider, key = _open_saved(con, user, kid)
    if provider == "hopscotch":
        from . import hopscotch as _hs
        return _hs.account(key)
    if provider != "openrouter":
        return {"ok": False, "error": "That key isn't an OpenRouter key."}
    hdr = {"Authorization": f"Bearer {key}"}
    try:
        r = requests.get("https://openrouter.ai/api/v1/key", headers=hdr, timeout=12)
    except requests.RequestException:
        return {"ok": False, "code": "unreachable", "error": "OpenRouter didn't answer. Try again in a moment."}
    # code: the app's "Your OpenRouter connection stopped working" note shows only for a refused key, never for
    # OpenRouter being busy or down (openrouter-note.js checkHealth).
    if r.status_code in (401, 403):
        return {"ok": False, "code": "key_refused",
                "error": "OpenRouter didn't accept this key (revoked, or the account is closed). Connect again."}
    if r.status_code != 200:
        return {"ok": False, "code": "unreachable", "error": f"OpenRouter didn't answer properly (HTTP {r.status_code}). Try again in a moment."}
    d = (r.json() or {}).get("data") or {}
    keep = ("label", "usage", "usage_daily", "usage_weekly", "usage_monthly", "limit", "limit_remaining", "limit_reset",
            "is_free_tier")
    info = {k: d.get(k) for k in keep}
    rl = d.get("rate_limit") if isinstance(d.get("rate_limit"), dict) else None
    fm = d.get("free_model_daily_requests") if isinstance(d.get("free_model_daily_requests"), dict) else None
    info["free_model_daily_requests"] = fm
    credits = None
    fp = key[-12:]
    if fp not in _CREDITS_REFUSED:
        try:
            c = requests.get("https://openrouter.ai/api/v1/credits", headers=hdr, timeout=12)
            if c.status_code == 200:
                cd = (c.json() or {}).get("data") or {}
                credits = {"total_credits": cd.get("total_credits"), "total_usage": cd.get("total_usage")}
            elif c.status_code in (401, 403):
                _CREDITS_REFUSED.add(fp)
        except requests.RequestException:
            pass
    return {"ok": True, "key": info, "credits": credits, "checked_at": int(time.time()), "account_saved": True}


# ── a model step with the person's own key ──────────────────────────────────────────────────────────────────────────
def is_own(model: str) -> bool:
    return str(model or "").startswith(("own:", "byo:"))


def resolve(con, user: dict, model: str, transient: dict | None) -> dict:
    """{provider, kind, base_url, model, key, model_key}; never logged."""
    _refuse_if_off(user)
    model = str(model or "")
    if model.startswith("own:"):
        try:
            _, kid, upstream = model.split(":", 2)
        except ValueError:
            raise HTTPException(400, "Bad model id")
        provider, key = _open_saved(con, user, kid)
        if provider == CUSTOM:
            raise HTTPException(400, detail={"code": "own_key_store_only",
                                             "message": "This connection is kept for your computers; Kryex's servers never "
                                                        "call it. Use it in the Kryex desktop app."})
    elif model.startswith("byo:"):
        try:
            _, provider, upstream = model.split(":", 2)
        except ValueError:
            raise HTTPException(400, "Bad model id")
        t = transient or {}
        if str(t.get("provider") or "").lower() != provider or not str(t.get("key") or "").strip():
            raise HTTPException(400, detail={"code": "own_key_needed",
                                             "message": "This model uses an API key kept on your computer: open the chat there."})
        key = str(t["key"]).strip()
    else:
        raise HTTPException(400, "Not an own-key model")
    if provider not in PROVIDERS:
        raise HTTPException(400, "Kryex Chat can't use that provider; it works in Code.")
    if not _MODEL_RE.match(upstream):
        raise HTTPException(400, "Bad model name")
    if provider == "openrouter" and not openrouter_chat_capable(upstream, _openrouter_entry(upstream)):
        raise HTTPException(400, detail={"code": "own_model_not_chat", "message": batch_only_reason(upstream)})
    name, kind, base = PROVIDERS[provider]
    return {"provider": provider, "kind": kind, "base_url": base, "model": upstream, "key": key,
            "model_key": f"own:{provider}:{upstream}", **({"key_id": kid} if model.startswith("own:") else {})}


def _has_marks(messages) -> bool:
    """The caller already placed its own cache breakpoints on the messages (Anthropic allows four in all): leave them
    as they are. Looks at the blocks themselves, never the text (a chat ABOUT cache_control is still marked)."""
    for m in messages or []:
        if not isinstance(m, dict):
            continue
        if "cache_control" in m:
            return True
        c = m.get("content")
        if isinstance(c, list) and any(isinstance(b, dict) and "cache_control" in b for b in c):
            return True
    return False


def _conversation_id(messages) -> str:
    """A Code call that brought no kryex_session (a web machine's backend sends none): the conversation's own stable
    prefix -- the system message and the first turn, exactly as the client sent them (before the rules or any cache
    breakpoint are added), hashed whole like the desktop's _openrouter_session_id. Same on every step of a
    conversation, different across conversations, so OpenRouter keeps it on the host that holds its cache. "" on
    anything odd (then no session id, as before)."""
    try:
        if not isinstance(messages, list) or not messages:
            return ""
        return hashlib.sha256(json.dumps(messages[:2], sort_keys=True, default=str).encode("utf-8")).hexdigest()[:32]
    except Exception:
        return ""


def _hopscotch_call(body: dict, spec: dict, user: dict, t0: float, bd: dict, effort, session: str, side: bool,
                    show_thinking: bool = False, call_kind: str = ""):
    """One model step on Hopscotch with the caching engine (app/chat/hopscotch.py, measured in agent tool loops):
    Claude / atlas Qwen get the breakpoints (unless the caller placed its own), GPT / Grok / Gemini a prompt_cache_key
    for the conversation, everything else plain content; a GPT-5.5+/6 call with tools goes with reasoning off. Refused
    breakpoints -> the same call without them; a model that can't take tools there -> a plain reason, not a bare 400.
    A Claude Hopscotch also serves on Anthropic's Messages API goes through Kryex's Claude proxy instead (readable
    thinking when the app shows it, Anthropic's cache breakpoints -- never a one-hour one there, prefix_ttl is for
    anthropic.com only)."""
    from .. import gateway as _gw
    from . import hopscotch as _hs
    model = spec["model"]
    if _hs.uses_messages(model, spec["key"]):
        return _gw._proxy_anthropic(body, f"{_hs.BASE}/messages", model, spec["key"], "", user["sub"], spec["model_key"],
                                    t0, {}, extra_headers={"User-Agent": "Kryex-Cloud"}, breakdown=bd, effort=effort,
                                    show_thinking=show_thinking, call_kind=call_kind)
    conv = session or _conversation_id(body.get("messages"))

    def send(b):
        return _gw._proxy_openai(b, spec["base_url"], model, spec["key"], user["sub"], spec["model_key"], t0, {},
                                 extra_headers={}, azure=False, api_version="", breakdown=bd, effort=effort, kryex_paid=False)

    marked = _hs.prepare_body(body, model, conv, marks_on=OWNKEY_CACHE, tail=not side)
    try:
        try:
            return send(marked)
        except HTTPException as e:
            if not (OWNKEY_CACHE and _hs.wants_marks(model)) or e.status_code not in (400, 404, 502) \
                    or "cache" not in str(e.detail).lower():
                raise
            log.warning("own key: Hopscotch refused cache breakpoints for %s, sent without", model)
            return send(_hs.prepare_body(body, model, conv, marks_on=False, tail=not side))
    except HTTPException as e:
        low = str(e.detail).lower()
        if (body.get("tools") and _hs.tools_need_no_reasoning(model) and e.status_code in (400, 502)
                and ("reasoning_effort" in low or "function tools" in low or "gave no reason" in low)):
            msg = _hs.tools_refused_message(model)
            ex = HTTPException(400, detail={"code": "own_model_no_tools", "provider": "hopscotch", "message": msg})
            ex.kryex_status, ex.kryex_said = 400, msg      # what gateway._own_failure_card reads (tools_unsupported)
            raise ex
        raise


def complete(request, body: dict, user: dict, spec: dict, client: str = "chat", surface=None, code: bool = False,
             fallback: bool = False):
    """Like gateway._chat_completions, for the person's own key: the organization's rules apply (brain prepare / gate),
    nothing is charged to Kryex limits (model key "own:...", skipped by gateway._record).

    Both Chat and Code: the effort asked for (the model's own levels within what the organization allows --
    gateway._resolve_own_effort; no pick = the model's own default) and readable thinking when asked.
    code=True: Kryex Code calling an account model through the gateway (gateway._own_key_call) -- its own call kind,
    the app and surface it came from, and the list-price figure on the usage when the provider sends no cost.

    fallback=True (Chat always; Code when the app asks with kryex_own_fallback): an OpenRouter call refused because a
    paid model has no credit (or its key's limit is reached), or a free model that is busy / gone / can't use tools, is
    answered by one of the person's free OpenRouter models instead (app/chat/failures.py picks it). The answer then
    starts with one `data: {"kryex_fallback": {...}}` line (a non-streamed answer carries the same object), so the app
    says which model answered and why. When every free stand-in fails too, the first refusal is raised, carrying
    kryex_tried (what was tried and why each failed) for the failure card."""
    from .. import gateway as _gw
    from .. import brain as _brain
    from ..main import db
    from . import failures as _failures
    brain_ctx = None
    session = str(body.get("kryex_session") or "")[:256]      # read before _strip_effort drops every kryex_* field
    if code and not session:
        session = _conversation_id(body.get("messages"))
    call_kind = str(body.get("kryex_call") or "")
    conv_ref = str(body.get("kryex_conv") or "")[:100]           # the app's own conversation / turn ids (own-key usage)
    turn_ref = str(body.get("kryex_turn") or "")[:100]
    side = call_kind == "side"
    show_thinking = str(body.get("kryex_thinking") or "") == "show"
    requested = None
    with db() as con:
        body, brain_ctx = _brain.prepare(con, body, user, spec["model_key"])
        body, requested = _gw._strip_effort(body)
        effort = _gw._resolve_own_effort(con, user["sub"], spec["model_key"], requested, spec["kind"],
                                         spec["provider"], spec["base_url"], spec["model"])
    ctx = {"client": client, "surface": surface, "code": code, "session": session, "call_kind": call_kind,
           "conv_ref": conv_ref, "turn_ref": turn_ref, "side": side, "show_thinking": show_thinking}
    try:
        resp = _send(body, user, spec, effort, ctx)
    except HTTPException as e:
        if not (fallback and spec.get("provider") == "openrouter"):
            raise
        status, said = _failures.exc_upstream(e)
        kind = _failures.kind_of(status, said)
        cat = _catalogue_now()
        if kind == "busy" and _failures.is_free_model(spec["model"], cat.get(spec["model"])):
            _failures.note_busy(spec["model"])                # rests a while before it stands in for anything
        # Today's free OpenRouter requests used up: every OpenRouter free model shares that limit, so none of them can
        # stand in -- but one of Kryex's own free models can (below).
        free_day = kind == "free_daily_limit"
        if not free_day and not _failures.fallback_ok(kind, spec["model"], cat.get(spec["model"])):
            raise
        uid = user["sub"]
        from_label = _failures.short_name(_display_name("openrouter", spec["model"]), spec["model"])
        tried, alts = [], []
        if not free_day:
            picked = []
            if spec.get("key_id"):
                with db() as con:
                    picked = _key_models(con, uid, spec["key_id"])
            # Images only to a model that reads them; the stand-in that last answered for this person first; a model
            # that just said it was busy last (failures.py, 2026-12-01).
            alts = _failures.free_alternatives(cat, picked, exclude=(spec["model"],), needs_tools=bool(body.get("tools")),
                                               needs_images=_gw._body_has_images(body), prefer=_failures.last_good(uid),
                                               resting_models=_failures.resting())
            for alt in alts[:_failures.FALLBACK_TRIES]:
                alt_spec = dict(spec, model=alt["model"], model_key=f"own:openrouter:{alt['model']}")
                with db() as con:
                    alt_effort = _gw._resolve_own_effort(con, uid, alt_spec["model_key"], requested, spec["kind"],
                                                         spec["provider"], spec["base_url"], alt["model"])
                try:
                    resp = _send(body, user, alt_spec, alt_effort, ctx)
                except HTTPException as e2:
                    st2, said2 = _failures.exc_upstream(e2)
                    k2 = _failures.kind_of(st2, said2)
                    tried.append({"model": alt["model"], "label": alt["label"], "kind": k2})
                    if k2 == "busy":
                        _failures.note_busy(alt["model"])
                    if k2 == "free_daily_limit":
                        free_day = True                       # the rest share it: stop asking OpenRouter
                        break
                    if k2 in _failures.TRY_NEXT:
                        continue
                    break
                _failures.note_good(uid, alt["model"])
                log.info("own key: %s refused (%s), answered by free %s", spec["model"], kind, alt["model"])
                picked_now = bool(alt.get("picked")) or _pick_stand_in(uid, spec.get("key_id"), alt["model"])
                info = {"reason": kind, "from": spec["model"], "from_label": from_label,
                        "to": alt["model"], "to_label": alt["label"], "to_id": (f"own:{spec['key_id']}:{alt['model']}" if spec.get("key_id")
                                  else f"byo:openrouter:{alt['model']}"),
                        "picked": picked_now,
                        "credit_url": _failures.CREDIT_URLS.get("openrouter") if kind in _failures.FALLBACK_FROM_PAID else None}
                info["message"] = _failures.fallback_note(kind, info["from_label"], info["to_label"])
                _switch_fields(info, spec)
                return _gw._brain_gate(_with_fallback(resp, info), brain_ctx)
        # Nothing on OpenRouter answered: one of Kryex's own free models, from the person's daily free usage, when they
        # have some left (gateway.own_key_kryex_stand_in) -- instead of the same failure again and again.
        kx = _gw.own_key_kryex_stand_in(request, body, user, requested,
                                        {"client": client or "chat", "surface": (surface or "code") if code else "chat",
                                         "from_chat": not code},
                                        show_thinking, call_kind)
        if kx:
            resp, fk, fname = kx
            reason = "free_daily_limit" if free_day else kind
            log.info("own key: %s refused (%s), answered by Kryex free %s", spec["model"], reason, fk)
            info = {"reason": reason, "from": spec["model"], "from_label": from_label, "to": fk, "to_label": fname,
                    "to_id": fk, "picked": False, "kryex": True,
                    "credit_url": (_failures.CREDIT_URLS.get("openrouter")
                                   if reason in _failures.FALLBACK_FROM_PAID + ("free_daily_limit",) else None)}
            info["message"] = _failures.fallback_note(reason, from_label, fname, kryex=True)
            _switch_fields(info, spec)
            return _gw._brain_gate(_with_fallback(resp, info), brain_ctx)
        e.kryex_tried = tried
        e.kryex_alternatives = alts
        raise
    return _gw._brain_gate(resp, brain_ctx)


def _switch_fields(info: dict, spec: dict) -> None:
    """What a newer app needs to move the chat to the model that answered (Deepak, 2026-12-10: "the request went to that
    model but the model picker didn't update -- make sure everything aligns"): the picker, the reply's model line and the
    next request all name the stand-in, with one calm line "Switched to X because <because>. <hint> Switch back".
    switch: the app moves this conversation (only this one) to `to_app_id`; from_id: what "Switch back" picks."""
    from . import failures as _failures
    info["switch"] = True
    info["to_app_id"] = _failures.app_model_id(info.get("to_id") or info.get("to") or "")
    info["from_id"] = (f"own:{spec['key_id']}:{spec['model']}" if spec.get("key_id")
                       else f"byo:{spec.get('provider') or 'openrouter'}:{spec['model']}")
    info["because"] = _failures.fallback_because(info.get("reason") or "", info.get("from_label") or info.get("from") or "")
    info["hint"] = _failures.fallback_hint(info.get("reason") or "")


def _pick_stand_in(uid: str, kid, model: str) -> bool:
    """An OpenRouter free model that stood in although the person never picked it on their key: added to the key's
    models, so it is in their model picker everywhere (the chat moves to it -- _switch_fields -- and a picker that can't
    show the model it is on would lie). Best effort: False when it can't be added (a key kept on the computer, the
    50-model cap, any error). Never raises."""
    if not kid or not model:
        return False
    try:
        from ..main import db
        with db() as con:
            out = change_models(con, uid, str(kid), add=[model])
        return bool(out) and model in out
    except Exception as e:
        log.info("own key: stand-in %s not added to the key's models (%s)", model, type(e).__name__)
        return False


def _catalogue_now() -> dict:
    try:
        from .. import gateway as _gw
        return _gw._openrouter_catalogue() or {}
    except Exception:
        return {}


def _key_models(con, uid: str, kid: str) -> list:
    """The models the person picked on this saved key (their own list, in order)."""
    try:
        rows = con.run("select models from kryex.user_api_keys where id = cast(:k as uuid) and user_id = cast(:u as uuid)",
                       k=kid, u=uid)
        if not rows:
            return []
        m = rows[0][0]
        return m if isinstance(m, list) else json.loads(m or "[]")
    except Exception:
        return []


def _with_fallback(resp, info: dict):
    """The answer of a free stand-in, saying so first: a stream gets one leading `data: {"kryex_fallback": ...}` line
    (before any of the model's own lines); a non-streamed answer carries it as a top-level field."""
    from fastapi.responses import StreamingResponse
    if isinstance(resp, dict):
        return {**resp, "kryex_fallback": info}
    if isinstance(resp, StreamingResponse):
        inner = resp.body_iterator
        head = ("data: " + json.dumps({"kryex_fallback": info}) + "\n\n").encode("utf-8")

        async def body_iter():
            yield head
            async for chunk in inner:
                yield chunk
        resp.body_iterator = body_iter()
    return resp


def _send(body: dict, user: dict, spec: dict, effort, ctx: dict):
    """One model call with the person's key (no brain gate here: complete() gates whichever answer it returns)."""
    from .. import gateway as _gw
    code, session, side, call_kind = ctx["code"], ctx["session"], ctx["side"], ctx["call_kind"]
    body = dict(body, model=spec["model"])
    t0 = time.time()
    bd = {"client": ctx["client"] or "chat", "surface": (ctx["surface"] or "code") if code else "chat", "own_key": True,
          "from_chat": not code,
          # for own-key usage (own_key_usage.record_server_call): which conversation, key and kind of call
          "conv_id": ctx["conv_ref"] or session or None, "turn_id": ctx["turn_ref"] or None,
          "kind": call_kind or "reply", "key_id": spec.get("key_id"), "base_url": spec.get("base_url")}
    if code:
        bd["kryex_calc"] = True
    if spec["provider"] == "openrouter" and OWNKEY_CACHE:
        if session and not body.get("session_id"):
            body["session_id"] = session                       # same provider host for the whole chat
        if (_or_marks(spec["model"]) and isinstance(body.get("messages"), list)
                and not (code and _has_marks(body["messages"]))):
            plain = body
            try:
                return _gw._proxy_openai(dict(body, messages=_mark_cache(body["messages"], tail=not side)),
                                         spec["base_url"], spec["model"], spec["key"], user["sub"], spec["model_key"],
                                         t0, {}, extra_headers={}, azure=False, api_version="", breakdown=bd,
                                         effort=effort, kryex_paid=False)
            except HTTPException as e:
                # A route that refuses the breakpoints ("No endpoints found that support cache control"): the same
                # call without them, exactly as before caching was added.
                if e.status_code not in (400, 404, 502) or "cache" not in str(e.detail).lower():
                    raise
                log.warning("own key: cache breakpoints refused by %s, sent without", spec["model"])
                return _gw._proxy_openai(plain, spec["base_url"], spec["model"], spec["key"], user["sub"],
                                         spec["model_key"], t0, {}, extra_headers={}, azure=False, api_version="",
                                         breakdown=bd, effort=effort, kryex_paid=False)
    if spec["provider"] == "hopscotch" and isinstance(body.get("messages"), list):
        return _hopscotch_call(body, spec, user, t0, bd, effort, session, side, show_thinking=ctx["show_thinking"],
                               call_kind=call_kind if code else ("side" if side else ""))
    if spec["kind"] == "anthropic":
        return _gw._proxy_anthropic(body, spec["base_url"], spec["model"], spec["key"], ANTHROPIC_VERSION,
                                    user["sub"], spec["model_key"], t0, {}, extra_headers={}, breakdown=bd,
                                    effort=effort, show_thinking=ctx["show_thinking"],
                                    call_kind=call_kind if code else ("side" if side else ""))
    if spec["kind"] == "gemini":
        return _gw._proxy_gemini(body, spec["base_url"], spec["model"], spec["key"], user["sub"], spec["model_key"], t0,
                                 {}, extra_headers={}, breakdown=bd, effort=effort, show_thinking=ctx["show_thinking"])
    return _gw._proxy_openai(body, spec["base_url"], spec["model"], spec["key"], user["sub"], spec["model_key"], t0, {},
                             extra_headers={}, azure=False, api_version="", breakdown=bd, effort=effort, kryex_paid=False)


def test_key(provider: str, key: str) -> dict:
    """Does this key work? {ok, error?}. A call that needs a valid key: OpenRouter's own key check (its model list is
    public and answers any key), else the provider's model list (which needs one). Never logs or returns the key."""
    provider = str(provider or "").strip().lower()
    if provider not in PROVIDERS or not str(key or "").strip():
        return {"ok": False, "error": "Kryex Chat can't check that provider here."}
    if provider == "openrouter":
        try:
            r = requests.get("https://openrouter.ai/api/v1/key", timeout=10, headers={"Authorization": f"Bearer {key}"})
        except requests.RequestException:
            return {"ok": False, "error": "OpenRouter didn't answer. Try again in a moment."}
        return {"ok": True} if r.status_code == 200 else {"ok": False, "error": "OpenRouter didn't accept that key."}
    if provider == "hopscotch":
        from . import hopscotch as _hs
        return _hs.check_key(key)
    ids = list_provider_models(provider, key)
    return {"ok": True} if ids else {"ok": False, "error": f"{PROVIDERS[provider][0]} didn't accept that key (or listed no models)."}


def test_saved(con, user: dict, kid: str) -> dict:
    """test_key for a key saved to the account, opened here (the browser never has it)."""
    provider, key = _open_saved(con, user, kid)
    return test_key(provider, key)


def list_provider_models(provider: str, key: str) -> list:
    """The provider's own model list, to help the person pick (best effort; never stored)."""
    if provider not in PROVIDERS:
        return []
    if provider == "hopscotch":
        return [e["id"] for e in provider_model_entries(provider, key)]
    name, kind, base = PROVIDERS[provider]
    try:
        if kind == "anthropic":
            r = requests.get("https://api.anthropic.com/v1/models", timeout=10,
                             headers={"x-api-key": key, "anthropic-version": ANTHROPIC_VERSION})
            ids = [m.get("id") for m in (r.json().get("data") or [])] if r.status_code == 200 else []
        elif kind == "gemini":
            r = requests.get(f"{base}/v1beta/models", params={"key": key}, timeout=10)
            ids = [str(m.get("name", "")).split("/")[-1] for m in (r.json().get("models") or [])] if r.status_code == 200 else []
        else:
            r = requests.get(f"{base}/models", timeout=10, headers={"Authorization": f"Bearer {key}"})
            ids = [m.get("id") for m in (r.json().get("data") or [])] if r.status_code == 200 else []
        return _clean_models(ids)[:50]
    except Exception:
        return []


def provider_model_entries(provider: str, key: str) -> list:
    """The model picker's rich list for a provider whose list needs the key (Hopscotch): name and host, prices,
    context, tools, vision, prompt caching. [] for every other provider (their picker shows plain ids)."""
    if str(provider or "").lower() != "hopscotch" or not str(key or "").strip():
        return []
    from . import hopscotch as _hs
    if not _hs.refresh(key):
        return []
    return _hs.picker_entries(key)


def saved_model_entries(con, user: dict, kid: str) -> list:
    """provider_model_entries for a key saved to the account (opened here; the browser never has it)."""
    provider, key = _open_saved(con, user, kid)
    return provider_model_entries(provider, key)

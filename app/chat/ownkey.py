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

import json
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
}
ANTHROPIC_VERSION = "2023-06-01"
_MODEL_RE = re.compile(r"^[A-Za-z0-9._:/@+-]{1,200}$")


def _clean_models(models) -> list:
    out = []
    for m in models or []:
        m = str(m or "").strip()
        if m and _MODEL_RE.match(m) and m not in out:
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
    rows = con.run("select id, provider, label, hint, models, created_at, last_used_at from kryex.user_api_keys "
                   "where user_id = cast(:u as uuid) order by created_at", u=uid)
    out = []
    for r in rows:
        models = r[4] if isinstance(r[4], list) else json.loads(r[4] or "[]")
        out.append({"id": str(r[0]), "provider": r[1], "provider_name": PROVIDERS.get(r[1], (r[1],))[0], "label": r[2] or "",
                    "hint": r[3] or "", "models": models, "created_at": r[5].isoformat() if r[5] else None,
                    "last_used_at": r[6].isoformat() if r[6] else None})
    return out


def save_key(con, user: dict, provider: str, key: str, models, label: str = "") -> dict:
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
    blob, _ = _vault.encrypt_user_secret(con, user["sub"], {"key": key})
    rows = con.run("insert into kryex.user_api_keys (user_id, provider, label, sealed, hint, models) values "
                   "(cast(:u as uuid), :p, :l, :s, :h, cast(:m as jsonb)) returning id",
                   u=user["sub"], p=provider, l=str(label or "")[:80], s=blob, h=key[-4:], m=json.dumps(models))
    return next(k for k in list_keys(con, user["sub"]) if k["id"] == str(rows[0][0]))


def update_models(con, uid: str, kid: str, models) -> bool:
    models = _clean_models(models)
    if not models:
        raise HTTPException(400, "Keep at least one model.")
    rows = con.run("update kryex.user_api_keys set models = cast(:m as jsonb) where id = cast(:k as uuid) "
                   "and user_id = cast(:u as uuid) returning id", m=json.dumps(models), k=kid, u=uid)
    return bool(rows)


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
        for m in k["models"]:
            out.append({"id": f"own:{k['id']}:{m}", "name": m, "provider": k["provider"],
                        "provider_name": k["provider_name"], "own_key": True, "saved": True, "key_hint": k["hint"]})
    return out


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
    name, kind, base = PROVIDERS[provider]
    return {"provider": provider, "kind": kind, "base_url": base, "model": upstream, "key": key,
            "model_key": f"own:{provider}:{upstream}"}


def complete(request, body: dict, user: dict, spec: dict):
    """Like gateway._chat_completions, for the person's own key: the organization's rules apply (brain prepare / gate),
    nothing is charged to Kryex limits (model key "own:...", skipped by gateway._record)."""
    from .. import gateway as _gw
    from .. import brain as _brain
    from ..main import db
    brain_ctx = None
    with db() as con:
        body, brain_ctx = _brain.prepare(con, body, user, spec["model_key"])
    body, _requested = _gw._strip_effort(body)
    body = dict(body, model=spec["model"])
    t0 = time.time()
    bd = {"client": "chat", "surface": "chat", "own_key": True}
    if spec["kind"] == "anthropic":
        resp = _gw._proxy_anthropic(body, spec["base_url"], spec["model"], spec["key"], ANTHROPIC_VERSION,
                                    user["sub"], spec["model_key"], t0, {}, extra_headers={}, breakdown=bd,
                                    effort=None, show_thinking=False, call_kind="")
    elif spec["kind"] == "gemini":
        resp = _gw._proxy_gemini(body, spec["base_url"], spec["model"], spec["key"], user["sub"], spec["model_key"], t0, {},
                                 extra_headers={}, breakdown=bd, effort=None, show_thinking=False)
    else:
        resp = _gw._proxy_openai(body, spec["base_url"], spec["model"], spec["key"], user["sub"], spec["model_key"], t0, {},
                                 extra_headers={}, azure=False, api_version="", breakdown=bd, effort=None, kryex_paid=False)
    return _gw._brain_gate(resp, brain_ctx)


def list_provider_models(provider: str, key: str) -> list:
    """The provider's own model list, to help the person pick (best effort; never stored)."""
    if provider not in PROVIDERS:
        return []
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

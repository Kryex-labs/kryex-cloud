"""Model configuration -- the server side of the admin's LLM config page.

The desktop app's Settings > Models page lets a person add a provider key, search the
provider's own model list, test the connection, and save. The admin console needs exactly
the same thing for a tenant, so this module is a port of that logic (validation, Test
connection, Search models) for the providers a cloud server can actually reach.

Two kinds of names are in play, and they are deliberately separate:
  provider  what the person picks in the UI ("openrouter", "azure-openai", ...): drives the
            defaults, the logo, and the wording. Stored so the page can show it again.
  kind      how the GATEWAY talks to the upstream ("openai" | "anthropic" | "gemini" |
            "azure-openai"). Derived from the provider, never typed by hand.

Not supported here, on purpose: ollama and lmstudio (they run on a person's own machine, a
cloud server cannot reach them; a self-hosted vLLM/etc. is "custom" with its public URL) and
bedrock (AWS request signing, a separate piece of work).

Server-side calls to an endpoint an admin typed are guarded against reaching private or
internal addresses (see guard_url), and never follow redirects.
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import time
from urllib.parse import urlparse

import requests

MASK = "__MASKED__"

# provider id -> how the gateway talks to it + defaults (mirrors the desktop's PROVIDERS table)
_OPENAI_COMPAT = {
    "openai":     "https://api.openai.com/v1",
    "openrouter": "https://openrouter.ai/api/v1",
    "mistral":    "https://api.mistral.ai/v1",
    "deepseek":   "https://api.deepseek.com",
    "groq":       "https://api.groq.com/openai/v1",
    "together":   "https://api.together.ai/v1",
    "fireworks":  "https://api.fireworks.ai/inference/v1",
    "cohere":     "https://api.cohere.ai/compatibility/v1",
    "xai":        "https://api.x.ai/v1",
    "perplexity": "https://api.perplexity.ai",
    "cerebras":   "https://api.cerebras.ai/v1",
    "deepinfra":  "https://api.deepinfra.com/v1/openai",
    "nvidia":     "https://integrate.api.nvidia.com/v1",
    "bedrock-key": "https://bedrock-mantle.us-east-1.api.aws/v1",
    "custom":     "",
}
PROVIDERS: dict[str, dict] = {
    p: {"kind": "openai", "base": b, "endpoint_required": p in ("openai", "custom")}
    for p, b in _OPENAI_COMPAT.items()
}
PROVIDERS["anthropic"] = {"kind": "anthropic", "base": "https://api.anthropic.com/v1/messages",
                          "endpoint_required": False, "api_version": "2023-06-01"}
PROVIDERS["gemini"] = {"kind": "gemini", "base": "https://generativelanguage.googleapis.com",
                       "endpoint_required": False}
PROVIDERS["azure-openai"] = {"kind": "azure-openai", "base": "", "endpoint_required": True,
                             "api_version": "2024-06-01"}

NOT_SUPPORTED = {
    "ollama": "Ollama runs on a person's own machine, so a cloud server cannot reach it. "
              "For a self-hosted model use the 'Custom' provider with its public endpoint URL.",
    "lmstudio": "LM Studio runs on a person's own machine, so a cloud server cannot reach it. "
                "For a self-hosted model use the 'Custom' provider with its public endpoint URL.",
    "bedrock": "AWS Bedrock is not available in the cloud gateway yet.",
}
KINDS = ("openai", "anthropic", "gemini", "azure-openai")
INPUT_CAPS = ("", "text", "image", "image+pdf")     # '' = unknown, clients keep their own guess

# Headers the gateway sets itself or that would break the request if overridden
_FORBIDDEN_HEADERS = {"host", "content-length", "transfer-encoding", "connection", "upgrade",
                      "te", "trailer", "proxy-authorization", "proxy-connection", "keep-alive"}
# Cloud metadata services answer only requests carrying these (Google: Metadata-Flavor, Azure: Metadata, AWS IMDSv2
# token): a model endpoint must never be able to send them, so a redirect or DNS trick can't read the server's identity.
_METADATA_HEADERS = {"metadata-flavor", "metadata", "x-google-metadata-request", "x-aws-ec2-metadata-token",
                     "x-aws-ec2-metadata-token-ttl-seconds"}


def forbidden_header(name: str) -> bool:
    n = str(name or "").strip().lower()
    return n in _FORBIDDEN_HEADERS or n in _METADATA_HEADERS or n.startswith("x-google-")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,100}$")

# Tests set this to reach a fake upstream on 127.0.0.1. Never set in production.
ALLOW_PRIVATE_UPSTREAMS = False


def provider_kind(provider: str) -> str:
    """The wire kind for a provider, or ValueError with a plain message."""
    if provider in NOT_SUPPORTED:
        raise ValueError(NOT_SUPPORTED[provider])
    if provider not in PROVIDERS:
        raise ValueError(f"Unsupported provider '{provider}'. Use one of: {sorted(PROVIDERS)}")
    return PROVIDERS[provider]["kind"]


def infer_provider(kind: str, base_url: str) -> str:
    """Best guess at the provider for a model saved before providers were stored
    (only used to fill in old rows; a person can correct it on the page)."""
    host = (urlparse(base_url or "").hostname or "").lower()
    by_host = {"api.openai.com": "openai", "openrouter.ai": "openrouter", "api.mistral.ai": "mistral",
               "api.deepseek.com": "deepseek", "api.groq.com": "groq", "api.together.ai": "together",
               "api.fireworks.ai": "fireworks", "api.cohere.ai": "cohere", "api.x.ai": "xai",
               "api.perplexity.ai": "perplexity", "api.cerebras.ai": "cerebras",
               "api.deepinfra.com": "deepinfra", "integrate.api.nvidia.com": "nvidia",
               "generativelanguage.googleapis.com": "gemini", "api.anthropic.com": "anthropic"}
    if host in by_host:
        return by_host[host]
    if host.startswith("bedrock-mantle.") and host.endswith(".api.aws"):
        return "bedrock-key"
    if kind == "anthropic":
        return "anthropic"
    if kind == "gemini":
        return "gemini"
    if kind == "azure-openai" or host.endswith(".openai.azure.com"):
        return "azure-openai"
    return "custom"


def effective_base_url(provider: str, base_url: str) -> str:
    return (base_url or "").strip().rstrip("/") or PROVIDERS.get(provider, {}).get("base", "")


# ── Guarding server-side calls ───────────────────────────────────────────────
def _ip_is_public(ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    mapped = getattr(a, "ipv4_mapped", None)
    if mapped is not None:
        a = mapped
    return bool(a.is_global) and not a.is_multicast


def guard_url(url: str) -> str:
    """'' when it is fine to call `url` from this server, else a plain reason.
    Blocks non-http(s), embedded credentials, and any host that resolves to a private,
    loopback, link-local, or otherwise non-public address (so the console can't be used to
    probe the network the server runs in)."""
    try:
        u = urlparse((url or "").strip())
    except Exception:
        return "That doesn't look like a valid URL."
    if u.scheme not in ("http", "https"):
        return "The endpoint must start with http:// or https://"
    if not u.hostname:
        return "The endpoint has no host name."
    if u.username or u.password:
        return "Don't put credentials in the endpoint URL. Use the API key field or a custom header."
    if ALLOW_PRIVATE_UPSTREAMS:
        return ""
    host = u.hostname
    if host.lower() in ("localhost",) or host.lower().endswith((".local", ".internal", ".localhost")):
        return "That endpoint points at a private or internal address, which the cloud can't reach."
    try:
        infos = socket.getaddrinfo(host, u.port or (443 if u.scheme == "https" else 80),
                                   proto=socket.IPPROTO_TCP)
    except OSError:
        return f"Couldn't resolve '{host}'. Check the endpoint URL."
    for info in infos:
        if not _ip_is_public(info[4][0]):
            return "That endpoint points at a private or internal address, which the cloud can't reach."
    return ""


# ── Validation (port of the desktop's _validate_model, for the cloud's providers) ──
def clean_headers(headers) -> tuple[dict, str]:
    """(headers, error). Values are kept as given; names are checked."""
    if headers in (None, ""):
        return {}, ""
    if not isinstance(headers, dict):
        return {}, "Custom headers must be name/value pairs."
    if len(headers) > 20:
        return {}, "At most 20 custom headers."
    out = {}
    for k, v in headers.items():
        name = str(k).strip()
        if not name:
            continue
        if not _HEADER_NAME_RE.match(name):
            return {}, f"'{name}' is not a valid header name."
        if forbidden_header(name):
            return {}, f"The '{name}' header is set by the gateway or not allowed, and can't be used."
        val = "" if v is None else str(v)
        if len(val) > 2000 or "\r" in val or "\n" in val:
            return {}, f"The value of '{name}' is not valid."
        out[name] = val
    return out, ""


def validate(cfg: dict, *, key_kept: bool = False) -> str:
    """'' if the model config is acceptable, else a message for the person filling it in.
    key_kept: an existing model whose stored key stays as it is (nothing new typed)."""
    if not isinstance(cfg, dict):
        return "Model must be an object"
    if not str(cfg.get("label") or "").strip():
        return "Label is required"
    provider = str(cfg.get("provider") or "").strip()
    try:
        provider_kind(provider)
    except ValueError as e:
        return str(e)
    if not str(cfg.get("model_id") or "").strip():
        hint = {"azure-openai": "your Azure deployment name",
                "anthropic": "e.g. 'claude-opus-4-5'", "gemini": "e.g. 'gemini-2.0-flash'"}.get(
                    provider, "e.g. 'gpt-4o'")
        return f"{'Deployment name' if provider == 'azure-openai' else 'Model ID'} is required ({hint})"
    if not (cfg.get("api_key") or key_kept):
        return "API key is required"
    base = str(cfg.get("base_url") or "").strip()
    if provider == "azure-openai" and not base:
        return "Azure OpenAI / AI Foundry requires an endpoint URL"
    if provider == "custom" and not base:
        return "A custom provider has no default endpoint. Set the Endpoint URL."
    if base:
        why = guard_url(base)
        if why:
            return why
    _, herr = clean_headers(cfg.get("extra_headers"))
    if herr:
        return herr
    if str(cfg.get("inputs") or "") not in INPUT_CAPS:
        return "Input types must be text, image, or image+pdf."
    return ""


# ── Calling providers (Test connection / Search models) ───────────────────────
class _Fail(Exception):
    pass


def _redact(text: str, secrets) -> str:
    for s in secrets:
        if s and len(str(s)) >= 6:
            text = text.replace(str(s), "…")
    return text


_BEDROCK_QWEN_CTX = {
    "qwen.qwen3-coder-next": 262144, "qwen.qwen3-coder-30b-a3b-instruct": 262144,
    "qwen.qwen3-coder-480b-a35b-instruct": 262144, "qwen.qwen3-next-80b-a3b-instruct": 262144,
    "qwen.qwen3-vl-235b-a22b-instruct": 262144, "qwen.qwen3-235b-a22b-2507": 65536, "qwen.qwen3-32b": 32768,
}


# Measured on Bedrock's OpenAI-compatible endpoint: tool calls work and the repeated prompt prefix is served from
# cache on every call (a growing multi-turn conversation stayed ~96% cached). Listed first.
_BEDROCK_RECOMMENDED = ["qwen.qwen3-coder-480b-a35b-instruct", "mistral.devstral-2-123b", "deepseek.v3.1"]


def _bedrock_error(url: str, status: int, text: str) -> str:
    """Plain wording for the three failures people actually hit on Bedrock's OpenAI-compatible endpoint."""
    host = (urlparse(url or "").hostname or "").lower()
    if not (host.startswith("bedrock-mantle.") and host.endswith(".api.aws")):
        return ""
    t = (text or "").lower()
    if "invalid_api_key" in t or "invalid api key" in t:
        return "AWS rejected this Bedrock API key. Check it was copied in full and hasn't expired or been revoked."
    if "access_denied" in t or "not authorized" in t:
        return ("This key can't use that model. Enable the model for your AWS account in this region "
                "(Bedrock console, model access) and check the region in the endpoint URL.")
    if status == 404 and "does not exist" in t:
        return "Bedrock has no model with that ID in this region. Use Search to pick a valid one."
    if "does not support" in t and "chat/completions" in t:
        return ("This model isn't available on Bedrock's OpenAI-compatible API (Claude models, for example, "
                "aren't). Pick a Qwen, gpt-oss, DeepSeek or similar model.")
    return ""


def _call(method, url, *, headers=None, body=None, secrets=(), timeout=(5, 25)):
    """(status, parsed-json-or-{}, elapsed_ms). Raises _Fail with a plain message."""
    why = guard_url(url)
    if why:
        raise _Fail(why)
    t0 = time.time()
    try:
        r = requests.request(method, url, headers=headers or {},
                             json=body if body is not None else None,
                             timeout=timeout, allow_redirects=False)
    except requests.Timeout:
        raise _Fail("The provider didn't answer in time.")
    except requests.RequestException as e:
        raise _Fail(f"Connection failed: {e.__class__.__name__}")
    ms = int((time.time() - t0) * 1000)
    if 300 <= r.status_code < 400:
        raise _Fail(f"The endpoint redirected (HTTP {r.status_code}). Use the final URL.")
    text = (r.text or "")[:2_000_000]
    if r.status_code >= 400:
        nice = _bedrock_error(url, r.status_code, text)
        if nice:
            raise _Fail(nice)
        raise _Fail(_redact(f"HTTP {r.status_code}: {text[:300]}", secrets))
    try:
        return r.status_code, (json.loads(text) if text else {}), ms
    except ValueError:
        raise _Fail("The endpoint answered, but not with JSON.")


def test_connection(cfg: dict) -> dict:
    """Send a tiny 'Hi' the way the gateway would, and say whether it worked. Never raises."""
    provider = str(cfg.get("provider") or "")
    try:
        provider_kind(provider)
    except ValueError as e:
        return {"ok": False, "error": str(e)}
    api_key = cfg.get("api_key") or ""
    model = str(cfg.get("model_id") or "").strip()
    if not api_key:
        return {"ok": False, "error": "API key is required"}
    if not model:
        return {"ok": False, "error": "Model ID is required"}
    hdrs, herr = clean_headers(cfg.get("extra_headers"))
    if herr:
        return {"ok": False, "error": herr}
    base = effective_base_url(provider, cfg.get("base_url") or "")
    ver = str(cfg.get("api_version") or "")
    secrets = [api_key, *hdrs.values()]
    kind = PROVIDERS[provider]["kind"]
    try:
        if kind == "anthropic":
            url = base
            if ver and "api-version" not in url and "anthropic.com" not in url:
                url += ("&" if "?" in url else "?") + f"api-version={ver}"
            h = {"Content-Type": "application/json", "anthropic-version": "2023-06-01"}
            h["x-api-key" if "anthropic.com" in url else "Authorization"] = (
                api_key if "anthropic.com" in url else f"Bearer {api_key}")
            h.update(hdrs)
            _, data, ms = _call("POST", url, headers=h, secrets=secrets,
                                body={"model": model, "max_tokens": 10,
                                      "messages": [{"role": "user", "content": "Hi"}]})
            return {"ok": True, "latency_ms": ms, "message": f"Anthropic OK, model: {data.get('model', model)}"}

        if kind == "azure-openai":
            if not re.match(r"^https?://[^/]+/?$", base) and "/deployments/" not in base:
                return {"ok": False, "error": (
                    "This doesn't look like a standard Azure OpenAI resource endpoint (expected "
                    "https://YOUR-RESOURCE.openai.azure.com, no extra path). For an Azure AI Foundry model "
                    "from another provider (Claude, Llama, Mistral, ...) choose that provider with this "
                    "same endpoint URL instead.")}
            v = ver or "2024-12-01-preview"
            url = (f"{base}?api-version={v}" if "/deployments/" in base
                   else f"{base}/openai/deployments/{model}/chat/completions?api-version={v}")
            _, _, ms = _call("POST", url, headers={"api-key": api_key, "Content-Type": "application/json", **hdrs},
                             secrets=secrets, body={"messages": [{"role": "user", "content": "Hi"}], "max_tokens": 10})
            return {"ok": True, "latency_ms": ms, "message": f"Azure OpenAI OK, deployment: {model}"}

        if kind == "gemini":
            root = base.split("/v1beta")[0] if "/openai" in base else base
            url = f"{root}/v1beta/models/{model}:generateContent"
            _, data, ms = _call("POST", url, headers={"Content-Type": "application/json", "x-goog-api-key": api_key, **hdrs},
                                secrets=secrets, body={"contents": [{"parts": [{"text": "Hi"}]}],
                                                       "generationConfig": {"maxOutputTokens": 10}})
            if not data.get("candidates"):
                return {"ok": False, "error": f"Gemini responded without candidates: {str(data)[:200]}"}
            return {"ok": True, "latency_ms": ms, "message": f"Gemini OK, model: {model}"}

        # OpenAI-compatible family
        if not base:
            return {"ok": False, "error": "Set an Endpoint URL first. A custom provider has no default to guess."}
        _, _, ms = _call("POST", f"{base}/chat/completions",
                         headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}", **hdrs},
                         secrets=secrets, body={"model": model, "messages": [{"role": "user", "content": "Hi"}],
                                                "max_tokens": 10})
        return {"ok": True, "latency_ms": ms, "message": f"OK, model: {model}"}
    except _Fail as e:
        return {"ok": False, "error": str(e)}
    except Exception as e:                      # never let a provider quirk become a 500
        return {"ok": False, "error": _redact(str(e), secrets)[:300]}


def complete_text(cfg: dict, system: str, user: str, max_tokens: int = 300) -> dict:
    """Like test_connection, but sends a REAL system+user prompt (not a
    throwaway 'Hi') and returns the model's actual text, not just a
    yes/no. Added for tool_classifier.py: any model already configured in
    gateway_models can double as the admin's chosen 'classifier LLM' for
    generic-MCP tool tiering without a second model-calling code path.
    Never raises -> {"ok": bool, "text": str, "error": str}."""
    provider = str(cfg.get("provider") or "")
    try:
        provider_kind(provider)
    except ValueError as e:
        return {"ok": False, "error": str(e)}
    api_key = cfg.get("api_key") or ""
    model = str(cfg.get("model_id") or "").strip()
    if not api_key or not model:
        return {"ok": False, "error": "classifier model is missing an api key or model id"}
    hdrs, herr = clean_headers(cfg.get("extra_headers"))
    if herr:
        return {"ok": False, "error": herr}
    base = effective_base_url(provider, cfg.get("base_url") or "")
    ver = str(cfg.get("api_version") or "")
    secrets = [api_key, *hdrs.values()]
    kind = PROVIDERS[provider]["kind"]
    try:
        if kind == "anthropic":
            url = base
            if ver and "api-version" not in url and "anthropic.com" not in url:
                url += ("&" if "?" in url else "?") + f"api-version={ver}"
            h = {"Content-Type": "application/json", "anthropic-version": "2023-06-01"}
            h["x-api-key" if "anthropic.com" in url else "Authorization"] = (
                api_key if "anthropic.com" in url else f"Bearer {api_key}")
            h.update(hdrs)
            _, data, _ = _call("POST", url, headers=h, secrets=secrets,
                               body={"model": model, "max_tokens": max_tokens,
                                     "system": system,
                                     "messages": [{"role": "user", "content": user}]})
            blocks = data.get("content") or []
            text = "".join(b.get("text", "") for b in blocks if b.get("type") == "text")
            return {"ok": True, "text": text}

        if kind == "gemini":
            root = base.split("/v1beta")[0] if "/openai" in base else base
            url = f"{root}/v1beta/models/{model}:generateContent"
            _, data, _ = _call("POST", url, headers={"Content-Type": "application/json",
                                                       "x-goog-api-key": api_key, **hdrs},
                               secrets=secrets, body={
                                   "systemInstruction": {"parts": [{"text": system}]},
                                   "contents": [{"parts": [{"text": user}]}],
                                   "generationConfig": {"maxOutputTokens": max_tokens}})
            cands = data.get("candidates") or []
            if not cands:
                return {"ok": False, "error": f"Gemini responded without candidates: {str(data)[:200]}"}
            parts = (cands[0].get("content") or {}).get("parts") or []
            text = "".join(p.get("text", "") for p in parts)
            return {"ok": True, "text": text}

        if kind == "azure-openai":
            v = ver or "2024-12-01-preview"
            url = (f"{base}?api-version={v}" if "/deployments/" in base
                   else f"{base}/openai/deployments/{model}/chat/completions?api-version={v}")
            _, data, _ = _call("POST", url, headers={"api-key": api_key, "Content-Type": "application/json", **hdrs},
                               secrets=secrets, body={
                                   "messages": [{"role": "system", "content": system},
                                                {"role": "user", "content": user}],
                                   "max_tokens": max_tokens})
            text = ((data.get("choices") or [{}])[0].get("message") or {}).get("content", "")
            return {"ok": True, "text": text}

        # OpenAI-compatible family
        if not base:
            return {"ok": False, "error": "Set an Endpoint URL first. A custom provider has no default to guess."}
        _, data, _ = _call("POST", f"{base}/chat/completions",
                          headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}", **hdrs},
                          secrets=secrets, body={
                              "model": model,
                              "messages": [{"role": "system", "content": system},
                                           {"role": "user", "content": user}],
                              "max_tokens": max_tokens})
        text = ((data.get("choices") or [{}])[0].get("message") or {}).get("content", "")
        return {"ok": True, "text": text}
    except _Fail as e:
        return {"ok": False, "error": str(e)}
    except Exception as e:                      # never let a provider quirk become a 500
        return {"ok": False, "error": _redact(str(e), secrets)[:300]}


def _dedup(out: list) -> list:
    seen: dict = {}
    order: list = []
    for m in out:
        mid = m.get("id", "")
        if mid not in seen:
            seen[mid] = dict(m)
            order.append(mid)
        else:
            for k, v in m.items():
                if v not in (None, "", []) and not seen[mid].get(k):
                    seen[mid][k] = v
    return [seen[m] for m in order]


def discover_models(cfg: dict) -> dict:
    """Ask the provider for its own model list (no chat call, no tokens spent).
    -> {ok, models: [{id, label, context_window, free, vision, extra}]}. Never raises."""
    provider = str(cfg.get("provider") or "")
    try:
        provider_kind(provider)
    except ValueError as e:
        return {"ok": False, "error": str(e)}
    api_key = cfg.get("api_key") or ""
    if not api_key:
        return {"ok": False, "error": "Add your API key first. Search queries the provider's own model list."}
    hdrs, herr = clean_headers(cfg.get("extra_headers"))
    if herr:
        return {"ok": False, "error": herr}
    base = effective_base_url(provider, cfg.get("base_url") or "")
    secrets = [api_key, *hdrs.values()]
    kind = PROVIDERS[provider]["kind"]
    try:
        if kind == "azure-openai":
            return {"ok": False, "error": (
                "Azure OpenAI / AI Foundry deployments aren't discoverable through the inference API. "
                "Enter your deployment name directly (Azure Portal, your resource, Deployments).")}

        if kind == "gemini":
            root = base.split("/v1beta")[0] if "/openai" in base else base
            _, data, _ = _call("GET", f"{root}/v1beta/models", headers={"x-goog-api-key": api_key, **hdrs}, secrets=secrets)
            out = []
            for m in data.get("models", []):
                name = (m.get("name") or "").split("/")[-1]
                out.append({"id": name, "label": m.get("displayName") or name,
                            "context_window": m.get("inputTokenLimit"), "free": None, "vision": None,
                            "extra": f"out {m.get('outputTokenLimit')} tok" if m.get("outputTokenLimit") else ""})
            return {"ok": True, "models": _dedup(out)}

        if kind == "anthropic":
            root = base if (base and "anthropic.com" not in base) else "https://api.anthropic.com"
            if "anthropic.com" not in root and not re.match(r"^https?://[^/]+/?$", root):
                return {"ok": False, "error": (
                    "This endpoint already points at a specific deployment, not an API root, so there's no "
                    "model catalog to list here. Enter the Model ID manually instead.")}
            h = {"anthropic-version": "2023-06-01"}
            if "anthropic.com" in root:
                h["x-api-key"] = api_key
            else:
                h["Authorization"] = f"Bearer {api_key}"
            h.update(hdrs)
            _, data, _ = _call("GET", f"{root.rstrip('/')}/v1/models", headers=h, secrets=secrets)
            out = [{"id": m.get("id", ""), "label": m.get("display_name") or m.get("id", ""),
                    "context_window": None, "free": None, "vision": None, "extra": ""}
                   for m in data.get("data", [])]
            return {"ok": True, "models": _dedup(out)}

        # OpenAI-compatible family (OpenRouter also reports pricing and input modalities)
        if not base:
            return {"ok": False, "error": "Set an Endpoint URL first. A custom provider has no default to guess."}
        _, data, _ = _call("GET", f"{base}/models", headers={"Authorization": f"Bearer {api_key}", **hdrs}, secrets=secrets)
        out = []
        for m in data.get("data", []):
            pricing = m.get("pricing") or {}
            is_free, bits = None, []
            if pricing:
                try:
                    is_free = float(pricing.get("prompt", 1) or 0) == 0 and float(pricing.get("completion", 1) or 0) == 0
                except (TypeError, ValueError):
                    is_free = None
                if pricing.get("prompt") is not None:
                    bits.append(f"in ${pricing.get('prompt')}/tok")
                if pricing.get("completion") is not None:
                    bits.append(f"out ${pricing.get('completion')}/tok")
            top = m.get("top_provider")
            ctx = m.get("context_length") or (top.get("context_length") if isinstance(top, dict) else None)
            arch = m.get("architecture") or {}
            mods = arch.get("input_modalities")
            if isinstance(mods, list):
                vision = any("image" in str(x).lower() for x in mods)
            else:
                ms = arch.get("modality")
                vision = ("image" in ms.lower()) if isinstance(ms, str) else None
            out.append({"id": m.get("id", ""), "label": m.get("name") or m.get("id", ""),
                        "context_window": ctx, "free": is_free, "vision": vision,
                        "extra": " · ".join(bits)})
        if provider == "bedrock-key":
            # Claude is listed but can't be called on this endpoint; sizes aren't reported.
            out = [o for o in out if not str(o["id"]).startswith("anthropic.")]
            for o in out:
                if not o.get("context_window"):
                    o["context_window"] = _BEDROCK_QWEN_CTX.get(o["id"])
                if o["id"] in _BEDROCK_RECOMMENDED:
                    o["extra"] = "Recommended for coding · prompt caching"
            out.sort(key=lambda o: (_BEDROCK_RECOMMENDED.index(o["id"]) if o["id"] in _BEDROCK_RECOMMENDED else 99))
        return {"ok": True, "models": _dedup(out)}
    except _Fail as e:
        return {"ok": False, "error": str(e)}
    except Exception as e:
        return {"ok": False, "error": _redact(str(e), secrets)[:300]}


# ── Public ids for a tenant's models ──────────────────────────────────────────
def slug(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", str(text or "").lower()).strip("-")
    return s[:60] or "model"


def new_model_key(prefix: str, label_or_model: str, taken: set) -> str:
    """A public model id like 'acme/gpt-4o', unique across ALL tenants (the id is the table's
    primary key and is what clients send as `model`)."""
    base = f"{slug(prefix)}/{slug(label_or_model)}"
    cand, n = base, 2
    while cand in taken:
        cand = f"{base}-{n}"
        n += 1
    return cand

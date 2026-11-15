"""Automatic MCP sign-in: find an MCP server's own OAuth authorization
server and register Kryex with it, so connecting needs no app to create and
no client ID to paste -- the MCP authorization spec's own flow:

  1. discover(endpoint)
     An unauthenticated `initialize` gets HTTP 401. Its WWW-Authenticate
     header may point at the server's Protected Resource Metadata
     (RFC 9728, MCP 2025-06-18); otherwise the well-known PRM URLs are
     tried. PRM names the authorization server(s). Servers that predate
     PRM (MCP 2025-03-26 -- Atlassian's remote MCP is one) host the
     authorization server at the MCP server's own origin. The
     authorization server's metadata (RFC 8414 / OpenID discovery) gives
     the authorize, token, registration and revocation endpoints.
  2. ensure_client(con, config)
     Dynamic Client Registration (RFC 7591) at the registration endpoint,
     ONCE per (authorization server, Kryex redirect URI) -- kept in
     kryex.oauth_dcr_clients and shared by every org and connector on that
     server, like a platform app. Secrets are sealed under the platform
     pseudo-org.
  3. cfg_from_config(config) turns the stored discovery result into the
     sign-in config oauth_broker's generic flow runs on (authorize with
     PKCE S256 + the RFC 8707 resource indicator when the server published
     one; token exchange; refresh; revocation).

Why this matters: an MCP server with its own authorization server (Atlassian,
Linear, Sentry, Notion, Asana, ...) only accepts tokens IT issued. A token
from the vendor's classic developer-console app lists tools but fails on
every real call.

Every URL fetched here comes from an admin or from a remote server's
metadata, so each one passes mcp_client.check_endpoint (https only, no
private/internal addresses) and redirects are never followed. Nothing here
raises; callers get {"ok": False, "code", "error"}.
"""
from __future__ import annotations

import json
import time
from urllib.parse import urlparse

import requests

from . import crypto_vault, mcp_client, oauth_broker

_TIMEOUT = 10
_MAX_BYTES = 256 * 1024
_CLIENT_NAME = "Kryex Code"
_CLIENT_URI = "https://kryexlabs.com"


def _err(code: str, error: str) -> dict:
    return {"ok": False, "code": code, "error": error}


def _safe(url: str) -> str | None:
    """None when the URL may be fetched, else why not."""
    if not url or not isinstance(url, str):
        return "missing URL"
    bad = mcp_client.check_endpoint(url, False)
    return bad["error"] if bad else None


def _get_json(url: str) -> dict | None:
    if _safe(url):
        return None
    try:
        r = requests.get(url, headers={"Accept": "application/json"}, timeout=_TIMEOUT, allow_redirects=False)
    except requests.RequestException:
        return None
    if r.status_code != 200 or len(r.content) > _MAX_BYTES:
        return None
    try:
        j = r.json()
    except ValueError:
        return None
    return j if isinstance(j, dict) else None


def _parse_www_authenticate(header: str) -> dict:
    """Bearer realm="x", resource_metadata="https://...", scope="a b" -> dict."""
    out = {}
    if not header:
        return out
    import re
    for k, v1, v2 in re.findall(r'([A-Za-z_][A-Za-z0-9_-]*)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^\s,]+))', header):
        out[k.lower()] = v1 if v1 or not v2 else v2
    return out


def _probe(endpoint: str) -> tuple[int | None, str]:
    """Unauthenticated initialize -> (HTTP status, WWW-Authenticate)."""
    body = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "kryex-cloud", "version": "1.0"}}}
    try:
        r = requests.post(endpoint, json=body, timeout=_TIMEOUT, allow_redirects=False,
                          headers={"Accept": "application/json, text/event-stream", "Content-Type": "application/json"})
    except requests.RequestException:
        return None, ""
    return r.status_code, r.headers.get("WWW-Authenticate", "")


def _origin(u: str) -> str:
    p = urlparse(u)
    return f"{p.scheme}://{p.netloc}"


def _as_metadata(issuer: str) -> dict | None:
    """RFC 8414 + OpenID discovery, path-aware, in the order the MCP spec gives."""
    p = urlparse(issuer)
    origin, path = _origin(issuer), p.path.rstrip("/")
    urls = ([f"{origin}/.well-known/oauth-authorization-server{path}",
             f"{origin}/.well-known/openid-configuration{path}",
             f"{issuer.rstrip('/')}/.well-known/openid-configuration"] if path else
            [f"{origin}/.well-known/oauth-authorization-server",
             f"{origin}/.well-known/openid-configuration"])
    for u in urls:
        j = _get_json(u)
        if j and j.get("authorization_endpoint") and j.get("token_endpoint"):
            return j
    return None


def discover(endpoint: str) -> dict:
    """{"ok": True, "config": {...}} or {"ok": False, "code", "error"}.
    codes: blocked | unreachable | no_auth | not_found | unsupported"""
    endpoint = (endpoint or "").strip()
    bad = _safe(endpoint)
    if bad:
        return _err("blocked", f"Kryex can't reach that address: {bad}")
    status, www = _probe(endpoint)
    if status is None:
        return _err("unreachable", "Couldn't reach the MCP server — check the URL.")
    if status < 400:
        return _err("no_auth", "This MCP server answered without asking anyone to sign in — it doesn't need a sign-in.")
    params = _parse_www_authenticate(www)

    prm = None
    p = urlparse(endpoint)
    path = p.path.rstrip("/")
    candidates = []
    if params.get("resource_metadata"):
        candidates.append(params["resource_metadata"])
    if path:
        candidates.append(f"{_origin(endpoint)}/.well-known/oauth-protected-resource{path}")
    candidates.append(f"{_origin(endpoint)}/.well-known/oauth-protected-resource")
    for u in candidates:
        j = _get_json(u)
        if j and isinstance(j.get("authorization_servers"), list) and j["authorization_servers"]:
            prm = j
            break

    issuer = str(prm["authorization_servers"][0]) if prm else _origin(endpoint)
    if _safe(issuer):
        return _err("blocked", f"The server's sign-in address isn't allowed: {_safe(issuer)}")
    meta = _as_metadata(issuer)
    if not meta:
        return _err("not_found", "This MCP server doesn't publish its sign-in settings. Use a built-in provider or "
                                 "Custom OAuth with the provider's authorize and token URLs.")
    # RFC 8414 §3.3: the issuer a metadata document names must be the one it was fetched for. A server naming another
    # issuer (one Kryex already registered with) with its own token endpoint would otherwise be handed that issuer's
    # stored client and secret at the token exchange (2026-11-15 audit).
    if meta.get("issuer") and str(meta["issuer"]).rstrip("/") != issuer.rstrip("/"):
        return _err("unsupported", "This server's sign-in settings name a different sign-in server "
                                   f"({str(meta['issuer'])[:120]}) than the one they were published for "
                                   f"({issuer[:120]}), so Kryex won't use them.")
    methods = meta.get("code_challenge_methods_supported")
    if isinstance(methods, list) and methods and "S256" not in methods:
        return _err("unsupported", "This server's sign-in doesn't support PKCE (S256), which Kryex requires.")
    for k in ("authorization_endpoint", "token_endpoint"):
        if _safe(meta[k]):
            return _err("blocked", f"The server's {k.replace('_', ' ')} isn't allowed: {_safe(meta[k])}")
    scopes_supported = (prm or {}).get("scopes_supported") or meta.get("scopes_supported") or []
    config = {
        "issuer": issuer.rstrip("/") if meta.get("issuer") else issuer,   # the issuer that was asked, never a claimed one
        "authorization_endpoint": meta["authorization_endpoint"],
        "token_endpoint": meta["token_endpoint"],
        "registration_endpoint": meta.get("registration_endpoint") or "",
        "revocation_endpoint": meta.get("revocation_endpoint") or "",
        "token_endpoint_auth_methods_supported": meta.get("token_endpoint_auth_methods_supported") or [],
        "scopes_supported": [str(s) for s in scopes_supported][:200] if isinstance(scopes_supported, list) else [],
        # Only servers that publish PRM get a resource indicator; older ones
        # (Atlassian) never asked for one.
        "resource": str(prm.get("resource") or endpoint) if prm else "",
        "default_scopes": params.get("scope", ""),
        "metadata_style": "protected-resource" if prm else "server-origin",
        "discovered_at": int(time.time()),
    }
    return {"ok": True, "config": config}


def cfg_from_config(config: dict) -> dict:
    """oauth_broker sign-in config for a stored discovery result."""
    config = config or {}
    return {"kind": "mcp", "callback": "mcp", "issuer": config.get("issuer") or "",
            "authorize_url": config.get("authorization_endpoint") or "",
            "token_url": config.get("token_endpoint") or "",
            "revocation_url": config.get("revocation_endpoint") or "",
            "token_auth_style": "body", "default_scopes": config.get("default_scopes") or "",
            "extra_authorize_params": {}, "resource": config.get("resource") or None}


_STYLE = {"client_secret_post": "body", "client_secret_basic": "basic", "none": "none"}


def get_client(con, issuer: str) -> dict | None:
    """Kryex's stored registration with this authorization server."""
    if not issuer:
        return None
    row = con.run("""select id, client_id, client_secret_enc, token_auth_method from kryex.oauth_dcr_clients
                      where issuer = :i and redirect_uri = :r""",
                  i=issuer, r=oauth_broker.redirect_uri_for("mcp"))
    if not row:
        return None
    rid, client_id, enc, method = row[0]
    secret = ""
    if enc:
        try:
            secret = crypto_vault.decrypt_secret(con, oauth_broker.PLATFORM_ORG_ID, enc).get("value", "")
        except crypto_vault.VaultError:
            return None
    style = _STYLE.get(method, "body")
    if not secret:
        style = "none"
    return {"id": str(rid), "client_id": client_id, "client_secret": secret, "token_auth_style": style,
            "token_auth_method": method}


def forget_client(con, issuer: str) -> None:
    if issuer:
        con.run("delete from kryex.oauth_dcr_clients where issuer = :i and redirect_uri = :r",
                i=issuer, r=oauth_broker.redirect_uri_for("mcp"))


def ensure_client(con, config: dict) -> dict:
    """{"ok": True, "client": {...}, "registered": bool} or {"ok": False, "code", "error"}.
    Registers at most once per server (advisory lock across workers)."""
    issuer = (config or {}).get("issuer") or ""
    if not issuer:
        return _err("not_found", "No sign-in server has been found for this MCP server yet.")
    existing = get_client(con, issuer)
    if existing:
        return {"ok": True, "client": existing, "registered": False}
    reg_url = config.get("registration_endpoint") or ""
    if not reg_url:
        return _err("no_registration", "This server doesn't let apps register themselves. Register an app with it "
                                       "and enter that app's client ID and secret.")
    bad = _safe(reg_url)
    if bad:
        return _err("blocked", f"The server's registration address isn't allowed: {bad}")
    with oauth_broker.refresh_lock(con, f"dcr:{issuer}"):
        existing = get_client(con, issuer)
        if existing:
            return {"ok": True, "client": existing, "registered": False}
        # RFC 7591's default is client_secret_basic; prefer a confidential
        # client (Kryex keeps the secret server-side), public only if that's
        # all the server offers.
        offered = config.get("token_endpoint_auth_methods_supported") or ["client_secret_basic"]
        method = next((m for m in ("client_secret_post", "client_secret_basic", "none") if m in offered), offered[0])
        redirect = oauth_broker.redirect_uri_for("mcp")
        body = {"client_name": _CLIENT_NAME, "client_uri": _CLIENT_URI, "redirect_uris": [redirect],
                "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"],
                "token_endpoint_auth_method": method}
        try:
            r = requests.post(reg_url, json=body, timeout=15, allow_redirects=False,
                              headers={"Accept": "application/json", "Content-Type": "application/json"})
        except requests.RequestException as e:
            return _err("unreachable", f"Couldn't register Kryex with the server: {e}")
        try:
            j = r.json()
        except ValueError:
            j = {}
        if r.status_code >= 400 or not isinstance(j, dict) or not j.get("client_id"):
            why = (j.get("error_description") or j.get("error")) if isinstance(j, dict) else ""
            return _err("registration_failed", f"The server refused Kryex's registration (HTTP {r.status_code}"
                                               f"{': ' + str(why) if why else ''}).")
        secret = j.get("client_secret") or ""
        method = j.get("token_endpoint_auth_method") or method
        if not secret:
            method = "none"
        enc, wrap = (None, None)
        if secret:
            enc, wrap = crypto_vault.encrypt_secret(con, oauth_broker.PLATFORM_ORG_ID, {"value": secret})
        keep = {k: v for k, v in j.items() if k not in ("client_secret", "registration_access_token")}
        con.run("""insert into kryex.oauth_dcr_clients
                       (issuer, redirect_uri, client_id, client_secret_enc, client_secret_wrap_key_id, token_auth_method, metadata)
                   values (:i, :r, :c, :b, :w, :m, cast(:j as jsonb))
                   on conflict (issuer, redirect_uri) do nothing""",
                i=issuer, r=redirect, c=str(j["client_id"]), b=enc, w=wrap, m=method, j=json.dumps(keep, default=str))
    client = get_client(con, issuer)
    if not client:
        return _err("registration_failed", "Kryex registered with the server but couldn't store the registration.")
    return {"ok": True, "client": client, "registered": True}


def summary(config: dict, client: dict | None = None) -> dict:
    """What the admin console shows about a discovered sign-in."""
    config = config or {}
    return {"issuer": config.get("issuer") or "",
            "authorization_endpoint": config.get("authorization_endpoint") or "",
            "self_registration": bool(config.get("registration_endpoint")),
            "registered": bool(client), "client_id": (client or {}).get("client_id") or "",
            "metadata_style": config.get("metadata_style") or "",
            "scopes_supported": (config.get("scopes_supported") or [])[:50]}

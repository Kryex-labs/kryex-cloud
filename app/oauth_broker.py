"""OAuth for generic MCP connection credentials (Model A: an admin
authorizes once with their own identity at the provider; Kryex's EXISTING
per-tool grant/tier system then decides which of their team can use which
tools on top of that single token -- same reuse-what-exists principle every
other milestone of this feature was built on).

NOT the same thing as auth_pages.py's OAuth, which signs a person INTO
Kryex itself -- different purpose, different provider app registrations,
different redirect URI, a fully separate code path. A classic GitHub OAuth
App (and most providers' apps) only supports ONE registered callback URL,
so the two purposes genuinely cannot share one app registration even for
the same provider -- this is why a brand-new app registration is needed
for this feature specifically, not a reuse of whatever already backs
"Sign in with GitHub" to Kryex.

Flow (admin-initiated, authorization code + PKCE, confidential client):
  1. POST /admin/mcp-connections/{id}/oauth/start {provider, client_mode, ...}
     -> generates state + PKCE verifier/challenge, stores a row in
        kryex.mcp_oauth_states, returns {authorize_url}
  2. Admin's browser opens authorize_url -> logs into the provider ->
     approves -> provider redirects to
     GET /connectors/{provider}/callback?code=&state=
  3. That handler exchanges the code for tokens SERVER-SIDE ONLY (the
     client_secret -- Kryex's own or the admin's own -- never reaches the
     browser), encrypts and stores {access_token, refresh_token, token_type,
     expires_at} in kryex.connection_oauth, marks status='active', renders
     a small static success/failure page.
  4. The admin's original tab polls GET /admin/mcp-connections/{id}/oauth/status
     until it observes 'active'.

Token refresh is lazy, not a background job: ensure_fresh_token() is called
right before every real outbound call (from policy.build_mcp_headers) and
only actually refreshes if the stored access token is within
_REFRESH_SKEW_S of expiring. A provider whose tokens never expire (GitHub's
classic OAuth Apps issue no refresh_token at all) just never refreshes --
expires_at stays None forever, the same "nothing to do" shape a static
header credential already has today.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import secrets
import time

import html as _html

import requests
from fastapi import APIRouter, Query, Request
from fastapi.responses import HTMLResponse

from . import crypto_vault
from .main import db

router = APIRouter()

# ── Provider registry ────────────────────────────────────────────────────
# Hardcoded, trusted endpoints only -- never an admin-supplied URL, so
# there's no SSRF surface to guard here (unlike mcp_client.py's endpoint,
# which IS admin-supplied and DOES go through check_endpoint). Add a new
# provider by adding an entry here; its "own_client" path works immediately
# for any admin with their own app registered with that provider. The
# "kryex_identity" (one-click) path additionally needs
# KRYEX_MCP_OAUTH_<PROVIDER>_CLIENT_ID/_CLIENT_SECRET set in the
# environment -- a real app registered with that provider by the Kryex
# team; this codebase cannot do that step on its own (see
# _kryex_identity_creds's own note).
OAUTH_PROVIDERS = {
    "github": {
        "label": "GitHub",
        "authorize_url": "https://github.com/login/oauth/authorize",
        "token_url": "https://github.com/login/oauth/access_token",
        "default_scopes": "repo read:org",
        "token_auth_style": "body",       # client_id/secret as POST body params
        "extra_authorize_params": {},
    },
    "atlassian": {
        "label": "Atlassian (Jira / Confluence)",
        "authorize_url": "https://auth.atlassian.com/authorize",
        "token_url": "https://auth.atlassian.com/oauth/token",
        # Atlassian's MCP lists Jira AND Confluence tools regardless of
        # scope; each call is then checked against the token. Request every
        # scope enabled on Kryex's Atlassian app (Jira, Confluence, identity)
        # so all listed tools work. Any scope added here must also be enabled
        # in the developer console, or sign-in fails with "invalid scope".
        "default_scopes": (
            "read:jira-work write:jira-work read:jira-user manage:jira-project "
            "manage:jira-webhook manage:jira-data-provider "
            "read:confluence-content.all read:confluence-content.summary "
            "write:confluence-content read:confluence-space.summary "
            "write:confluence-file read:confluence-props write:confluence-props "
            "search:confluence read:confluence-content.permission "
            "read:confluence-user read:confluence-groups "
            "readonly:content.attachment:confluence "
            "read:me read:account offline_access"
        ),
        "token_auth_style": "body",
        # audience + prompt=consent are Atlassian-specific requirements for
        # getting a usable access token + a refresh_token back at all.
        "extra_authorize_params": {"audience": "api.atlassian.com", "prompt": "consent"},
    },
    "google": {
        "label": "Google",
        "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth",
        "token_url": "https://oauth2.googleapis.com/token",
        "default_scopes": "openid email profile",
        "token_auth_style": "body",
        # access_type=offline + prompt=consent: without both, Google only
        # ever hands back a refresh_token on the FIRST-EVER consent, never
        # again -- these force a real one every time this flow runs.
        # select_account: several Google accounts in the browser -> the
        # person picks which one this connector uses.
        "extra_authorize_params": {"access_type": "offline", "prompt": "select_account consent"},
    },
    "slack": {
        "label": "Slack",
        "authorize_url": "https://slack.com/oauth/v2/authorize",
        "token_url": "https://slack.com/api/oauth.v2.access",
        "default_scopes": "channels:read chat:write",
        "token_auth_style": "body",
        "extra_authorize_params": {},
    },
    "notion": {
        "label": "Notion",
        "authorize_url": "https://api.notion.com/v1/oauth/authorize",
        "token_url": "https://api.notion.com/v1/oauth/token",
        "default_scopes": "",   # Notion's integration capabilities are configured in its own dashboard, not via scope
        "token_auth_style": "basic",   # client_id:client_secret as HTTP Basic auth, not body params
        "extra_authorize_params": {"owner": "user"},
    },
    "figma": {
        "label": "Figma",
        "authorize_url": "https://www.figma.com/oauth",
        "token_url": "https://www.figma.com/api/oauth/token",
        "default_scopes": "file_read",
        "token_auth_style": "body",
        "extra_authorize_params": {},
    },
}

_REFRESH_SKEW_S = 120   # refresh an access token this many seconds before it actually expires


# Reserved pseudo-org used ONLY as crypto_vault's encryption scope for
# Kryex's own platform-wide OAuth app secrets (migration 030) -- never a
# real tenant, never deleted. See that migration's own comment for why a
# real kryex.orgs(id) row is needed here at all.
PLATFORM_ORG_ID = "00000000-0000-0000-0000-00000000ffff"


def list_providers(con) -> list[dict]:
    return [
        {"id": key, "label": p["label"], "default_scopes": p["default_scopes"],
         "kryex_identity_available": bool(_kryex_identity_creds(con, key)),
         # What a customer must paste into their OWN OAuth app's
         # "callback / redirect URL" field for "Use your own OAuth client"
         # to work -- the admin console shows it next to the client ID.
         "callback_url": redirect_uri_for(key), "kind": "provider"}
        for key, p in OAUTH_PROVIDERS.items()
    ] + [
        # Not real providers -- the two sign-in kinds that need no entry in
        # the registry above (mcp_oauth.py discovers; custom is typed in).
        {"id": "mcp", "label": "Automatic — the server's own sign-in", "default_scopes": "",
         "kryex_identity_available": True, "callback_url": redirect_uri_for("mcp"), "kind": "mcp"},
        {"id": "custom", "label": "Custom OAuth provider", "default_scopes": "",
         "kryex_identity_available": False, "callback_url": redirect_uri_for("custom"), "kind": "custom"},
    ]


# Providers whose Kryex app for connectors is the same app Kryex sign-in already uses (one registration, one secret,
# kept in Secret Manager): Google's OAuth client in the "Kryex" Cloud project serves "Continue with Google" and the
# Gmail / Drive / Calendar / Contacts connectors alike (its two redirect URIs are both registered there).
_SIGNIN_APP_ENV = {"google": ("GOOGLE_OAUTH_CLIENT_ID", "GOOGLE_OAUTH_CLIENT_SECRET")}


def signin_app_creds(provider: str) -> tuple[str, str] | None:
    names = _SIGNIN_APP_ENV.get(provider)
    if not names:
        return None
    cid, secret = os.environ.get(names[0], ""), os.environ.get(names[1], "")
    return (cid, secret) if cid and secret else None


def platform_app_providers(con) -> set:
    """Providers Kryex has its own app for: registered on the OAuth Apps page, or the sign-in app (Google)."""
    have = {r[0] for r in con.run("select provider from kryex.oauth_platform_apps")}
    return have | {p for p in _SIGNIN_APP_ENV if signin_app_creds(p)}


def _kryex_identity_creds(con, provider: str) -> tuple[str, str] | None:
    """Kryex's OWN app registration for this provider -- real credentials a
    PLATFORM admin registers directly with the provider's developer
    console and stores here (migration 030: kryex.oauth_platform_apps,
    client_secret encrypted), not an environment variable. At the scale
    this feature targets -- potentially hundreds of connectors -- editing
    Railway env vars and redeploying per provider does not scale; this
    table needs zero redeploy to add, rotate, or remove one. This function
    can never conjure working credentials out of nothing; it is purely a
    lookup, and returns None (meaning: fall back to 'own_client' only)
    until a platform admin has actually registered one for this provider."""
    row = con.run(
        "select client_id, client_secret_enc from kryex.oauth_platform_apps where provider = :p",
        p=provider)
    if not row:
        return signin_app_creds(provider)
    client_id, enc_blob = row[0]
    try:
        secret = crypto_vault.decrypt_secret(con, PLATFORM_ORG_ID, enc_blob)
    except crypto_vault.VaultError:
        return None
    value = secret.get("value", "")
    if not value:
        return None
    return client_id, value


def redirect_base_url() -> str:
    # Same branded custom domain + same env var auth_pages.py's OWN OAuth
    # redirects already use (OAUTH_REDIRECT_BASE_URL, default
    # auth.kryexlabs.com) -- for the identical reason documented there: the
    # provider's consent screen always shows the real redirect_uri's
    # domain, and the raw Railway URL reads as untrustworthy next to it.
    # This also happens to be the exact URL already registered as a real
    # GitHub OAuth App's callback (see redirect_uri_for's path below) --
    # matching it here means nothing needs re-registering at GitHub.
    return os.environ.get("OAUTH_REDIRECT_BASE_URL", "https://auth.kryexlabs.com").rstrip("/")


def redirect_uri_for(provider: str) -> str:
    return f"{redirect_base_url()}/connectors/{provider}/callback"


# ── PKCE ──────────────────────────────────────────────────────────────────
def _new_pkce_pair() -> tuple[str, str]:
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(40)).decode().rstrip("=")
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    return verifier, challenge


# ── State (durable -- survives a mid-flow redeploy, same reasoning as
# auth_pages.py's pending_auth_sessions table, a real production fix for a
# real bug there, not a hypothetical) ────────────────────────────────────
_STATE_TTL_S = 15 * 60


def _gc_states(con) -> None:
    con.run("delete from kryex.mcp_oauth_states where created_at < now() - interval '15 minutes'")


def create_state(con, connection_id: str, org_id: str, admin_email: str) -> tuple[str, str]:
    """Returns (state, code_challenge)."""
    _gc_states(con)
    state = secrets.token_urlsafe(32)
    verifier, challenge = _new_pkce_pair()
    con.run(
        """insert into kryex.mcp_oauth_states (state, connection_id, org_id, admin_email, code_verifier)
           values (:s, cast(:c as uuid), cast(:o as uuid), :a, :v)""",
        s=state, c=connection_id, o=org_id, a=admin_email, v=verifier)
    return state, challenge


def consume_state(con, state: str) -> dict | None:
    """Single-use: the row is deleted the moment it's read, successful or
    not -- a replayed/guessed state can never be consumed twice."""
    row = con.run(
        """delete from kryex.mcp_oauth_states
           where state = :s and created_at > now() - interval '15 minutes'
           returning connection_id, org_id, admin_email, code_verifier""",
        s=state)
    if not row:
        return None
    cid, oid, email, verifier = row[0]
    return {"connection_id": str(cid), "org_id": str(oid), "admin_email": email, "code_verifier": verifier}


# ── Sign-in configs ───────────────────────────────────────────────────────
# Every flow below runs on a config dict, so a built-in provider, an MCP
# server's own authorization server (mcp_oauth.py, discovered) and a custom
# provider typed in by an admin all share ONE implementation:
#   kind              'provider' | 'mcp' | 'custom'
#   callback          path segment of the redirect URI (provider key, 'mcp', 'custom')
#   authorize_url, token_url, revocation_url (optional)
#   token_auth_style  'body' (client_secret_post) | 'basic' | 'none' (public client)
#   default_scopes, extra_authorize_params
#   resource          RFC 8707 resource indicator (MCP servers that publish one)
# Only 'provider' URLs are hardcoded and trusted; the others come from an
# admin or from a server's metadata, so their token/revoke calls go through
# the same SSRF check as MCP calls.
CALLBACK_KINDS = ("mcp", "custom")


def provider_cfg(provider: str) -> dict:
    p = OAUTH_PROVIDERS[provider]
    return {"kind": "provider", "callback": provider, "authorize_url": p["authorize_url"],
            "token_url": p["token_url"], "revocation_url": "", "token_auth_style": p["token_auth_style"],
            "default_scopes": p["default_scopes"], "extra_authorize_params": dict(p["extra_authorize_params"]),
            "resource": None}


def custom_cfg(conf: dict) -> dict:
    """An admin-defined provider: {authorize_url, token_url, revocation_url?, token_auth_style?}."""
    style = conf.get("token_auth_style") or "body"
    return {"kind": "custom", "callback": "custom", "authorize_url": conf.get("authorize_url") or "",
            "token_url": conf.get("token_url") or "", "revocation_url": conf.get("revocation_url") or "",
            "token_auth_style": style if style in ("body", "basic", "none") else "body",
            "default_scopes": conf.get("default_scopes") or "", "extra_authorize_params": {}, "resource": None}


def is_callback_key(key: str) -> bool:
    return key in OAUTH_PROVIDERS or key in CALLBACK_KINDS


# ── Authorize URL ─────────────────────────────────────────────────────────
def authorize_url_cfg(cfg: dict, client_id: str, state: str, code_challenge: str, scopes: str,
                      extra: dict | None = None) -> str:
    params = {
        "client_id": client_id,
        "redirect_uri": redirect_uri_for(cfg["callback"]),
        "response_type": "code",
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    scope = scopes or cfg.get("default_scopes") or ""
    if scope:
        params["scope"] = scope
    if cfg.get("resource"):
        params["resource"] = cfg["resource"]
    params.update(cfg.get("extra_authorize_params") or {})
    params.update(extra or {})
    from urllib.parse import urlencode
    sep = "&" if "?" in cfg["authorize_url"] else "?"
    return f"{cfg['authorize_url']}{sep}{urlencode(params)}"


def build_authorize_url(provider: str, client_id: str, state: str, code_challenge: str, scopes: str,
                        extra: dict | None = None) -> str:
    """`extra` adds provider params for one flow only (personal connectors
    pass GitHub's prompt=select_account); Model A callers pass nothing."""
    return authorize_url_cfg(provider_cfg(provider), client_id, state, code_challenge, scopes, extra)


def auth_scheme(token_type: str | None) -> str:
    """The Authorization scheme to SEND. Many token endpoints answer
    token_type "bearer" (lowercase -- Cloudflare's OAuth provider, which
    Atlassian's remote MCP runs on, does), but some resource servers only
    accept the exact "Bearer " prefix and reject anything else as "Missing
    or invalid access token" (RFC 6750 says case-insensitive; they don't).
    Always send the canonical spelling."""
    t = (token_type or "").strip()
    return "Bearer" if not t or t.lower() == "bearer" else t


# ── Token exchange / refresh ───────────────────────────────────────────────
def _token_request(provider: str, client_id: str, client_secret: str, data: dict) -> dict:
    return token_request_cfg(provider_cfg(provider), client_id, client_secret, data)


def token_request_cfg(cfg: dict, client_id: str, client_secret: str, data: dict) -> dict:
    """Never raises -- returns {"ok": False, "error": ...} on any failure,
    same never-raise-across-a-governance-boundary convention mcp_client.py
    already uses. Built-in providers' token URLs are hardcoded and trusted;
    any other token URL is SSRF-checked like an MCP endpoint."""
    if cfg["kind"] != "provider":
        from . import mcp_client
        err = mcp_client.check_endpoint(cfg["token_url"], False)
        if err:
            return {"ok": False, "error": f"token endpoint refused: {err['error']}"}
    headers = {"Accept": "application/json"}
    body = dict(data)
    if cfg.get("resource"):
        body["resource"] = cfg["resource"]
    auth = None
    style = cfg.get("token_auth_style") or "body"
    if style == "basic" and client_secret:
        auth = (client_id, client_secret)
    else:
        body["client_id"] = client_id
        if client_secret and style != "none":
            body["client_secret"] = client_secret
    try:
        r = requests.post(cfg["token_url"], data=body, headers=headers, auth=auth, timeout=20,
                          allow_redirects=False)
    except requests.RequestException as e:
        return {"ok": False, "error": f"token request failed: {e}"}
    try:
        payload = r.json()
    except ValueError:
        return {"ok": False, "error": f"token endpoint returned non-JSON (HTTP {r.status_code})"}
    if not isinstance(payload, dict):
        return {"ok": False, "error": f"token endpoint returned an unexpected response (HTTP {r.status_code})"}
    if r.status_code >= 400 or payload.get("error"):
        return {"ok": False, "error": payload.get("error_description") or payload.get("error") or f"HTTP {r.status_code}",
                "error_code": str(payload.get("error") or "")}
    if not payload.get("access_token"):
        return {"ok": False, "error": "token endpoint response had no access_token"}
    expires_at = None
    if payload.get("expires_in"):
        try:
            expires_at = time.time() + float(payload["expires_in"])
        except (TypeError, ValueError):
            expires_at = None
    return {
        "ok": True,
        "access_token": payload["access_token"],
        "refresh_token": payload.get("refresh_token"),
        "token_type": auth_scheme(payload.get("token_type")),
        "expires_at": expires_at,
    }


def exchange_code_cfg(cfg: dict, client_id: str, client_secret: str, code: str, code_verifier: str | None) -> dict:
    data = {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri_for(cfg["callback"])}
    if code_verifier:
        data["code_verifier"] = code_verifier
    return token_request_cfg(cfg, client_id, client_secret, data)


def refresh_cfg(cfg: dict, client_id: str, client_secret: str, refresh_tok: str) -> dict:
    return token_request_cfg(cfg, client_id, client_secret, {"grant_type": "refresh_token", "refresh_token": refresh_tok})


def exchange_code(provider: str, client_id: str, client_secret: str, code: str, code_verifier: str) -> dict:
    return exchange_code_cfg(provider_cfg(provider), client_id, client_secret, code, code_verifier)


def refresh_token(provider: str, client_id: str, client_secret: str, refresh_tok: str) -> dict:
    return refresh_cfg(provider_cfg(provider), client_id, client_secret, refresh_tok)


def revoke_cfg(cfg: dict, client_id: str, client_secret: str, token: str) -> bool:
    """RFC 7009 revocation, best effort -- only when the server published a
    revocation endpoint (MCP / custom). GitHub has its own API (connectors.py)."""
    url = cfg.get("revocation_url") or ""
    if not url or not token:
        return False
    from . import mcp_client
    if mcp_client.check_endpoint(url, False):
        return False
    body = {"token": token}
    auth = None
    if cfg.get("token_auth_style") == "basic" and client_secret:
        auth = (client_id, client_secret)
    else:
        body["client_id"] = client_id
        if client_secret and cfg.get("token_auth_style") != "none":
            body["client_secret"] = client_secret
    try:
        r = requests.post(url, data=body, auth=auth, headers={"Accept": "application/json"}, timeout=10,
                          allow_redirects=False)
        return r.status_code in (200, 204)
    except requests.RequestException:
        return False


# ── Storage ────────────────────────────────────────────────────────────────
def _client_secret_for(con, org_id: str, row: dict) -> str:
    """row is a connection_oauth DB row shaped dict. Resolves the real
    client_secret to use for a token call: Kryex's own (DB-stored, for
    client_mode='kryex_identity') or the admin's own (decrypted, for
    'own_client')."""
    if row["client_mode"] == "kryex_identity":
        creds = _kryex_identity_creds(con, row["provider"])
        if not creds:
            raise crypto_vault.VaultError(f"Kryex has no registered app for '{row['provider']}' (platform admin needs to add one)")
        return creds[1]
    secret = crypto_vault.decrypt_secret(con, org_id, row["client_secret_enc"])
    return secret["value"]


def store_client(con, org_id: str, connection_id: str, provider: str, client_mode: str,
                  client_id: str, client_secret: str, scopes: str, oauth_config: dict | None = None) -> None:
    """Called at /oauth/start time -- persists which provider/app identity
    this connection will authorize against, BEFORE the admin leaves for the
    provider's consent screen, so the callback (a bare redirect with no
    other context) can look it back up by connection_id alone."""
    enc_blob, wrap_key_id = (None, None)
    if client_mode == "own_client" and client_secret:
        enc_blob, wrap_key_id = crypto_vault.encrypt_secret(con, org_id, {"value": client_secret})
    con.run(
        """insert into kryex.connection_oauth
               (connection_id, provider, client_mode, client_id, client_secret_enc,
                client_secret_wrap_key_id, scopes, status, oauth_config)
           values (cast(:c as uuid), :p, :m, :cid, :b, :w, :s, 'pending', cast(:oc as jsonb))
           on conflict (connection_id) do update set
               provider = excluded.provider, client_mode = excluded.client_mode,
               client_id = excluded.client_id, client_secret_enc = excluded.client_secret_enc,
               client_secret_wrap_key_id = excluded.client_secret_wrap_key_id,
               scopes = excluded.scopes, oauth_config = excluded.oauth_config,
               status = 'pending', updated_at = now()""",
        c=connection_id, p=provider, m=client_mode, cid=client_id, b=enc_blob, w=wrap_key_id, s=scopes,
        oc=json.dumps(oauth_config or {}))


def get_oauth_row(con, connection_id: str) -> dict | None:
    row = con.run(
        """select provider, client_mode, client_id, client_secret_enc, scopes,
                  token_enc, status, authorized_by, authorized_at, last_error, oauth_config
           from kryex.connection_oauth where connection_id = cast(:c as uuid)""",
        c=connection_id)
    if not row:
        return None
    r = row[0]
    conf = r[10]
    if isinstance(conf, str):
        try:
            conf = json.loads(conf)
        except ValueError:
            conf = {}
    return {"provider": r[0], "client_mode": r[1], "client_id": r[2], "client_secret_enc": r[3],
            "scopes": r[4], "token_enc": r[5], "status": r[6], "authorized_by": r[7],
            "authorized_at": r[8], "last_error": r[9], "oauth_config": conf or {}}


def resolve_row_client(con, org_id: str, row: dict) -> dict:
    """The sign-in config + client for one Model A connection_oauth row:
    {"ok": True, "cfg", "client_id", "client_secret"} or {"ok": False, "error"}.
      built-in provider  Kryex's app (kryex_identity) or the admin's own (own_client)
      'mcp'              discovered endpoints; Kryex's self-registration ('dcr')
                         or the admin's own pre-registered client
      'custom'           admin-entered endpoints + the admin's own client"""
    provider = row["provider"]
    if provider in OAUTH_PROVIDERS:
        cfg = provider_cfg(provider)
    elif provider == "mcp":
        from . import mcp_oauth
        cfg = mcp_oauth.cfg_from_config(row["oauth_config"])
    elif provider == "custom":
        cfg = custom_cfg(row["oauth_config"])
    else:
        return {"ok": False, "error": f"unknown sign-in provider '{provider}'"}
    if not cfg.get("authorize_url") or not cfg.get("token_url"):
        return {"ok": False, "error": "this connection's sign-in settings are incomplete -- set it up again"}
    mode = row["client_mode"]
    if mode == "kryex_identity":
        creds = _kryex_identity_creds(con, provider) if provider in OAUTH_PROVIDERS else None
        if not creds:
            return {"ok": False, "error": f"Kryex has no registered app for '{provider}' (platform admin needs to add one)"}
        return {"ok": True, "cfg": cfg, "client_id": creds[0], "client_secret": creds[1]}
    if mode == "dcr":
        from . import mcp_oauth
        client = mcp_oauth.get_client(con, cfg.get("issuer") or "")
        if not client:
            return {"ok": False, "error": "Kryex's registration with this server is missing -- reconnect to register again"}
        cfg["token_auth_style"] = client["token_auth_style"]
        return {"ok": True, "cfg": cfg, "client_id": client["client_id"], "client_secret": client["client_secret"]}
    try:
        secret = crypto_vault.decrypt_secret(con, org_id, row["client_secret_enc"])["value"] if row["client_secret_enc"] else ""
    except crypto_vault.VaultError as e:
        return {"ok": False, "error": str(e)}
    if not secret:
        cfg["token_auth_style"] = "none"
    return {"ok": True, "cfg": cfg, "client_id": row["client_id"] or "", "client_secret": secret}


def complete_authorization(con, org_id: str, connection_id: str, admin_email: str, token: dict) -> None:
    enc_blob, wrap_key_id = crypto_vault.encrypt_secret(con, org_id, {
        "access_token": token["access_token"], "refresh_token": token.get("refresh_token"),
        "token_type": token["token_type"], "expires_at": token.get("expires_at"),
    })
    con.run(
        """update kryex.connection_oauth
               set token_enc = :t, token_wrap_key_id = :w, status = 'active',
                   authorized_by = :by, authorized_at = now(), last_error = null, updated_at = now()
           where connection_id = cast(:c as uuid)""",
        t=enc_blob, w=wrap_key_id, by=admin_email, c=connection_id)


def mark_error(con, connection_id: str, error: str) -> None:
    con.run(
        """update kryex.connection_oauth set status = 'error', last_error = :e, updated_at = now()
           where connection_id = cast(:c as uuid)""",
        e=error[:500], c=connection_id)


@contextlib.contextmanager
def refresh_lock(con, key: str, wait_s: float = 15.0):
    """Serialize token refreshes for one stored token across every worker
    and both Railway services (a Postgres advisory lock is database-wide).
    Needed because providers like Atlassian ROTATE refresh tokens: two calls
    refreshing the same token at once means the second presents an
    already-used refresh token and the user is knocked out to "reconnect".
    Callers re-read the token after acquiring the lock -- whoever refreshed
    first already stored a fresh one. Yields whether the lock was obtained;
    on timeout the caller proceeds anyway (same behavior as before)."""
    deadline = time.time() + wait_s
    got = False
    while True:
        if con.run("select pg_try_advisory_lock(hashtext(:k))", k=key)[0][0]:
            got = True
            break
        if time.time() >= deadline:
            break
        time.sleep(0.2)
    try:
        yield got
    finally:
        if got:
            con.run("select pg_advisory_unlock(hashtext(:k))", k=key)


def ensure_fresh_token(con, org_id: str, connection_id: str) -> dict:
    """Returns {"ok": True, "access_token": ..., "token_type": ...} ready to
    build an Authorization header from, refreshing first if the stored
    token is near/past expiry and a refresh_token exists. Never raises --
    {"ok": False, "error": ...} on any failure, and marks the connection
    'reauth_required' when refresh itself fails (e.g. the admin's access at
    the provider was revoked) so the admin UI can surface a clear
    re-authorize prompt instead of a silent, confusing tool-call failure."""
    oauth_row = get_oauth_row(con, connection_id)
    if not oauth_row or not oauth_row["token_enc"]:
        return {"ok": False, "error": "connection has no OAuth token yet -- complete sign-in first"}
    if oauth_row["status"] == "reauth_required":
        return {"ok": False, "error": "OAuth access was revoked or expired -- an admin needs to reconnect this connection"}
    token = crypto_vault.decrypt_secret(con, org_id, oauth_row["token_enc"])
    expires_at = token.get("expires_at")
    if expires_at is None or expires_at > time.time() + _REFRESH_SKEW_S:
        return {"ok": True, "access_token": token["access_token"], "token_type": token.get("token_type") or "Bearer"}
    if not token.get("refresh_token"):
        # Expired with nothing to refresh with -- same dead end a human
        # would hit; surface it as needing a fresh sign-in, not a crash.
        mark_error(con, connection_id, "access token expired and no refresh_token was issued")
        con.run("update kryex.connection_oauth set status = 'reauth_required' where connection_id = cast(:c as uuid)", c=connection_id)
        return {"ok": False, "error": "OAuth token expired and cannot be refreshed -- an admin needs to reconnect this connection"}
    with refresh_lock(con, f"conn-oauth:{connection_id}"):
        # Re-read under the lock: a concurrent call may have just refreshed.
        oauth_row = get_oauth_row(con, connection_id)
        if not oauth_row or not oauth_row["token_enc"] or oauth_row["status"] == "reauth_required":
            return {"ok": False, "error": "OAuth access was revoked or expired -- an admin needs to reconnect this connection"}
        token = crypto_vault.decrypt_secret(con, org_id, oauth_row["token_enc"])
        expires_at = token.get("expires_at")
        if expires_at is None or expires_at > time.time() + _REFRESH_SKEW_S:
            return {"ok": True, "access_token": token["access_token"], "token_type": token.get("token_type") or "Bearer"}
        client = resolve_row_client(con, org_id, oauth_row)
        if not client["ok"]:
            return {"ok": False, "error": client["error"]}
        result = refresh_cfg(client["cfg"], client["client_id"], client["client_secret"], token["refresh_token"])
        if not result["ok"]:
            mark_error(con, connection_id, result["error"])
            con.run("update kryex.connection_oauth set status = 'reauth_required' where connection_id = cast(:c as uuid)", c=connection_id)
            return {"ok": False, "error": f"token refresh failed: {result['error']}"}
        # A provider that doesn't rotate refresh_token on every refresh (most
        # don't) would otherwise lose it here -- keep the old one unless a new
        # one was actually issued.
        if not result.get("refresh_token"):
            result["refresh_token"] = token["refresh_token"]
        complete_authorization(con, org_id, connection_id, oauth_row["authorized_by"] or "system (refresh)", result)
        return {"ok": True, "access_token": result["access_token"], "token_type": result["token_type"]}


# ── Public callback (hit by the PROVIDER's redirect, never by Kryex's own
# admin console directly -- no admin_auth here, the single-use `state` IS
# the authentication) ───────────────────────────────────────────────────
# Kryex on the web: a fixed address (never one taken from the request), so the return link can't be pointed elsewhere.
WEB_APP_URL = os.environ.get("KRYEX_WEB_APP_URL", "https://app.kryexlabs.com").rstrip("/")


def _unpack(res) -> tuple:
    """connectors.handle_callback* -> (title, message, ok, status, cta, client); client '' = unknown."""
    res = tuple(res)
    return res[:5] + ((res[5] if len(res) > 5 else "") or "",)


def _result_page(title: str, message: str, ok: bool, desktop: bool = False, cta: dict | None = None,
                 client: str = "") -> str:
    # A sign-in started on Kryex web came from a browser tab that is still open and updates by itself: send the person
    # back there (close this tab when the browser allows it), never to the desktop app through kryex://.
    web = client == "web"
    if web:
        desktop = False
        message = message.replace("return to Kryex Code", "go back to your Kryex tab").replace(
            "Go back to Kryex Code", "Go back to your Kryex tab")
    color = "#34C57F" if ok else "#ff7b72"
    # On success, auto-close the popup -- the admin console's own polling
    # already detects "active" and moves on, so this tab has nothing left
    # to do but get out of the way. Only reliable now that the admin
    # console stopped passing "noopener" to window.open(): noopener makes
    # window.open() return null, so this window.close() wouldn't even be
    # reachable from the opener side, but window.close() on THIS window's
    # own script never depended on that -- a script can always close a
    # window it's running in if that window was opened by another script,
    # which this one always is. A short delay just lets the admin actually
    # read "Connected" for a moment instead of it vanishing instantly.
    close_script = (
        '<script>setTimeout(function(){ try { window.close(); } catch (e) {} }, 1200);</script>'
        if ok and not desktop else ""
    )
    # Personal connectors start from Kryex Code and open in the SYSTEM
    # browser -- a tab a script didn't open can't close itself, so instead
    # offer the kryex:// link, which Kryex Code's main process registers and
    # answers by bringing its window to the front. The app's own polling is
    # what actually flips the connector to Connected; this is convenience.
    back_link = (
        '<a class="back" href="kryex://connectors">Return to Kryex Code</a>' if desktop else ""
    )
    if web:
        back_link = (f'<a class="back" href="{_html.escape(WEB_APP_URL, quote=True)}/code">Back to Kryex</a>'
                     '<p class="hint">Your Kryex tab has already updated. This tab closes itself when your browser allows it.</p>')
        close_script = ('<script>setTimeout(function(){ try { window.close(); } catch (e) {} }, 1500);</script>'
                        if ok else "")
    # A next step (e.g. "Install on GitHub") replaces the return link and,
    # when auto, continues by itself after a moment.
    if cta and cta.get("url"):
        url = _html.escape(cta["url"], quote=True)
        back_link = f'<a class="back" href="{url}">{_html.escape(cta.get("label") or "Continue")}</a>'
        if cta.get("auto"):
            back_link += ('<p class="hint">Taking you there in a moment…</p>'
                          f'<script>setTimeout(function(){{location.href={json.dumps(cta["url"])};}}, 2500);</script>')
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>{_html.escape(title)} — Kryex</title>
<style>
body{{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Inter,Arial,sans-serif;background:#07070A;color:#F5F5F7;
display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;padding:24px}}
.card{{max-width:420px;text-align:center;background:rgba(18,18,23,0.9);border:1px solid rgba(255,255,255,0.08);border-radius:16px;padding:40px 32px}}
h1{{font-size:20px;margin:0 0 10px}}
p{{color:#9A9AA5;font-size:14px;line-height:1.6;margin:0}}
.back{{display:inline-block;margin-top:22px;padding:9px 18px;border-radius:8px;background:#F5F5F7;color:#07070A;text-decoration:none;font-weight:600;font-size:14px}}
.hint{{margin-top:12px;font-size:12.5px;color:#6E6E78}}
.dot{{width:48px;height:48px;border-radius:50%;margin:0 auto 18px;display:flex;align-items:center;justify-content:center;
background:{color}22;color:{color};font-size:24px}}
</style></head><body><div class="card"><div class="dot">{"&#10003;" if ok else "&#10005;"}</div>
<h1>{_html.escape(title)}</h1><p>{_html.escape(message)}</p>{back_link}</div>{close_script}</body></html>"""


@router.post("/connectors/{provider}/callback/confirm", response_class=HTMLResponse)
async def oauth_connection_callback_confirm(provider: str, request: Request):
    """The person confirmed "it's my Kryex account" on the page above: finish the personal connector's sign-in.
    The form is read by hand (no python-multipart on the server)."""
    from urllib.parse import parse_qs
    from starlette.concurrency import run_in_threadpool
    form = parse_qs((await request.body())[:8192].decode("utf-8", "replace"))
    code, state = (form.get("code") or [""])[0], (form.get("state") or [""])[0]
    if not is_callback_key(provider) or not state.startswith("pc_") or not code:
        return HTMLResponse(_result_page("Missing information", "This confirmation isn't valid.", False), status_code=400)
    from . import connectors as _connectors
    title, message, ok, status_code, cta, client = _unpack(
        await run_in_threadpool(_connectors.handle_callback, provider, code, state))
    return HTMLResponse(_result_page(title, message, ok, desktop=True, cta=cta, client=client), status_code=status_code)


@router.get("/connectors/{provider}/callback", response_class=HTMLResponse)
def oauth_connection_callback(provider: str, request: Request, code: str = Query(default=""), state: str = Query(default=""),
                               error: str = Query(default=""), error_description: str = Query(default=""),
                               installation_id: str = Query(default=""), setup_action: str = Query(default="")):
    if not is_callback_key(provider):
        return HTMLResponse(_result_page("Unknown provider", f"'{provider}' isn't a provider Kryex knows about.", False), status_code=400)
    if error:
        if state.startswith("pc_"):
            # A personal sign-in: remember why, so Kryex Code shows it (and
            # the connector's own help) instead of waiting for nothing.
            from . import connectors as _connectors
            title, message, ok, status_code, cta, client = _unpack(
                _connectors.handle_callback_error(provider, state, error, error_description))
            return HTMLResponse(_result_page(title, message, ok, desktop=True, cta=cta, client=client), status_code=status_code)
        return HTMLResponse(_result_page("Connection declined", error_description or error, False))
    if not state and (installation_id or setup_action):
        # The app was installed (or its repositories changed) straight from
        # the provider's own site, not from a Kryex flow -- nothing to
        # exchange here; Kryex Code picks the install up on its next check.
        return HTMLResponse(_result_page(
            "Installed", "Kryex Code is installed on GitHub. Go back to Kryex Code — it updates by itself.",
            True, desktop=True))
    if not code or not state:
        return HTMLResponse(_result_page("Missing information", "The provider didn't send back an authorization code.", False), status_code=400)

    # Personal connectors (connectors.py, one token per USER) share this
    # callback URL so no provider app needs a second registration; their
    # states carry a "pc_" prefix and are handled there. Model A (one token
    # per connection, below) is unchanged.
    if state.startswith("pc_"):
        from . import connectors as _connectors
        # Started on another network: "Connect <X> to the Kryex account j***@...?" first (migration 077).
        page = _connectors.callback_confirm_page(provider, code, state, request)
        if page:
            return HTMLResponse(page)
        title, message, ok, status_code, cta, client = _unpack(_connectors.handle_callback(provider, code, state))
        return HTMLResponse(_result_page(title, message, ok, desktop=True, cta=cta, client=client), status_code=status_code)

    with db() as con:
        consumed = consume_state(con, state)
        if not consumed:
            return HTMLResponse(_result_page(
                "Link expired",
                "This connection link already expired or was already used. Go back to Kryex and try connecting again.",
                False), status_code=400)
        connection_id, org_id, admin_email, verifier = (
            consumed["connection_id"], consumed["org_id"], consumed["admin_email"], consumed["code_verifier"])
        oauth_row = get_oauth_row(con, connection_id)
        if not oauth_row:
            return HTMLResponse(_result_page("Connection not found", "This connection no longer exists.", False), status_code=404)

        if oauth_row["provider"] != provider:
            mark_error(con, connection_id, "sign-in came back to the wrong callback")
            return HTMLResponse(_result_page("Wrong provider", "This sign-in came back from a different provider than expected.", False), status_code=400)
        client = resolve_row_client(con, org_id, oauth_row)
        if not client["ok"]:
            mark_error(con, connection_id, client["error"])
            return HTMLResponse(_result_page("Setup error", client["error"], False), status_code=500)

        result = exchange_code_cfg(client["cfg"], client["client_id"], client["client_secret"], code, verifier)
        if not result["ok"]:
            if oauth_row["client_mode"] == "dcr" and result.get("error_code") == "invalid_client":
                # The server forgot Kryex's registration -- drop ours so the
                # next attempt registers again instead of failing forever.
                from . import mcp_oauth
                mcp_oauth.forget_client(con, client["cfg"].get("issuer") or "")
            mark_error(con, connection_id, result["error"])
            return HTMLResponse(_result_page("Couldn't finish connecting", result["error"], False), status_code=502)

        complete_authorization(con, org_id, connection_id, admin_email, result)
        from . import policy as _policy
        _policy.audit_event(con, "admin", admin_email, "mcp_connection.oauth_connected",
                            {"connection_id": connection_id, "provider": provider,
                             "client_mode": oauth_row["client_mode"]}, org_id=org_id)

    return HTMLResponse(_result_page("Connected", "You can close this tab and return to Kryex — the connection is ready.", True))

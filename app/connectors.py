"""Personal connectors ("Model B") -- a platform-defined catalog of MCP
connectors that each END USER connects with their OWN account from Kryex
Code's Settings > Connectors, so every tool call runs as that person.

Three audiences, three auth layers, one module:
  /v1/connectors/...        the desktop app, Bearer license (gateway.license_user)
  /admin/connectors/...     an org's console admins (admin_api.admin_auth) --
                            turn a connector off for the org, block tools
  /platform/connectors/...  Kryex staff (platform_api.platform_admin_auth) --
                            the catalog itself

Deliberately separate from the admin-registered MCP servers (Model A:
org_api's /admin/mcp-connections + oauth_broker's connection_oauth, where
one admin authorizes once for everyone). Nothing in that path is changed;
the two coexist. The OAuth callback URL is shared (oauth_broker routes a
"pc_"-prefixed state here) so no provider app needs re-registering.

Sign-in (catalog auth_kind, migration 034):
  provider  a built-in OAuth provider + Kryex's app for it (OAuth Apps page)
  mcp       the MCP server's own authorization server, discovered and
            self-registered by mcp_oauth.py (Atlassian, Linear, Sentry, ...)
  custom    any OAuth 2.0 provider by URL, with the platform's client
An org can plug in its own company app (org_connector_apps); its people then
sign in through it. Each token remembers which app issued it (auth_ref), so
refresh and revoke always use the same client.

Governance: the org decides WHICH connectors and tools may be used
(org_connector_policy, checked server-side on every call); the user's own
account at the provider decides what data those tools can reach. Every
call is audited. A failure to reach the provider or a missing/expired token
is reported explicitly (never silently retried unauthenticated).
"""
import hashlib
import json
import re
import secrets
import time

import requests
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from .main import db
from .gateway import license_user
from .admin_api import admin_auth, _caller_org, get_current_admin_email
from .platform_api import platform_admin_auth
from . import policy, crypto_vault, mcp_client, oauth_broker, tool_classifier, mcp_oauth, connector_health

router = APIRouter()

_STATE_PREFIX = "pc_"            # oauth_broker's shared callback dispatches on this
_STATE_TTL_MIN = 15
_REFRESH_SKEW_S = 120
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,39}$")
_OP_CLASSES = ("read", "write", "admin")
_AUTH_REJECTED = re.compile(r"HTTP 401|\bunauthori[sz]ed\b|invalid[_ ]token|bad credentials|token (?:has )?expired", re.I)

# Per-provider authorize params for the personal flow. GitHub otherwise
# skips straight through for a user who already authorized the app (no
# chance to pick a different account); select_account always shows the
# account picker.
_AUTHORIZE_EXTRA = {"github": {"prompt": "select_account"}}


def _authorize_extra(cat: dict, cfg: dict) -> dict | None:
    """Extra sign-in parameters: by provider for built-in providers, and by the sign-in page's site for the others --
    GitHub's connector signs in through its MCP server, but its sign-in page is still github.com, and without
    prompt=select_account GitHub silently reuses whichever account the browser is signed in to (so "use a different
    GitHub account" couldn't)."""
    if cat["auth_kind"] == "provider":
        return _AUTHORIZE_EXTRA.get(cat["provider"])
    from urllib.parse import urlparse
    host = (urlparse((cfg or {}).get("authorize_url") or "").hostname or "").lower()
    return _AUTHORIZE_EXTRA.get("github") if host == "github.com" else None


def _revoke_at_provider(provider: str, client_id: str, client_secret: str, access_token: str) -> bool:
    """Best effort: withdraw the user's authorization at the provider on
    Disconnect, so the next Connect shows the provider's approval screen
    again instead of silently re-using the old consent."""
    if provider == "google":
        try:
            r = requests.post("https://oauth2.googleapis.com/revoke", data={"token": access_token},
                              headers={"Content-Type": "application/x-www-form-urlencoded"}, timeout=10)
            return r.status_code in (200, 400)       # 400 = already invalid: nothing left to withdraw
        except Exception:
            return False
    if provider != "github":
        return False
    try:
        r = requests.delete(f"https://api.github.com/applications/{client_id}/grant",
                            auth=(client_id, client_secret), json={"access_token": access_token},
                            headers={"Accept": "application/vnd.github+json", "User-Agent": "Kryex"}, timeout=10)
        return r.status_code in (204, 404)
    except Exception:
        return False


# Who-am-I endpoints for the "Connected as …" label. Best effort: a provider
# missing here (or a failing lookup) just shows no label.
_ACCOUNT_LABEL = {
    "github": ("https://api.github.com/user", lambda j: j.get("login") or ""),
    "google": ("https://openidconnect.googleapis.com/v1/userinfo", lambda j: j.get("email") or ""),
}


# ── shared helpers ─────────────────────────────────────────────────────────
def _jsonv(v, default):
    if v is None:
        return default
    if isinstance(v, (list, dict)):
        return v
    try:
        return json.loads(v)
    except (TypeError, ValueError):
        return default


_CATALOG_COLS = ("id, slug, name, tagline, description, provider, endpoint, transport, scopes, "
                 "category, made_by, made_by_url, docs_url, support_url, privacy_url, status, "
                 "tools, tools_updated_at, created_by, created_at, updated_at, install_url, logo, "
                 "auth_kind, oauth_config, oauth_client_id, (oauth_client_secret_enc is not null) as oauth_secret_set, "
                 "health, user_help, admin_setup")
_CATALOG_KEYS = [k.strip().split(" as ")[-1] for k in _CATALOG_COLS.split(",")]


def _catalog_dict(r) -> dict:
    d = dict(zip(_CATALOG_KEYS, r))
    d["id"] = str(d["id"])
    d["tools"] = _jsonv(d["tools"], [])
    d["oauth_config"] = _jsonv(d.get("oauth_config"), {})
    d["health"] = _jsonv(d.get("health"), {})
    d["auth_kind"] = d.get("auth_kind") or "provider"
    for k in ("tools_updated_at", "created_at", "updated_at"):
        d[k] = d[k].isoformat() if d[k] else None
    return d


def _user_org(con, user_id: str) -> str:
    row = con.run("select org_id from kryex.profiles where user_id = cast(:u as uuid)", u=user_id)
    return str(row[0][0]) if row and row[0][0] else policy.DEFAULT_ORG


def _org_policy(con, org_id: str, connector_id: str) -> tuple[bool, list]:
    row = con.run(
        """select enabled, denied_tools from kryex.org_connector_policy
            where org_id = cast(:o as uuid) and connector_id = cast(:c as uuid)""",
        o=org_id, c=connector_id)
    if not row:
        return True, []
    return bool(row[0][0]), list(row[0][1] or [])


def _access(con, org_id: str, user_id: str, connector_id: str) -> dict:
    """What this person may do with this connector: the org-wide policy
    (org_connector_policy) combined with their own (user_connector_policy,
    set by an admin). The stricter always wins: off for the org or off for
    them = off; blocked tools = the union of both lists."""
    org_enabled, org_denied = _org_policy(con, org_id, connector_id)
    row = con.run("""select blocked, blocked_tools from kryex.user_connector_policy
                      where user_id = cast(:u as uuid) and connector_id = cast(:c as uuid)""",
                  u=user_id, c=connector_id)
    user_blocked = bool(row and row[0][0])
    user_tools = list(row[0][1] or []) if row else []
    ar = con.run("""select (select arg_rules from kryex.org_connector_policy
                             where org_id = cast(:o as uuid) and connector_id = cast(:c as uuid)),
                           (select arg_rules from kryex.user_connector_policy
                             where user_id = cast(:u as uuid) and connector_id = cast(:c as uuid))""",
                 o=org_id, u=user_id, c=connector_id)[0]
    return {"org_arg_rules": ar[0] or [], "user_arg_rules": ar[1] or [],
            "org_enabled": org_enabled, "user_blocked": user_blocked,
            "enabled": org_enabled and not user_blocked,
            "org_denied": org_denied, "user_denied": user_tools,
            "denied": sorted(set(org_denied) | set(user_tools))}


def _off_message(cat: dict, acc: dict) -> str:
    if not acc["org_enabled"]:
        return f"Your organization has turned off {cat['name']}."
    return f"An admin has turned off {cat['name']} for your account."


def revoke_connection(con, cat: dict, user_id: str, actor_kind: str, actor: str, reason: str = "") -> dict:
    """Remove one person's connection to one connector: revoke the token at the
    provider where it supports that (GitHub, Atlassian...), then delete it from
    Kryex. Used by the person (Disconnect), by an org admin (Revoke) and by
    account revoke/delete. Audited. {removed, revoked_at_provider}."""
    revoked = False
    tok = _token_row(con, user_id, cat["id"])
    auth = _auth(con, cat, tok["org_id"], ref=tok["auth_ref"]) if tok else {"ok": False}
    if tok and auth["ok"]:
        try:
            secret = crypto_vault.decrypt_secret(con, tok["org_id"], tok["token_enc"])
            if cat["auth_kind"] == "provider":
                revoked = _revoke_at_provider(cat["provider"], auth["client_id"], auth["client_secret"], secret["access_token"])
            else:
                revoked = oauth_broker.revoke_cfg(auth["cfg"], auth["client_id"], auth["client_secret"],
                                                  secret.get("refresh_token") or secret["access_token"])
        except Exception:
            pass
    rows = con.run("""delete from kryex.user_connector_tokens
                      where user_id = cast(:u as uuid) and connector_id = cast(:c as uuid) returning id""",
                   u=user_id, c=cat["id"])
    if rows:
        kind = "connector.disconnected" if actor_kind == "user" else "connector.revoked_by_admin"
        policy.audit_event(con, actor_kind, actor, kind,
                           {"connector": cat["slug"], "user_id": user_id, "revoked_at_provider": revoked,
                            "reason": reason[:200]}, org_id=_user_org(con, user_id))
    return {"removed": bool(rows), "revoked_at_provider": revoked}


def revoke_all_connections(con, user_id: str, actor_kind: str, actor: str, reason: str = "") -> int:
    """Every connector connection this person has. Returns how many were removed."""
    n = 0
    for (cid,) in con.run("select connector_id::text from kryex.user_connector_tokens where user_id = cast(:u as uuid)",
                          u=user_id):
        row = con.run(f"select {_CATALOG_COLS} from kryex.connector_catalog where id = cast(:c as uuid)", c=cid)
        if row:
            n += 1 if revoke_connection(con, _catalog_dict(row[0]), user_id, actor_kind, actor, reason)["removed"] else 0
    return n


def _published(con, slug: str) -> dict:
    row = con.run(f"select {_CATALOG_COLS} from kryex.connector_catalog where slug = :s and status = 'published'", s=slug)
    if not row:
        raise HTTPException(404, "connector not found")
    return _catalog_dict(row[0])


_TOKEN_COLS = ("id, org_id, token_enc, account_label, status, last_error, connected_at, last_used_at, "
               "install_state, install_accounts, install_checked_at, auth_ref")


def _token_dict(r) -> dict:
    return {"id": str(r[0]), "org_id": str(r[1]), "token_enc": r[2], "account_label": r[3],
            "status": r[4], "last_error": r[5],
            "connected_at": r[6].isoformat() if r[6] else None,
            "last_used_at": r[7].isoformat() if r[7] else None,
            "install_state": r[8], "install_accounts": _jsonv(r[9], []),
            "install_checked_at": r[10], "auth_ref": r[11] or "platform"}


def _token_row(con, user_id: str, connector_id: str) -> dict | None:
    row = con.run(
        f"""select {_TOKEN_COLS} from kryex.user_connector_tokens
            where user_id = cast(:u as uuid) and connector_id = cast(:c as uuid)""",
        u=user_id, c=connector_id)
    return _token_dict(row[0]) if row else None


# ── sign-in resolution ─────────────────────────────────────────────────────
def _callback_key(cat: dict) -> str:
    """Redirect URI path segment: the provider for built-in providers,
    'mcp' / 'custom' otherwise (oauth_broker routes all of them)."""
    return cat["auth_kind"] if cat["auth_kind"] in oauth_broker.CALLBACK_KINDS else cat["provider"]


def _org_app(con, org_id: str, connector_id: str, with_secret: bool = False) -> dict | None:
    row = con.run("""select client_id, client_secret_enc, scopes, install_url, updated_by, updated_at
                       from kryex.org_connector_apps where org_id = cast(:o as uuid) and connector_id = cast(:c as uuid)""",
                  o=org_id, c=connector_id)
    if not row:
        return None
    cid, enc, scopes, install_url, by, at = row[0]
    app = {"client_id": cid, "scopes": scopes or "", "install_url": install_url or "", "updated_by": by,
           "updated_at": at.isoformat() if at else None}
    if with_secret:
        try:
            app["client_secret"] = crypto_vault.decrypt_secret(con, org_id, enc).get("value", "")
        except crypto_vault.VaultError:
            return None
    return app


def _effective(cat: dict, org_app: dict | None) -> dict:
    """The catalog entry as one org sees it: with a company app, the install
    step (GitHub Apps) is the company app's own, or none."""
    if org_app is None:
        return cat
    return dict(cat, install_url=org_app.get("install_url") or "")


def _base_cfg(con, cat: dict) -> dict:
    """{"ok", "cfg"} -- the endpoints, before choosing a client."""
    kind = cat["auth_kind"]
    if kind == "mcp":
        conf = cat.get("oauth_config") or {}
        if not conf.get("authorization_endpoint"):
            # Saved while discovery couldn't run (server down, typo since
            # fixed): try again now and keep the result.
            d = mcp_oauth.discover(cat["endpoint"])
            if not d["ok"]:
                return {"ok": False, "error": d["error"]}
            conf = d["config"]
            con.run("update kryex.connector_catalog set oauth_config = cast(:j as jsonb) where id = cast(:c as uuid)",
                    j=json.dumps(conf), c=cat["id"])
            cat["oauth_config"] = conf
        return {"ok": True, "cfg": mcp_oauth.cfg_from_config(conf)}
    if kind == "custom":
        cfg = oauth_broker.custom_cfg(cat.get("oauth_config") or {})
        if not cfg["authorize_url"] or not cfg["token_url"]:
            return {"ok": False, "error": "sign-in URLs are not set"}
        return {"ok": True, "cfg": cfg}
    if cat["provider"] not in oauth_broker.OAUTH_PROVIDERS:
        return {"ok": False, "error": f"unknown provider '{cat['provider']}'"}
    return {"ok": True, "cfg": oauth_broker.provider_cfg(cat["provider"])}


def _platform_client_secret(con, cat: dict) -> str:
    row = con.run("select oauth_client_secret_enc from kryex.connector_catalog where id = cast(:c as uuid)", c=cat["id"])
    if not row or not row[0][0]:
        return ""
    try:
        return crypto_vault.decrypt_secret(con, oauth_broker.PLATFORM_ORG_ID, row[0][0]).get("value", "")
    except crypto_vault.VaultError:
        return ""


def _auth(con, cat: dict, org_id: str, ref: str | None = None) -> dict:
    """Which app signs this user in:
    {"ok": True, "cfg", "client_id", "client_secret", "ref", "scopes", "org_app"}
    or {"ok": False, "code", "error"}. ref=None picks (company app first,
    then Kryex's); ref='org'/'platform' resolves exactly the app that issued
    an existing token."""
    base = _base_cfg(con, cat)
    if not base["ok"]:
        return {"ok": False, "code": "connector_not_ready", "error": base["error"]}
    cfg = base["cfg"]
    org_app = _org_app(con, org_id, cat["id"], with_secret=True) if ref in (None, "org") else None
    if ref == "org" and not org_app:
        return {"ok": False, "code": "reauth_required", "error": "your organization's sign-in app was removed"}
    if org_app:
        if not org_app.get("client_secret") and cfg["kind"] != "mcp":
            return {"ok": False, "code": "connector_not_ready", "error": "your organization's sign-in app is incomplete"}
        if not org_app.get("client_secret"):
            cfg["token_auth_style"] = "none"
        return {"ok": True, "cfg": cfg, "client_id": org_app["client_id"], "client_secret": org_app["client_secret"],
                "ref": "org", "scopes": org_app["scopes"] or cat["scopes"], "org_app": org_app}
    if cat["auth_kind"] == "provider":
        creds = oauth_broker._kryex_identity_creds(con, cat["provider"])
        if not creds:
            return {"ok": False, "code": "connector_not_ready", "error": "Kryex's app registration for this provider is missing"}
        client_id, secret = creds
    elif cat["auth_kind"] == "custom" or cat.get("oauth_client_id"):
        client_id, secret = cat.get("oauth_client_id") or "", _platform_client_secret(con, cat)
        if not client_id:
            return {"ok": False, "code": "connector_not_ready", "error": "the sign-in client ID is not set"}
        if not secret:
            cfg["token_auth_style"] = "none"
    else:
        reg = mcp_oauth.ensure_client(con, cat["oauth_config"])
        if not reg["ok"]:
            return {"ok": False, "code": "connector_not_ready", "error": reg["error"]}
        client_id, secret = reg["client"]["client_id"], reg["client"]["client_secret"]
        cfg["token_auth_style"] = reg["client"]["token_auth_style"]
    return {"ok": True, "cfg": cfg, "client_id": client_id, "client_secret": secret, "ref": "platform",
            "scopes": cat["scopes"], "org_app": None}


def _platform_ready(cat: dict, provider_apps: set) -> bool:
    """Kryex's own side is set up (cheap -- no network)."""
    kind = cat["auth_kind"]
    if kind == "provider":
        return cat["provider"] in provider_apps
    conf = cat.get("oauth_config") or {}
    if kind == "custom":
        return bool(conf.get("authorize_url") and conf.get("token_url") and cat.get("oauth_client_id"))
    return bool(conf.get("authorization_endpoint") and (conf.get("registration_endpoint") or cat.get("oauth_client_id")))


def _connection_public(tok: dict | None, cat: dict | None = None) -> dict:
    """status: not_connected | connected | needs_install | reauth_required.
    needs_install = signed in, but the provider app isn't installed on any
    account yet, so it can't reach the user's resources (GitHub Apps)."""
    if not tok:
        return {"status": "not_connected"}
    install_required = bool(cat and cat.get("install_url"))
    status = "connected" if tok["status"] == "active" else "reauth_required"
    if status == "connected" and install_required and tok.get("install_state") == "not_installed":
        status = "needs_install"
    return {"status": status,
            "account_label": tok["account_label"], "connected_at": tok["connected_at"],
            "last_used_at": tok["last_used_at"],
            "install": {"required": install_required, "state": tok.get("install_state") or "unknown",
                        "accounts": tok.get("install_accounts") or []} if install_required else None,
            "error": tok["last_error"] if tok["status"] != "active" else None}


_INSTALL_RECHECK_S = 600
# Where each provider reports the app's installations visible to the user.
_INSTALLATIONS_URL = {"github": "https://api.github.com/user/installations?per_page=100"}


def _check_install(con, cat: dict, tok: dict, access_token: str) -> str:
    """Ask the provider where its app is installed for this user and store
    the answer on the token row. Returns the new install_state. Only GitHub
    has an install step today; a provider with no install_url is 'n/a'."""
    if not cat.get("install_url"):
        state, accounts = "n/a", []
    elif cat["provider"] in _INSTALLATIONS_URL:
        try:
            r = requests.get(_INSTALLATIONS_URL[cat["provider"]],
                             headers={"Authorization": f"Bearer {access_token}",
                                      "Accept": "application/vnd.github+json", "User-Agent": "Kryex"}, timeout=10)
        except Exception:
            return tok.get("install_state") or "unknown"     # network blip: keep what we knew
        if r.status_code != 200:
            return tok.get("install_state") or "unknown"
        accounts = []
        for inst in (r.json() or {}).get("installations") or []:
            acct = inst.get("account") or {}
            login, kind = acct.get("login") or "", acct.get("type") or "User"
            manage = (f"https://github.com/organizations/{login}/settings/installations/{inst.get('id')}"
                      if kind == "Organization" else f"https://github.com/settings/installations/{inst.get('id')}")
            accounts.append({"id": inst.get("id"), "account": login, "type": kind,
                             "repository_selection": inst.get("repository_selection") or "",
                             "manage_url": manage})
        state = "installed" if accounts else "not_installed"
    else:
        return tok.get("install_state") or "unknown"
    con.run("""update kryex.user_connector_tokens
                  set install_state = :s, install_accounts = cast(:a as jsonb), install_checked_at = now()
                where id = cast(:t as uuid)""", s=state, a=json.dumps(accounts), t=tok["id"])
    tok["install_state"], tok["install_accounts"] = state, accounts
    return state


def _request_net(request) -> str:
    """The network (/24, /64) a request came from: '' when unknown."""
    try:
        from .client_ip import client_ip as _cip
        from .free_access import network_prefix
        ip = _cip(request) if request is not None else ""
        return network_prefix(ip) if ip and ip not in ("direct", "unknown") else ""
    except Exception:
        return ""


def _install_key(cat: dict) -> str:
    """The callback path an install page returns to: the install page's site (github.com -> 'github'), '' if none."""
    from urllib.parse import urlparse
    host = (urlparse(cat.get("install_url") or "").hostname or "").lower()
    key = host[4:] if host.startswith("www.") else host
    key = key.rsplit(".", 1)[0] if "." in key else ""
    return key if key and oauth_broker.is_callback_key(key) else ""


def _client_of(user: dict) -> str:
    """'web' for a Kryex web cloud machine's licence (app/web_client.py), else 'desktop'."""
    return "web" if user.get("client") == "web" else "desktop"


def _start_net(request, user: dict) -> str:
    """The network a sign-in was started from, for the "started on a different network" check. A web machine's
    requests come from the web NAT, but the person started the sign-in in their BROWSER: use the browser's network
    (the signed presence the licence carries, web_client.py), so their own browser isn't asked "is this you?"."""
    if _client_of(user) == "web":
        try:
            from .free_access import network_prefix
            ip = user.get("web_ip") or ""
            return network_prefix(ip) if ip else ""
        except Exception:
            return ""
    return _request_net(request)


def _mask_email(email: str) -> str:
    local, _, dom = (email or "").partition("@")
    return (local[:1] + "***@" + dom) if dom else "another account"


_CONFIRM_PAGE = """<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Confirm connection - Kryex</title><style>
body{font-family:-apple-system,Segoe UI,Roboto,sans-serif;background:#0d1117;color:#e6edf3;display:flex;align-items:center;
justify-content:center;min-height:100vh;margin:0;padding:16px}.card{max-width:440px;background:#161b22;border:1px solid #30363d;
border-radius:12px;padding:28px}h1{font-size:20px;margin:0 0 12px}p{color:#9da7b3;line-height:1.5}b{color:#e6edf3}
button{border:0;border-radius:8px;padding:10px 16px;font-size:14px;cursor:pointer;margin:4px 8px 0 0}
.go{background:#2f81f7;color:#fff}.no{background:#30363d;color:#e6edf3}</style></head><body><div class="card">
<h1>Connect __NAME__ to this Kryex account?</h1>
<p>This connection was started on a different network than this browser. Continuing gives the Kryex account
<b>__WHO__</b> access to your __NAME__ account.</p>
<p>Only continue if <b>__WHO__</b> is <b>your</b> Kryex account and you just clicked Connect in Kryex Code.
If someone sent you this link, close this page.</p>
<form method="post" action="/connectors/__PROVIDER__/callback/confirm">
<input type="hidden" name="code" value="__CODE__"><input type="hidden" name="state" value="__STATE__">
<button class="go" type="submit">Yes, it's my account - connect</button>
<button class="no" type="button" onclick="window.close()">Cancel</button></form></div></body></html>"""


def callback_confirm_page(provider: str, code: str, state: str, request) -> str | None:
    """A personal connector's sign-in coming back to a browser on another network than the one that started it: the
    page to show first ("Connect <X> to the Kryex account j***@...?"), or None to go on. Nothing is consumed here."""
    net = _request_net(request)
    with db() as con:
        r = con.run("""select s.creator_net, coalesce(p.email, ''), coalesce(c.name, '') from kryex.connector_oauth_states s
                         left join kryex.profiles p on p.user_id = s.user_id
                         left join kryex.connector_catalog c on c.id = s.connector_id
                        where s.state = :s""", s=state)
    if not r or not r[0][0] or (net and net == r[0][0]):
        return None
    from html import escape as esc
    return (_CONFIRM_PAGE.replace("__NAME__", esc(r[0][2] or "this app")).replace("__WHO__", esc(_mask_email(r[0][1])))
            .replace("__PROVIDER__", esc(provider, quote=True)).replace("__CODE__", esc(code, quote=True))
            .replace("__STATE__", esc(state, quote=True)))


def _install_link(con, cat: dict, uid: str, org: str, ref: str = "platform", net: str = "",
                  client: str = "desktop") -> str:
    """The provider's install page, carrying a single-use state so the
    redirect back after installing lands on THIS user's connection. `cat`
    is the org's effective entry (a company app has its own install page)."""
    state = _STATE_PREFIX + secrets.token_urlsafe(32)
    con.run("""insert into kryex.connector_oauth_states (state, user_id, org_id, connector_id, code_verifier, purpose, auth_ref,
                                                         creator_net, client)
               values (:s, cast(:u as uuid), cast(:o as uuid), cast(:c as uuid), '', 'install', :r, :n, :cl)""",
            s=state, u=uid, o=org, c=cat["id"], r=ref, n=net, cl=client)
    sep = "&" if "?" in cat["install_url"] else "?"
    return f"{cat['install_url']}{sep}state={state}"


def _store_token(con, user_id: str, org_id: str, connector_id: str, token: dict, account_label: str | None,
                 auth_ref: str | None = None):
    blob, wrap = crypto_vault.encrypt_secret(con, org_id, {
        "access_token": token["access_token"], "refresh_token": token.get("refresh_token"),
        "token_type": token.get("token_type") or "Bearer", "expires_at": token.get("expires_at"),
        # A token the provider rejects soon after issuing it, and that never
        # worked, means a compatibility problem, not a dead sign-in
        # (connector_health): issued_at + verified (it worked at least once).
        "issued_at": time.time(), "verified": token.get("verified")})
    con.run(
        """insert into kryex.user_connector_tokens
               (user_id, org_id, connector_id, token_enc, token_wrap_key_id, account_label, status, last_error, auth_ref)
           values (cast(:u as uuid), cast(:o as uuid), cast(:c as uuid), :b, :w, coalesce(cast(:al as text), ''), 'active', null,
                   coalesce(cast(:ar as text), 'platform'))
           on conflict (user_id, connector_id) do update
              set org_id = excluded.org_id, token_enc = excluded.token_enc,
                  token_wrap_key_id = excluded.token_wrap_key_id,
                  account_label = case when cast(:al as text) is null then kryex.user_connector_tokens.account_label
                                       else excluded.account_label end,
                  auth_ref = case when cast(:ar as text) is null then kryex.user_connector_tokens.auth_ref
                                  else excluded.auth_ref end,
                  status = 'active', last_error = null, updated_at = now()""",
        u=user_id, o=org_id, c=connector_id, b=blob, w=wrap, al=account_label, ar=auth_ref)


def _mark_reauth(con, token_id: str, error: str):
    con.run("""update kryex.user_connector_tokens set status = 'reauth_required', last_error = :e, updated_at = now()
               where id = cast(:t as uuid)""", e=(error or "")[:500], t=token_id)


def _fresh_access_token(con, cat: dict, tok: dict, rejected: str | None = None) -> dict:
    """{"ok": True, "access_token", "token_type", "issued_at", "refreshed"} or
    {"ok": False, "error"[, "no_refresh"]}.
    Refreshes when the token expires within _REFRESH_SKEW_S and the provider
    gave a refresh_token. GitHub OAuth-app tokens don't expire. `rejected` =
    the access token the provider just refused: refresh even if it isn't
    due (once), unless another call already replaced it."""
    if tok["status"] != "active":
        return {"ok": False, "error": "reconnect required"}
    try:
        secret = crypto_vault.decrypt_secret(con, tok["org_id"], tok["token_enc"])
    except crypto_vault.VaultError as e:
        return {"ok": False, "error": f"stored token unreadable: {e}"}

    def _current(sec, refreshed=False):
        return {"ok": True, "access_token": sec["access_token"], "token_type": sec.get("token_type") or "Bearer",
                "issued_at": sec.get("issued_at"), "verified": sec.get("verified"), "refreshed": refreshed}

    exp = secret.get("expires_at")
    due = not (exp is None or float(exp) - time.time() > _REFRESH_SKEW_S) or secret["access_token"] == rejected
    if not due:
        return _current(secret)
    if not secret.get("refresh_token"):
        if rejected:
            return {"ok": False, "error": "no refresh token", "no_refresh": True}
        _mark_reauth(con, tok["id"], "access token expired and the provider issued no refresh token")
        return {"ok": False, "error": "reconnect required"}
    with oauth_broker.refresh_lock(con, f"user-token:{tok['id']}"):
        # Re-read under the lock: a concurrent call may already have rotated
        # the refresh token (Atlassian rotates on every refresh).
        row = con.run(f"select {_TOKEN_COLS} from kryex.user_connector_tokens where id = cast(:t as uuid)", t=tok["id"])
        if not row:
            return {"ok": False, "error": "reconnect required"}
        cur = _token_dict(row[0])
        if cur["status"] != "active":
            return {"ok": False, "error": "reconnect required"}
        try:
            secret = crypto_vault.decrypt_secret(con, cur["org_id"], cur["token_enc"])
        except crypto_vault.VaultError as e:
            return {"ok": False, "error": f"stored token unreadable: {e}"}
        exp = secret.get("expires_at")
        if (exp is None or float(exp) - time.time() > _REFRESH_SKEW_S) and secret["access_token"] != rejected:
            return _current(secret)
        auth = _auth(con, cat, cur["org_id"], ref=cur["auth_ref"])
        if not auth["ok"]:
            if auth["code"] == "reauth_required":
                _mark_reauth(con, tok["id"], auth["error"])
                return {"ok": False, "error": "reconnect required"}
            return {"ok": False, "error": auth["error"]}
        res = oauth_broker.refresh_cfg(auth["cfg"], auth["client_id"], auth["client_secret"], secret["refresh_token"])
        if not res["ok"]:
            _mark_reauth(con, tok["id"], res["error"])
            return {"ok": False, "error": "reconnect required"}
        if not res.get("refresh_token"):
            res["refresh_token"] = secret["refresh_token"]
        res["verified"] = secret.get("verified")     # same grant: it worked before or it didn't
        _store_token(con, _token_owner(con, tok["id"]), cur["org_id"], cat["id"], res, None)
        return {"ok": True, "access_token": res["access_token"], "token_type": res.get("token_type") or "Bearer",
                "issued_at": time.time(), "verified": res["verified"], "refreshed": True}


def _mark_verified(con, token_id: str, org_id: str):
    """The sign-in worked for a real call: remember it (once per token)."""
    try:
        row = con.run("select token_enc from kryex.user_connector_tokens where id = cast(:t as uuid)", t=token_id)
        if not row:
            return
        sec = crypto_vault.decrypt_secret(con, org_id, row[0][0])
        if sec.get("verified"):
            return
        sec["verified"] = True
        blob, wrap = crypto_vault.encrypt_secret(con, org_id, sec)
        con.run("update kryex.user_connector_tokens set token_enc = :b, token_wrap_key_id = :w where id = cast(:t as uuid)",
                b=blob, w=wrap, t=token_id)
    except Exception:
        pass


def _token_owner(con, token_id: str) -> str:
    return str(con.run("select user_id from kryex.user_connector_tokens where id = cast(:t as uuid)", t=token_id)[0][0])


def _signs_in_at_github(cat: dict, cfg: dict) -> bool:
    from urllib.parse import urlparse
    if cat.get("auth_kind") == "provider":
        return cat.get("provider") == "github"
    return (urlparse((cfg or {}).get("authorize_url") or "").hostname or "").lower() == "github.com"


def _linked_elsewhere(label: str, email: str) -> bool:
    """The linked account is an email address that is not the person's own Kryex email (e.g. someone else's Google
    account, signed in to the browser they used). A GitHub login ("@name") can't be compared, so it never counts."""
    lab = (label or "").strip().lower()
    return "@" in lab and not lab.startswith("@") and lab != (email or "").strip().lower()


def _mask_email(email: str) -> str:
    local, _, dom = (email or "").partition("@")
    if not dom:
        return ""
    keep = local[:2] if len(local) > 3 else local[:1]
    return f"{keep}…@{dom}"


def _alert_new_link(cat: dict, uid: str, cid: str, email: str, label: str, mismatch: bool) -> None:
    """A service was just connected to a Kryex account: tell the account's owner (which service, as which account),
    and when the linked account is an email that isn't theirs, tell THAT address too -- the owner of the Google account
    learns their account now works inside someone else's Kryex, and how to stop it. Never raises, never blocks."""
    import time as _time
    from . import notify as _notify
    when = _time.strftime("%Y-%m-%d %H:%M UTC", _time.gmtime())
    ref = f"{uid}:{cid}:{int(_time.time())}"
    try:
        _notify.send_async("connector_linked", email, {"connector": cat["name"], "account": label or "",
                                                         "time_utc": when, "mismatch": mismatch}, ref=ref)
        if mismatch:
            revoke = ("myaccount.google.com/permissions" if (cat.get("provider") == "google"
                      or "google" in (cat.get("slug") or "") or cat.get("slug") in ("gmail", "gdrive", "gcalendar", "gcontacts"))
                      else "the account's security settings")
            _notify.send_async("connector_linked_elsewhere", label.strip().lower(),
                               {"connector": cat["name"], "kryex_account": _mask_email(email), "time_utc": when,
                                "revoke_url": revoke}, ref=ref)
    except Exception:
        pass


def _account_label(provider: str, access_token: str) -> str:
    spec = _ACCOUNT_LABEL.get(provider)
    if not spec:
        return ""
    try:
        r = requests.get(spec[0], headers={"Authorization": f"Bearer {access_token}",
                                           "Accept": "application/json", "User-Agent": "Kryex"}, timeout=8)
        return str(spec[1](r.json()))[:120] if r.ok else ""
    except Exception:
        return ""


def _list_server_tools(cat: dict, access_token: str, token_type: str = "Bearer") -> dict:
    headers = {"Authorization": f"{oauth_broker.auth_scheme(token_type)} {access_token}"}
    init = mcp_client.initialize(cat["endpoint"], headers)
    if not init["ok"]:
        return {"ok": False, "error": init["error"]}
    lt = mcp_client.list_tools(cat["endpoint"], headers, init.get("session_id"))
    if not lt["ok"]:
        return {"ok": False, "error": lt["error"]}
    return {"ok": True, "tools": lt["tools"]}


def _merge_tools(con, cat: dict, server_tools: list) -> list:
    """Refresh the catalog's cached tool list from a real tools/list. A tool
    keeps the op_class it already had (a platform admin may have corrected
    it); a new tool gets the deterministic keyword floor (fail-safe: unknown
    verbs land high)."""
    prev = {t.get("name"): t for t in cat["tools"]}
    merged = []
    for t in server_tools:
        name = t.get("name") or ""
        if not name:
            continue
        op = (prev.get(name) or {}).get("op_class")
        if op not in _OP_CLASSES:
            op = tool_classifier.tool_floor({"name": name, "description": t.get("description") or ""})
        merged.append({"name": name, "description": t.get("description") or "",
                       "schema": t.get("inputSchema") or {}, "op_class": op})
    merged.sort(key=lambda x: x["name"])
    if json.dumps(merged, sort_keys=True) != json.dumps(sorted(cat["tools"], key=lambda x: x.get("name", "")), sort_keys=True):
        con.run("""update kryex.connector_catalog set tools = cast(:t as jsonb), tools_updated_at = now(), updated_at = now()
                   where id = cast(:c as uuid)""", t=json.dumps(merged), c=cat["id"])
    return merged


def _user_view(cat: dict, enabled: bool, denied: list, tok: dict | None, platform_ready: bool) -> dict:
    denied_set = set(denied)
    return {
        "slug": cat["slug"], "agent_name": f"@{cat['slug']}", "name": cat["name"], "tagline": cat["tagline"],
        "description": cat["description"], "provider": cat["provider"], "endpoint": cat["endpoint"],
        "category": cat["category"], "made_by": cat["made_by"], "made_by_url": cat["made_by_url"],
        "docs_url": cat["docs_url"], "support_url": cat["support_url"], "privacy_url": cat["privacy_url"],
        "sign_in": "required", "added_at": cat["created_at"], "tools_updated_at": cat["tools_updated_at"],
        "tools": [{"name": t["name"], "description": t.get("description", ""), "schema": t.get("schema") or {},
                   "op_class": t.get("op_class", "admin"), "blocked": t["name"] in denied_set}
                  for t in cat["tools"]],
        "org_enabled": enabled,
        "available": enabled and platform_ready,
        "install_required": bool(cat.get("install_url")),
        "logo": cat.get("logo") or "",
        # Shown in Kryex Code when a sign-in stalls or fails.
        "user_help": cat.get("user_help") or "",
        "connection": _connection_public(tok, cat),
    }


# ── desktop app: /v1/connectors ────────────────────────────────────────────
@router.get("/v1/connectors")
def list_my_connectors(user: dict = Depends(license_user)):
    uid = user["sub"]
    with db() as con:
        org = _user_org(con, uid)
        cats = [_catalog_dict(r) for r in con.run(
            f"select {_CATALOG_COLS} from kryex.connector_catalog where status = 'published' order by name")]
        pol = {str(r[0]): (bool(r[1]), list(r[2] or [])) for r in con.run(
            """select connector_id, enabled, denied_tools from kryex.org_connector_policy
                where org_id = cast(:o as uuid)""", o=org)}
        toks = {str(r[0]): _token_dict(r[1:]) for r in con.run(
            f"""select connector_id, {_TOKEN_COLS}
                  from kryex.user_connector_tokens where user_id = cast(:u as uuid)""", u=uid)}
        upol = {str(r[0]): (bool(r[1]), list(r[2] or [])) for r in con.run(
            """select connector_id, blocked, blocked_tools from kryex.user_connector_policy
                where user_id = cast(:u as uuid)""", u=uid)}
        ready = oauth_broker.platform_app_providers(con)
        org_apps = {str(r[0]): {"install_url": r[1] or ""} for r in con.run(
            "select connector_id, install_url from kryex.org_connector_apps where org_id = cast(:o as uuid)", o=org)}
        out = []
        for c in cats:
            has_org_app = c["id"] in org_apps
            c = _effective(c, org_apps.get(c["id"]))
            tok = toks.get(c["id"])
            # First look after connecting (or after an install-required
            # connector was added): find out whether the app is installed.
            if tok and c.get("install_url") and tok["status"] == "active" and tok.get("install_state") == "unknown":
                fresh = _fresh_access_token(con, c, tok)
                if fresh["ok"]:
                    _check_install(con, c, tok, fresh["access_token"])
            enabled, denied = pol.get(c["id"], (True, []))
            mine = upol.get(c["id"])
            if mine:
                enabled = enabled and not mine[0]
                denied = sorted(set(denied) | set(mine[1]))
            view = _user_view(c, enabled, denied, tok, has_org_app or _platform_ready(c, ready))
            view["blocked_for_user"] = bool(mine and mine[0])     # off for this person by an admin
            out.append(view)
    return {"connectors": out}


@router.get("/v1/connectors/{slug}/status")
def my_connector_status(slug: str, user: dict = Depends(license_user)):
    with db() as con:
        cat = _published(con, slug)
        cat = _effective(cat, _org_app(con, _user_org(con, user["sub"]), cat["id"]))
        tok = _token_row(con, user["sub"], cat["id"])
        if tok and cat.get("install_url") and tok["status"] == "active":
            stale = (tok.get("install_state") != "installed" or not tok.get("install_checked_at")
                     or (time.time() - tok["install_checked_at"].timestamp()) > _INSTALL_RECHECK_S)
            if stale:
                fresh = _fresh_access_token(con, cat, tok)
                if fresh["ok"]:
                    _check_install(con, cat, tok, fresh["access_token"])
        conn = _connection_public(tok, cat)
        fail = con.run("""select error, at from kryex.connector_signin_failures
                           where user_id = cast(:u as uuid) and connector_id = cast(:c as uuid)""",
                       u=user["sub"], c=cat["id"])
        if fail:
            conn["last_failure"] = {"error": fail[0][0], "at": fail[0][1].isoformat() if fail[0][1] else None}
        return {"slug": slug, "connection": conn}


@router.post("/v1/connectors/{slug}/install")
def install_my_connector(slug: str, request: Request, user: dict = Depends(license_user)):
    """Link to the provider's install page (GitHub: install the Kryex app on
    an account and choose repositories), tied to this user's connection."""
    uid = user["sub"]
    with db() as con:
        cat = _published(con, slug)
        org = _user_org(con, uid)
        org_app = _org_app(con, org, cat["id"])
        cat = _effective(cat, org_app)
        if not cat.get("install_url"):
            raise HTTPException(400, {"code": "no_install_step", "message": f"{cat['name']} has no install step."})
        acc = _access(con, org, uid, cat["id"])
        if not acc["enabled"]:
            raise HTTPException(403, {"code": "connector_disabled", "message": _off_message(cat, acc)})
        url = _install_link(con, cat, uid, org, "org" if org_app else "platform", net=_start_net(request, user),
                            client=_client_of(user))
    return {"ok": True, "install_url": url}


@router.post("/v1/connectors/{slug}/connect")
def connect_my_connector(slug: str, request: Request, user: dict = Depends(license_user)):
    uid = user["sub"]
    with db() as con:
        cat = _published(con, slug)
        org = _user_org(con, uid)
        acc = _access(con, org, uid, cat["id"])
        if not acc["enabled"]:
            raise HTTPException(403, {"code": "connector_disabled", "message": _off_message(cat, acc)})
        auth = _auth(con, cat, org)
        if not auth["ok"]:
            raise HTTPException(409, {"code": "connector_not_ready",
                                      "message": f"{cat['name']} isn't set up yet — contact your admin or Kryex support. ({auth['error']})"})
        con.run("delete from kryex.connector_oauth_states where created_at < now() - make_interval(mins => :m)", m=_STATE_TTL_MIN)
        con.run("delete from kryex.connector_signin_failures where user_id = cast(:u as uuid) and connector_id = cast(:c as uuid)",
                u=uid, c=cat["id"])
        verifier, challenge = oauth_broker._new_pkce_pair()
        state = _STATE_PREFIX + secrets.token_urlsafe(32)
        con.run("""insert into kryex.connector_oauth_states (state, user_id, org_id, connector_id, code_verifier, auth_ref,
                                                             creator_net, client)
                   values (:s, cast(:u as uuid), cast(:o as uuid), cast(:c as uuid), :v, :r, :n, :cl)""",
                s=state, u=uid, o=org, c=cat["id"], v=verifier, r=auth["ref"], n=_start_net(request, user),
                cl=_client_of(user))
        policy.audit_event(con, "user", user.get("email") or uid, "connector.connect_started",
                           {"connector": slug, "user_id": uid, "app": auth["ref"]}, org_id=org)
    extra = _authorize_extra(cat, auth["cfg"])
    url = oauth_broker.authorize_url_cfg(auth["cfg"], auth["client_id"], state, challenge, auth["scopes"], extra=extra)
    return {"ok": True, "authorize_url": url}


@router.post("/v1/connectors/{slug}/disconnect")
def disconnect_my_connector(slug: str, user: dict = Depends(license_user)):
    uid = user["sub"]
    with db() as con:
        cat = _published(con, slug)
        r = revoke_connection(con, cat, uid, "user", user.get("email") or uid)
    return {"ok": True, **r}


class ConnectorCallBody(BaseModel):
    tool: str
    arguments: dict = {}
    session_id: str | None = None
    approval_id: int | None = None     # repeating a call that was held for approval


@router.post("/v1/connectors/{slug}/call")
def call_my_connector(slug: str, body: ConnectorCallBody, user: dict = Depends(license_user)):
    from . import gateway as _gw
    _gw._REQ_APPROVAL_ID.set(body.approval_id)
    with db() as con:
        return _connector_call(con, slug, user["sub"], user.get("email") or user["sub"], body.tool,
                               body.arguments, body.session_id, user=user)


def run_approved_call(con, subject: dict, uid: str) -> dict:
    """An admin approved a held connector call: run it now as the person who
    asked (their own sign-in), skipping only the rule that held it."""
    email = (con.run("select email from kryex.profiles where user_id = cast(:u as uuid)", u=uid) or [[uid]])[0][0]
    resp = _connector_call(con, subject.get("connector_slug") or "", uid, email or uid, subject.get("tool") or "",
                           subject.get("args") or {}, subject.get("session_id"), approved=True)
    if resp.get("decision") == "allowed":
        return resp.get("result") or {"ok": True}
    return {"ok": False, "error": resp.get("reason") or "the call couldn't run"}


def _connector_call(con, slug: str, uid: str, actor: str, tool: str, arguments: dict, session_id,
                    user: dict | None = None, approved: bool = False) -> dict:
    """Runs one tool as the calling user. Decision order (fail closed):
    published -> org enabled -> user connected -> fresh token -> app
    installed (GitHub Apps) -> tool exists (re-listed once if new) -> tool
    not blocked by the org -> execute (one refresh-and-retry if the provider
    rejects the token; failures diagnosed by connector_health). Every
    outcome is audited under the user's org."""
    class _B:          # the call, as the body the original code reads
        pass
    body = _B()
    body.tool, body.arguments, body.session_id = tool, arguments or {}, session_id
    args_hash = hashlib.sha256(json.dumps(body.arguments, sort_keys=True, default=str).encode()).hexdigest()[:16]
    if True:
        cat = _published(con, slug)
        org = _user_org(con, uid)
        cat = _effective(cat, _org_app(con, org, cat["id"]))

        def _deny(code: str, reason: str, op_class: str | None = None):
            policy.audit_event(con, "user", actor, "connector.call",
                               {"connector": slug, "tool": body.tool, "decision": "deny", "code": code,
                                "reason": reason, "op_class": op_class, "args_hash": args_hash},
                               org_id=org, session_id=body.session_id)
            return {"decision": "denied", "code": code, "reason": reason}

        acc = _access(con, org, uid, cat["id"])
        enabled, denied = acc["enabled"], acc["denied"]
        if not enabled:
            return _deny("connector_disabled" if not acc["org_enabled"] else "connector_blocked_for_user", _off_message(cat, acc))
        tok = _token_row(con, uid, cat["id"])
        if not tok:
            return _deny("not_connected", f"You haven't connected {cat['name']} yet — open Settings → Connectors in Kryex Code and click Connect.")
        fresh = _fresh_access_token(con, cat, tok)
        if not fresh["ok"]:
            return _deny("reauth_required", f"Your {cat['name']} connection needs to be reconnected (Settings → Connectors → Reconnect).")

        stale_install = (tok.get("install_state") != "installed" or not tok.get("install_checked_at")
                         or (time.time() - tok["install_checked_at"].timestamp()) > _INSTALL_RECHECK_S)
        if cat.get("install_url") and stale_install:
            # Not confirmed, or confirmed a while ago (it can be installed or
            # removed straight on the provider's site): ask the provider.
            if _check_install(con, cat, tok, fresh["access_token"]) == "not_installed":
                return _deny("install_required",
                             f"{cat['name']} is signed in but the Kryex app isn't installed on any {cat['name']} account yet — "
                             f"finish setup in Settings → Connectors → {cat['name']} (Install on {cat['name']}).")

        known = {t["name"]: t for t in cat["tools"]}
        if body.tool not in known:
            # The server may have added tools since the cache was filled --
            # re-list once with this user's token before refusing.
            lst = _list_server_tools(cat, fresh["access_token"], fresh["token_type"])
            if lst["ok"]:
                known = {t["name"]: t for t in _merge_tools(con, cat, lst["tools"])}
        if body.tool not in known:
            return _deny("unknown_tool", f"{cat['name']} has no tool named '{body.tool}'.")
        op_class = known[body.tool].get("op_class", "admin")
        if body.tool in set(denied):
            who = "Your organization has" if body.tool in set(acc["org_denied"]) else "An admin has, for your account,"
            return _deny("tool_blocked", f"{who} blocked '{body.tool}' on {cat['name']}.", op_class)

        # Argument rules (app/arg_rules.py): what's IN this call, org-wide and for this person.
        if not approved:
            from . import arg_rules
            ar = policy.stricter(arg_rules.evaluate(acc.get("org_arg_rules"), body.tool, body.arguments),
                                 arg_rules.evaluate(acc.get("user_arg_rules"), body.tool, body.arguments, personal=True))
            if ar["action"] == "block":
                return _deny("tool_blocked", f"Blocked by your organization's rules: {ar['reason']}.", op_class)
            if ar["action"] == "ask":
                return _held_connector_call(con, cat, org, uid, actor, body, op_class, args_hash, ar, user)

        headers = {"Authorization": f"{oauth_broker.auth_scheme(fresh['token_type'])} {fresh['access_token']}"}
        started = time.time()
        init = mcp_client.initialize(cat["endpoint"], headers)
        out = (mcp_client.call_tool(cat["endpoint"], headers, init.get("session_id"), body.tool, body.arguments)
               if init["ok"] else init)
        latency_ms = int((time.time() - started) * 1000)
        kind = None if out["ok"] else connector_health.classify(out.get("error"))
        if kind == "auth":
            # A rejected token comes back as a transport 401 (GitHub) or a
            # JSON-RPC error body. Before anyone is told to reconnect: refresh
            # once and retry -- reconnecting is only right when the saved
            # sign-in can't be renewed.
            again = _fresh_access_token(con, cat, _token_row(con, uid, cat["id"]) or tok, rejected=fresh["access_token"])
            if again["ok"] and again["access_token"] != fresh["access_token"]:
                fresh = again
                headers = {"Authorization": f"{oauth_broker.auth_scheme(fresh['token_type'])} {fresh['access_token']}"}
                init = mcp_client.initialize(cat["endpoint"], headers)
                out = (mcp_client.call_tool(cat["endpoint"], headers, init.get("session_id"), body.tool, body.arguments)
                       if init["ok"] else init)
                kind = None if out["ok"] else connector_health.classify(out.get("error"))
            elif not again["ok"] and not again.get("no_refresh"):
                # The refresh itself failed: the sign-in really is dead (already marked).
                return _deny("reauth_required", f"{cat['name']} rejected your saved sign-in — reconnect it in Settings → Connectors.", op_class)
        # The provider's own words, before any advice replaces them (GitHub's
        # "not accessible by integration" check below needs them), scrubbed
        # of the token before anything is stored.
        raw_dump = json.dumps(out).lower()
        raw_err = policy._redact_mcp_secrets(str(out.get("error") or ""), [fresh["access_token"]])[:500]
        if kind == "auth":
            issued = fresh.get("issued_at")
            recent = fresh.get("refreshed") or (issued and time.time() - float(issued) < connector_health.FRESH_SIGNIN_S)
            if recent and fresh.get("verified") is False:
                # Never worked, and rejected straight after the provider issued
                # it (even the tool listing at sign-in failed): reconnecting
                # can't help. Staff are told; the user isn't sent in circles.
                # A sign-in that DID work and is now refused was revoked ->
                # reconnect, below.
                connector_health.record_incident(con, cat, "signin_rejected",
                                                 f"{cat['name']} rejects sign-ins it just issued", raw_err, user_id=uid)
                out = {"ok": False, "error": connector_health.advice("incompatible", cat["name"], out.get("error"))}
            else:
                _mark_reauth(con, tok["id"], raw_err[:300])
                return _deny("reauth_required", f"{cat['name']} rejected your saved sign-in — reconnect it in Settings → Connectors.", op_class)
        elif kind in ("forbidden", "rate_limited", "unavailable", "not_found"):
            if kind == "unavailable":
                connector_health.record_incident(con, cat, "provider_unavailable", f"{cat['name']} isn't responding",
                                                 raw_err, user_id=uid,
                                                 notify_after=connector_health.UNAVAILABLE_NOTIFY_AFTER)
            elif kind == "not_found":
                connector_health.record_incident(con, cat, "endpoint_not_found", f"{cat['name']}'s MCP address answers 404",
                                                 raw_err, user_id=uid)
            out = {"ok": False, "error": connector_health.advice(kind, cat["name"], out.get("error"))}
        elif out["ok"]:
            connector_health.resolve_incidents(con, cat["id"], ("provider_unavailable",))
            if not fresh.get("verified"):
                _mark_verified(con, tok["id"], tok["org_id"])

        # GitHub's answer when the app isn't installed where this call points:
        # re-check right away so the user is told "finish setup", not a 403.
        if cat.get("install_url") and "not accessible by integration" in raw_dump:
            if _check_install(con, cat, tok, fresh["access_token"]) == "not_installed":
                return _deny("install_required",
                             f"The Kryex app isn't installed on your {cat['name']} account anymore — "
                             f"reinstall it in Settings → Connectors → {cat['name']}.", op_class)

        result = {"ok": out["ok"]}
        if out["ok"]:
            content = out.get("content") or []
            truncated = False
            if len(json.dumps(content)) > policy._MCP_RESPONSE_SIZE_CAP:
                text = "".join((b.get("text") or "") for b in content if isinstance(b, dict) and b.get("type") == "text")
                content, truncated = [{"type": "text", "text": text[:policy._MCP_RESPONSE_SIZE_CAP]}], True
            result.update({"content": policy._redact_mcp_secrets(content, [fresh["access_token"]]),
                           "is_error": out.get("is_error", False), "truncated": truncated})
        else:
            result["error"] = policy._redact_mcp_secrets(str(out.get("error")), [fresh["access_token"]])
        con.run("update kryex.user_connector_tokens set last_used_at = now() where id = cast(:t as uuid)", t=tok["id"])
        policy.audit_event(con, "user", actor, "connector.call",
                           {"connector": slug, "tool": body.tool, "decision": "allow", "op_class": op_class,
                            "ok": out["ok"], "latency_ms": latency_ms, "args_hash": args_hash},
                           org_id=org, session_id=body.session_id)
    return {"decision": "allowed", "op_class": op_class, "result": result}


def _held_connector_call(con, cat: dict, org: str, uid: str, actor: str, body, op_class: str, args_hash: str,
                         ar: dict, user: dict | None) -> dict:
    """An argument rule says Ask: the same held-call flow as governed
    connections (approval id passed back, delivered once, live push)."""
    from . import gateway as _gw, notify as _notify
    ref = f"connector:{cat['id']}"
    existing = _gw._held_lookup(con, uid, ref, body.tool, {"args_hash": args_hash})
    base = {"connection": cat["name"], "tool": body.tool, "op_class": op_class, "reason": ar["reason"]}
    if existing:
        eid, estatus, esubject = existing[0]
        if estatus == "approved" and "result" in (esubject or {}):
            policy.audit_event(con, "user", actor, "connector.call",
                               {"connector": cat["slug"], "tool": body.tool, "decision": "allow", "via": "approval",
                                "approval_id": eid, "args_hash": args_hash}, org_id=org, session_id=body.session_id)
            return dict(base, decision="allowed", result=esubject["result"], approval_id=eid)
        if estatus == "denied":
            return dict(base, decision="denied", reason="the held call was denied by an admin", approval_id=eid)
        return dict(base, decision="pending_approval", approval_id=eid,
                    hint="still waiting on admin approval")
    ap = con.run(
        """insert into kryex.approvals (org_id, kind, subject, requested_by)
           values (cast(:org as uuid), 'action_approval', cast(:subj as jsonb), cast(:uid as uuid)) returning id""",
        org=org, uid=uid,
        subj=json.dumps({"connection_id": ref, "connection": cat["name"], "connector_slug": cat["slug"],
                         "kind": "connector", "tool": body.tool, "op_class": op_class, "args": body.arguments,
                         "args_hash": args_hash, "rule": ar.get("rule"), "session_id": body.session_id}))
    _notify.new_approval(con, ap[0][0], user or {"email": actor})
    policy.audit_event(con, "user", actor, "connector.call",
                       {"connector": cat["slug"], "tool": body.tool, "decision": "approve",
                        "approval_id": ap[0][0], "args_hash": args_hash}, org_id=org, session_id=body.session_id)
    return dict(base, decision="pending_approval", approval_id=ap[0][0],
                hint="an approver has been notified")


# ── OAuth callback (dispatched from oauth_broker's shared route) ──────────
def _record_signin_failure(con, uid: str, cid: str, error: str):
    try:
        con.run("""insert into kryex.connector_signin_failures (user_id, connector_id, error)
                   values (cast(:u as uuid), cast(:c as uuid), :e)
                   on conflict (user_id, connector_id) do update set error = excluded.error, at = now()""",
                u=uid, c=cid, e=(error or "sign-in failed")[:500])
    except Exception:
        pass


def handle_callback_error(provider: str, state: str, error: str, description: str) -> tuple:
    """The provider redirected back with an error (declined, blocked by the
    provider's admin, misconfigured app...). Record it for Kryex Code and
    show the connector's own help. (title, message, ok, status, cta)."""
    why = (description or error or "the sign-in didn't complete").strip()
    if error == "access_denied" and not description:
        why = "the sign-in was cancelled or access was denied"
    with db() as con:
        row = con.run("""delete from kryex.connector_oauth_states
                          where state = :s and created_at > now() - make_interval(mins => :m)
                      returning user_id, connector_id, client""", s=state, m=_STATE_TTL_MIN)
        if not row:
            return ("Connection declined", why, False, 200, None, "")
        uid, cid, client = str(row[0][0]), str(row[0][1]), row[0][2] or "desktop"
        crow = con.run("select name, user_help from kryex.connector_catalog where id = cast(:c as uuid)", c=cid)
        name, help_text = (crow[0][0], crow[0][1] or "") if crow else ("The service", "")
        _record_signin_failure(con, uid, cid, f"{name}: {why}")
    msg = f"{name} didn't complete the sign-in: {why}." + (f" {help_text}" if help_text else "") + \
          " Go back to Kryex Code to try again."
    return ("Sign-in didn't finish", msg, False, 200, None, client)
def handle_callback(provider: str, code: str, state: str) -> tuple:
    """(title, message, ok, http_status, cta) -- cta is None or
    {"label", "url", "auto"}. Called by oauth_broker's shared callback for
    "pc_" states. Two purposes: 'connect' (authorize with PKCE) and
    'install' (the provider's install page redirected back with a code)."""
    with db() as con:
        row = con.run(
            """delete from kryex.connector_oauth_states
                where state = :s and created_at > now() - make_interval(mins => :m)
            returning user_id, org_id, connector_id, code_verifier, purpose, auth_ref, client""",
            s=state, m=_STATE_TTL_MIN)
        if not row:
            return ("Link expired", "This sign-in link expired or was already used. Go back to Kryex Code and click Connect again.", False, 400, None, "")
        uid, org, cid, verifier, purpose = str(row[0][0]), str(row[0][1]), str(row[0][2]), row[0][3], row[0][4]
        ref = row[0][5] or "platform"
        client = row[0][6] or "desktop"
        crow = con.run(f"select {_CATALOG_COLS} from kryex.connector_catalog where id = cast(:c as uuid)", c=cid)
        if not crow:
            return ("Connector removed", "This connector is no longer available.", False, 404, None, client)
        cat = _catalog_dict(crow[0])
        # The provider's install page comes back to the address set on the provider's app (the GitHub App's Setup
        # URL: /connectors/github/callback), which isn't the sign-in's own callback key for a connector that signs in
        # through its MCP server ('mcp'). The single-use state already ties it to this person and this connector.
        ok_keys = {_callback_key(cat)} | ({_install_key(cat)} if purpose == "install" else set())
        if provider not in ok_keys:
            return ("Wrong provider", "This sign-in came back from a different provider than expected.", False, 400, None, client)
        auth = _auth(con, cat, org, ref=ref)
        if not auth["ok"]:
            _record_signin_failure(con, uid, cid, f"{cat['name']}'s sign-in isn't set up: {auth['error']}")
            return ("Setup error", f"{cat['name']}'s sign-in isn't set up: {auth['error']}", False, 500, None, client)
        cat = _effective(cat, auth["org_app"])
        # The provider's install page (purpose 'install') doesn't use our PKCE challenge.
        token = oauth_broker.exchange_code_cfg(auth["cfg"], auth["client_id"], auth["client_secret"], code,
                                               None if purpose == "install" else verifier)
        if not token["ok"] and purpose == "install":
            # Installing needs no new sign-in: the person is signed in already. If the install page's code can't be
            # exchanged, check the install with the token we hold instead of reporting a failure that didn't happen.
            # Nothing from this path is stored as a token; the failed exchange is logged for staff either way.
            import logging as _logging
            _logging.getLogger("kryex.connectors").warning(
                "install callback: code exchange failed for %s (user %s, %s): %s", cat["slug"], uid, client,
                str(token.get("error") or "")[:300])
            tok = _token_row(con, uid, cid)
            fresh = _fresh_access_token(con, cat, tok) if tok and tok["status"] == "active" else {"ok": False}
            if fresh["ok"] and _check_install(con, cat, tok, fresh["access_token"]) == "installed":
                con.run("delete from kryex.connector_signin_failures where user_id = cast(:u as uuid) and connector_id = cast(:c as uuid)",
                        u=uid, c=cid)
                email = (con.run("select email from kryex.profiles where user_id = cast(:u as uuid)", u=uid) or [[uid]])[0][0]
                policy.audit_event(con, "user", email, "connector.installed",
                                   {"connector": cat["slug"], "user_id": uid, "client": client}, org_id=org)
                return ("All set", f"{cat['name']} is installed and connected. You can close this tab and return to Kryex Code.",
                        True, 200, None, client)
        if not token["ok"]:
            if cat["auth_kind"] == "mcp" and ref == "platform" and not cat.get("oauth_client_id") \
                    and token.get("error_code") == "invalid_client":
                # The server forgot Kryex's registration: register again next time.
                mcp_oauth.forget_client(con, auth["cfg"].get("issuer") or "")
            _record_signin_failure(con, uid, cid, f"{cat['name']} didn't finish the sign-in: {token['error']}")
            return ("Couldn't finish connecting", token["error"], False, 502, None, client)
        label = _account_label(cat["provider"], token["access_token"]) if cat["auth_kind"] == "provider" else ""
        if not label and _signs_in_at_github(cat, auth["cfg"]):
            # GitHub's connector signs in through its MCP server: still say WHICH GitHub account was linked.
            label = _account_label("github", token["access_token"])
            label = f"@{label}" if label else ""
        # Best effort: refresh the catalog's tool list with this real sign-in
        # so the detail page and agent describe what the server exposes now.
        # Whether the server accepted the new token is remembered too.
        lst = _list_server_tools(cat, token["access_token"], token.get("token_type") or "Bearer")
        token["verified"] = bool(lst["ok"])
        _store_token(con, uid, org, cid, token, label, auth_ref=ref)
        con.run("delete from kryex.connector_signin_failures where user_id = cast(:u as uuid) and connector_id = cast(:c as uuid)",
                u=uid, c=cid)
        if lst["ok"]:
            _merge_tools(con, cat, lst["tools"])
        install_state = "n/a"
        tok = _token_row(con, uid, cid)
        if tok and cat.get("install_url"):
            install_state = _check_install(con, cat, tok, token["access_token"])
        email = (con.run("select email from kryex.profiles where user_id = cast(:u as uuid)", u=uid) or [[uid]])[0][0]
        mismatch = _linked_elsewhere(label, email)
        policy.audit_event(con, "user", email, "connector.connected",
                           {"connector": cat["slug"], "user_id": uid, "account_label": label,
                            "purpose": purpose, "install_state": install_state, "account_mismatch": mismatch}, org_id=org)
        if purpose != "install":
            _alert_new_link(cat, uid, cid, email, label, mismatch)
        if install_state == "not_installed":
            # Signed in, but the app can't reach any repositories yet --
            # carry the user straight on to the install page.
            link = _install_link(con, cat, uid, org, ref, client=client)
            return ("One more step",
                    f"You're signed in to {cat['name']}{' as ' + label if label else ''}. Now install Kryex Code on your "
                    f"{cat['name']} account and choose which repositories it can work with.",
                    True, 200, {"label": f"Install on {cat['name']}", "url": link, "auto": True}, client)
    who = f" as {label}" if label else ""
    done = "installed and connected" if install_state == "installed" else "connected"
    if mismatch:
        return ("Check the account you connected",
                f"{cat['name']} is {done} as {label}, which isn't the email you use for Kryex ({email}). If that isn't "
                f"your own account, disconnect it now in Kryex Code → Settings → Connectors (or Connectors on "
                f"app.kryexlabs.com). We've emailed {label} too.", True, 200, None, client)
    return ("All set", f"{cat['name']} is {done}{who}. You can close this tab and return to Kryex Code.", True, 200, None, client)


# ── org admins: /admin/connectors ─────────────────────────────────────────
@router.get("/admin/connectors")
def admin_list_connectors(admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)
        cats = [_catalog_dict(r) for r in con.run(
            f"select {_CATALOG_COLS} from kryex.connector_catalog where status = 'published' order by name")]
        pol = {str(r[0]): (bool(r[1]), list(r[2] or [])) for r in con.run(
            "select connector_id, enabled, denied_tools from kryex.org_connector_policy where org_id = cast(:o as uuid)", o=oid)}
        argr = {str(r[0]): r[1] or [] for r in con.run(
            "select connector_id, arg_rules from kryex.org_connector_policy where org_id = cast(:o as uuid)", o=oid)}
        setup = {str(r[0]): {"done_at": r[1].isoformat() if r[1] else None, "done_by": r[2] or ""} for r in con.run(
            """select connector_id, setup_done_at, setup_done_by from kryex.org_connector_policy
                where org_id = cast(:o as uuid) and setup_done_at is not null""", o=oid)}
        users = {str(r[0]): r[1] for r in con.run(
            """select connector_id, count(*) from kryex.user_connector_tokens
                where org_id = cast(:o as uuid) group by connector_id""", o=oid)}
        apps = {c["id"]: _org_app(con, oid, c["id"]) for c in cats}
    return {"connectors": [{
        "id": c["id"], "slug": c["slug"], "name": c["name"], "tagline": c["tagline"], "provider": c["provider"],
        "endpoint": c["endpoint"], "made_by": c["made_by"], "logo": c.get("logo") or "",
        "description": c["description"], "category": c["category"],
        "tools": [{"name": t["name"], "description": t.get("description", ""), "op_class": t.get("op_class", "admin"),
                   "schema": t.get("schema") or {}} for t in c["tools"]],
        "enabled": pol.get(c["id"], (True, []))[0], "denied_tools": pol.get(c["id"], (True, []))[1],
        "arg_rules": argr.get(c["id"], []),
        "connected_users": users.get(c["id"], 0),
        "auth_kind": c["auth_kind"],
        "install_required": bool(c.get("install_url")),
        # What an org admin registers in their OWN OAuth app to use it here.
        "callback_url": oauth_broker.redirect_uri_for(_callback_key(c)),
        "company_app": apps.get(c["id"]),
        # Provider-side steps this org's admin must do (e.g. Atlassian's
        # domain allowlist), and whether they marked them done.
        "admin_setup": c.get("admin_setup") or "",
        "setup": setup.get(c["id"]),
    } for c in cats]}


class SetupDoneBody(BaseModel):
    done: bool = True


@router.get("/admin/connectors/{connector_id}/people")
def connector_people(connector_id: str, admin: dict = Depends(admin_auth)):
    """Everyone in the admin's org who connected this connector or has a
    per-person rule for it: account, status, last use, and their rule."""
    with db() as con:
        oid = _caller_org(con, admin)
        row = con.run(f"select {_CATALOG_COLS} from kryex.connector_catalog where id = cast(:c as uuid)", c=connector_id)
        if not row:
            raise HTTPException(404, "connector not found")
        cat = _catalog_dict(row[0])
        rows = con.run(
            """select p.user_id::text, p.email, p.status,
                      t.account_label, t.status, t.connected_at, t.last_used_at, t.last_error,
                      coalesce(u.blocked, false), coalesce(u.blocked_tools, '{}'), u.updated_by, u.updated_at,
                      coalesce(u.arg_rules, '[]'::jsonb)
                 from kryex.profiles p
                 left join kryex.user_connector_tokens t on t.user_id = p.user_id and t.connector_id = cast(:c as uuid)
                 left join kryex.user_connector_policy u on u.user_id = p.user_id and u.connector_id = cast(:c as uuid)
                where p.org_id = cast(:o as uuid) and (t.id is not null or u.user_id is not null)
                order by t.last_used_at desc nulls last, p.email""", c=connector_id, o=oid)
        org_enabled, org_denied = _org_policy(con, oid, connector_id)
    iso = lambda v: v.isoformat() if hasattr(v, "isoformat") else v
    return {"connector": {"id": cat["id"], "slug": cat["slug"], "name": cat["name"],
                          "tools": [t["name"] for t in cat["tools"]], "org_enabled": org_enabled, "org_denied": org_denied},
            "people": [{"user_id": r[0], "email": r[1], "account_status": r[2],
                        "connected": r[3] is not None or r[5] is not None, "account_label": r[3] or "",
                        "connection_status": r[4] or "", "connected_at": iso(r[5]), "last_used_at": iso(r[6]),
                        "last_error": r[7] or "", "blocked": bool(r[8]), "blocked_tools": list(r[9] or []),
                        "rule_by": r[10] or "", "rule_at": iso(r[11]), "arg_rules": r[12] or []} for r in rows]}


def _org_member(con, oid: str, user_id: str) -> str:
    row = con.run("select email from kryex.profiles where user_id = cast(:u as uuid) and org_id = cast(:o as uuid)",
                  u=user_id, o=oid)
    if not row:
        raise HTTPException(404, "No such person in your organization")
    return row[0][0] or user_id


@router.post("/admin/connectors/{connector_id}/people/{user_id}/revoke")
def connector_revoke_person(connector_id: str, user_id: str, admin: dict = Depends(admin_auth)):
    """Revoke one person's connection (at the provider too, where supported)."""
    with db() as con:
        oid = _caller_org(con, admin)
        _org_member(con, oid, user_id)
        row = con.run(f"select {_CATALOG_COLS} from kryex.connector_catalog where id = cast(:c as uuid)", c=connector_id)
        if not row:
            raise HTTPException(404, "connector not found")
        r = revoke_connection(con, _catalog_dict(row[0]), user_id, "admin", admin.get("email") or "admin")
    return {"ok": True, **r}


class PersonConnectorRule(BaseModel):
    blocked: bool = False
    blocked_tools: list[str] = []
    revoke: bool = False             # also remove their current connection


@router.post("/admin/connectors/{connector_id}/people/{user_id}/rule")
def connector_person_rule(connector_id: str, user_id: str, body: PersonConnectorRule, admin: dict = Depends(admin_auth)):
    """Turn this connector off for one person, and/or block specific tools for
    them. An empty rule (not blocked, no tools) removes it."""
    with db() as con:
        oid = _caller_org(con, admin)
        email = _org_member(con, oid, user_id)
        row = con.run(f"select {_CATALOG_COLS} from kryex.connector_catalog where id = cast(:c as uuid)", c=connector_id)
        if not row:
            raise HTTPException(404, "connector not found")
        cat = _catalog_dict(row[0])
        known = {t["name"] for t in cat["tools"]}
        tools = sorted({t for t in body.blocked_tools if t in known})
        if not body.blocked and not tools:
            # Removed only when nothing else is set for them (argument rules stay).
            con.run("""delete from kryex.user_connector_policy
                        where user_id = cast(:u as uuid) and connector_id = cast(:c as uuid)
                          and arg_rules = '[]'::jsonb""", u=user_id, c=connector_id)
            con.run("""update kryex.user_connector_policy set blocked = false, blocked_tools = '{}', updated_at = now()
                        where user_id = cast(:u as uuid) and connector_id = cast(:c as uuid)""", u=user_id, c=connector_id)
        else:
            con.run("""insert into kryex.user_connector_policy (user_id, connector_id, blocked, blocked_tools, updated_by)
                       values (cast(:u as uuid), cast(:c as uuid), :b, :t, :by)
                       on conflict (user_id, connector_id) do update
                          set blocked = excluded.blocked, blocked_tools = excluded.blocked_tools,
                              updated_by = excluded.updated_by, updated_at = now()""",
                    u=user_id, c=connector_id, b=bool(body.blocked), t=tools, by=admin.get("email") or "admin")
        policy.audit_event(con, "admin", admin.get("email") or "admin", "connector.person_rule",
                           {"connector": cat["slug"], "user_id": user_id, "user": email,
                            "blocked": bool(body.blocked), "blocked_tools": tools}, org_id=oid)
        revoked = revoke_connection(con, cat, user_id, "admin", admin.get("email") or "admin",
                                    reason="blocked by admin") if body.revoke else {"removed": False, "revoked_at_provider": False}
    return {"ok": True, "blocked": bool(body.blocked), "blocked_tools": tools, **revoked}


class ConnectorArgRulesBody(BaseModel):
    rules: list = []


def _connector_for_admin(con, connector_id: str) -> dict:
    try:
        import uuid as _uuid
        connector_id = str(_uuid.UUID(connector_id))
    except ValueError:
        raise HTTPException(404, "connector not found")
    row = con.run(f"select {_CATALOG_COLS} from kryex.connector_catalog where id = cast(:c as uuid)", c=connector_id)
    if not row:
        raise HTTPException(404, "connector not found")
    return _catalog_dict(row[0])


def _valid_arg_rules(cat: dict, rules: list) -> list:
    from . import arg_rules
    try:
        rules = arg_rules.normalize(rules)
    except ValueError as e:
        raise HTTPException(422, str(e))
    known = {t["name"] for t in cat["tools"]}
    unknown = sorted({r["tool"] for r in rules if r["tool"] != "*"} - known)
    if unknown:
        raise HTTPException(422, f"unknown tool(s): {', '.join(unknown)}")
    return rules


@router.post("/admin/connectors/{connector_id}/arg-rules")
def admin_connector_arg_rules(connector_id: str, body: ConnectorArgRulesBody, admin: dict = Depends(admin_auth)):
    """Org-wide argument rules for a connector: allow / ask / block a tool call
    by what's in its arguments (app/arg_rules.py)."""
    with db() as con:
        oid = _caller_org(con, admin)
        cat = _connector_for_admin(con, connector_id)
        rules = _valid_arg_rules(cat, body.rules)
        con.run("""insert into kryex.org_connector_policy (org_id, connector_id, enabled, denied_tools, arg_rules, updated_by)
                   values (cast(:o as uuid), cast(:c as uuid), true, '{}', cast(:r as jsonb), :by)
                   on conflict (org_id, connector_id) do update
                      set arg_rules = excluded.arg_rules, updated_by = excluded.updated_by, updated_at = now()""",
                o=oid, c=cat["id"], r=json.dumps(rules), by=admin.get("email") or "admin")
        policy.audit_event(con, "admin", admin.get("email") or "admin", "connector.arg_rules",
                           {"connector": cat["slug"], "rules": rules}, org_id=oid)
    return {"ok": True, "rules": rules}


@router.post("/admin/connectors/{connector_id}/people/{user_id}/arg-rules")
def admin_connector_person_arg_rules(connector_id: str, user_id: str, body: ConnectorArgRulesBody,
                                     admin: dict = Depends(admin_auth)):
    """One person's own argument rules for a connector (stricter of theirs and the org's wins)."""
    with db() as con:
        oid = _caller_org(con, admin)
        email = _org_member(con, oid, user_id)
        cat = _connector_for_admin(con, connector_id)
        rules = _valid_arg_rules(cat, body.rules)
        con.run("""insert into kryex.user_connector_policy (user_id, connector_id, blocked, blocked_tools, arg_rules, updated_by)
                   values (cast(:u as uuid), cast(:c as uuid), false, '{}', cast(:r as jsonb), :by)
                   on conflict (user_id, connector_id) do update
                      set arg_rules = excluded.arg_rules, updated_by = excluded.updated_by, updated_at = now()""",
                u=user_id, c=cat["id"], r=json.dumps(rules), by=admin.get("email") or "admin")
        con.run("""delete from kryex.user_connector_policy where user_id = cast(:u as uuid) and connector_id = cast(:c as uuid)
                    and not blocked and blocked_tools = '{}' and arg_rules = '[]'::jsonb""", u=user_id, c=cat["id"])
        policy.audit_event(con, "admin", admin.get("email") or "admin", "connector.person_arg_rules",
                           {"connector": cat["slug"], "user_id": user_id, "user": email, "rules": rules}, org_id=oid)
    return {"ok": True, "rules": rules}


@router.post("/admin/connectors/{connector_id}/setup-done")
def admin_mark_setup_done(connector_id: str, body: SetupDoneBody, admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)
        if not con.run("select 1 from kryex.connector_catalog where id = cast(:c as uuid) and status = 'published'", c=connector_id):
            raise HTTPException(404, "connector not found")
        by = get_current_admin_email(admin)
        con.run("""insert into kryex.org_connector_policy (org_id, connector_id, updated_by, setup_done_at, setup_done_by)
                   values (cast(:o as uuid), cast(:c as uuid), :by, case when :d then now() end, case when :d then :by else '' end)
                   on conflict (org_id, connector_id) do update
                      set setup_done_at = case when :d then now() end,
                          setup_done_by = case when :d then :by else '' end""",
                o=oid, c=connector_id, by=by, d=body.done)
        policy.audit_event(con, "admin", by, "connector.setup_marked", {"connector_id": connector_id, "done": body.done}, org_id=oid)
    return {"ok": True, "done": body.done}


class OrgConnectorPolicyBody(BaseModel):
    enabled: bool = True
    denied_tools: list[str] = []


@router.post("/admin/connectors/{connector_id}/policy")
def admin_set_connector_policy(connector_id: str, body: OrgConnectorPolicyBody, admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)
        if not con.run("select 1 from kryex.connector_catalog where id = cast(:c as uuid) and status = 'published'", c=connector_id):
            raise HTTPException(404, "connector not found")
        denied = sorted({t.strip() for t in body.denied_tools if t.strip()})
        con.run(
            """insert into kryex.org_connector_policy (org_id, connector_id, enabled, denied_tools, updated_by)
               values (cast(:o as uuid), cast(:c as uuid), :e, :d, :by)
               on conflict (org_id, connector_id) do update
                  set enabled = excluded.enabled, denied_tools = excluded.denied_tools,
                      updated_by = excluded.updated_by, updated_at = now()""",
            o=oid, c=connector_id, e=body.enabled, d=denied, by=get_current_admin_email(admin))
        policy.audit_event(con, "admin", get_current_admin_email(admin), "connector.policy_updated",
                           {"connector_id": connector_id, "enabled": body.enabled, "denied_tools": denied}, org_id=oid)
    return {"ok": True, "enabled": body.enabled, "denied_tools": denied}


class CompanyAppBody(BaseModel):
    client_id: str
    client_secret: str | None = None    # None = keep the saved secret
    scopes: str = ""
    install_url: str = ""


def _reauth_org_tokens(con, org_id: str, connector_id: str, reason: str) -> int:
    """People signed in through the company app must sign in again when it
    changes or is removed -- their tokens belong to the old client."""
    rows = con.run("""update kryex.user_connector_tokens set status = 'reauth_required', last_error = :e, updated_at = now()
                       where org_id = cast(:o as uuid) and connector_id = cast(:c as uuid) and auth_ref = 'org'
                         and status = 'active' returning id""", e=reason, o=org_id, c=connector_id)
    return len(rows)


@router.post("/admin/connectors/{connector_id}/company-app")
def admin_set_company_app(connector_id: str, body: CompanyAppBody, admin: dict = Depends(admin_auth)):
    """Use the org's OWN OAuth app for this connector: its people then sign
    in through it (their provider shows the company's app, and the company
    controls it). The secret is sealed under the org's key and never returned."""
    client_id = body.client_id.strip()
    if not client_id or len(client_id) > 300:
        raise HTTPException(400, "client ID is required")
    install_url = body.install_url.strip()
    _check_url(install_url, "install_url")
    with db() as con:
        oid = _caller_org(con, admin)
        crow = con.run(f"select {_CATALOG_COLS} from kryex.connector_catalog where id = cast(:c as uuid) and status = 'published'",
                       c=connector_id)
        if not crow:
            raise HTTPException(404, "connector not found")
        cat = _catalog_dict(crow[0])
        existing = _org_app(con, oid, connector_id)
        secret = body.client_secret
        if secret is not None:
            secret = secret.strip()
            if not secret and cat["auth_kind"] != "mcp":
                raise HTTPException(400, "client secret is required")
        elif not existing:
            raise HTTPException(400, "client secret is required")
        changed = bool(existing) and (existing["client_id"] != client_id or secret is not None)
        if secret is not None:
            blob, wrap = crypto_vault.encrypt_secret(con, oid, {"value": secret})
            con.run(
                """insert into kryex.org_connector_apps
                       (org_id, connector_id, client_id, client_secret_enc, client_secret_wrap_key_id, scopes, install_url, updated_by)
                   values (cast(:o as uuid), cast(:c as uuid), :cid, :b, :w, :s, :iu, :by)
                   on conflict (org_id, connector_id) do update
                      set client_id = excluded.client_id, client_secret_enc = excluded.client_secret_enc,
                          client_secret_wrap_key_id = excluded.client_secret_wrap_key_id, scopes = excluded.scopes,
                          install_url = excluded.install_url, updated_by = excluded.updated_by, updated_at = now()""",
                o=oid, c=connector_id, cid=client_id, b=blob, w=wrap, s=body.scopes.strip(), iu=install_url,
                by=get_current_admin_email(admin))
        else:
            con.run("""update kryex.org_connector_apps
                          set client_id = :cid, scopes = :s, install_url = :iu, updated_by = :by, updated_at = now()
                        where org_id = cast(:o as uuid) and connector_id = cast(:c as uuid)""",
                    o=oid, c=connector_id, cid=client_id, s=body.scopes.strip(), iu=install_url,
                    by=get_current_admin_email(admin))
        n = _reauth_org_tokens(con, oid, connector_id, "your organization changed its sign-in app — reconnect") if changed else 0
        policy.audit_event(con, "admin", get_current_admin_email(admin), "connector.company_app_saved",
                           {"connector_id": connector_id, "client_id": client_id, "secret_changed": secret is not None,
                            "reconnect_needed": n}, org_id=oid)
        app = _org_app(con, oid, connector_id)
    return {"ok": True, "company_app": app, "reconnect_needed": n}


@router.post("/admin/connectors/{connector_id}/company-app/delete")
def admin_delete_company_app(connector_id: str, admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)
        rows = con.run("""delete from kryex.org_connector_apps
                           where org_id = cast(:o as uuid) and connector_id = cast(:c as uuid) returning client_id""",
                       o=oid, c=connector_id)
        if not rows:
            raise HTTPException(404, "no company app set for this connector")
        n = _reauth_org_tokens(con, oid, connector_id, "your organization stopped using its own sign-in app — reconnect")
        policy.audit_event(con, "admin", get_current_admin_email(admin), "connector.company_app_removed",
                           {"connector_id": connector_id, "reconnect_needed": n}, org_id=oid)
    return {"ok": True, "reconnect_needed": n}


# ── platform admins (Kryex staff): /platform/connectors ───────────────────
@router.get("/platform/connectors")
def platform_list_connectors(admin: dict = Depends(platform_admin_auth)):
    with db() as con:
        cats = [_catalog_dict(r) for r in con.run(f"select {_CATALOG_COLS} from kryex.connector_catalog order by name")]
        ready = oauth_broker.platform_app_providers(con)
        users = {str(r[0]): r[1] for r in con.run(
            "select connector_id, count(*) from kryex.user_connector_tokens group by connector_id")}
        incidents = {}
        for r in con.run("""select id, connector_id, code, title, detail, first_seen, last_seen, occurrences,
                                   cardinality(affected_users), notified_at
                              from kryex.connector_incidents where status = 'open' order by last_seen desc"""):
            incidents.setdefault(str(r[1]), []).append({
                "id": r[0], "code": r[2], "title": r[3], "detail": r[4],
                "first_seen": r[5].isoformat() if r[5] else None, "last_seen": r[6].isoformat() if r[6] else None,
                "occurrences": r[7], "users": r[8], "notified": r[9] is not None})
        # Sign-ins started vs finished in the last 7 days: many started and
        # none finished = something blocks people at the provider.
        funnel = {}
        for k, slug, n in con.run("""select kind, payload->>'connector', count(*) from kryex.audit_events
                                      where kind in ('connector.connect_started', 'connector.connected')
                                        and ts > now() - interval '7 days'
                                      group by 1, 2"""):
            funnel.setdefault(slug, {"started": 0, "finished": 0})["started" if k.endswith("started") else "finished"] += n
        for c in cats:
            c["incidents"] = incidents.get(c["id"], [])
            c["signins_7d"] = funnel.get(c["slug"], {"started": 0, "finished": 0})
            c["provider_app_configured"] = _platform_ready(c, ready)
            c["connected_users"] = users.get(c["id"], 0)
            c["callback_url"] = oauth_broker.redirect_uri_for(_callback_key(c))
            if c["auth_kind"] == "mcp":
                conf = c.get("oauth_config") or {}
                c["sign_in"] = mcp_oauth.summary(conf, mcp_oauth.get_client(con, conf.get("issuer") or ""))
    providers = [{"id": k, "label": v["label"], "kind": "provider", "app_configured": k in ready,
                  "callback_url": oauth_broker.redirect_uri_for(k)} for k, v in oauth_broker.OAUTH_PROVIDERS.items()]
    providers += [
        {"id": "mcp", "label": "Automatic — the MCP server's own sign-in", "kind": "mcp", "app_configured": True,
         "callback_url": oauth_broker.redirect_uri_for("mcp")},
        {"id": "custom", "label": "Custom OAuth provider", "kind": "custom", "app_configured": True,
         "callback_url": oauth_broker.redirect_uri_for("custom")},
    ]
    return {"connectors": cats, "providers": providers}


class PlatformConnectorBody(BaseModel):
    id: str | None = None
    slug: str
    name: str
    tagline: str = ""
    description: str = ""
    provider: str
    endpoint: str
    scopes: str = ""
    category: str = ""
    made_by: str = ""
    made_by_url: str = ""
    docs_url: str = ""
    support_url: str = ""
    privacy_url: str = ""
    logo: str | None = None        # data:image/...;base64 URL; "" = remove; omitted = keep current
    install_url: str | None = None  # provider app install page; "" = no install step; omitted = keep current
    status: str = "draft"
    # provider='mcp' (automatic) or 'custom' pick the other sign-in kinds.
    oauth_authorize_url: str = ""      # custom
    oauth_token_url: str = ""          # custom
    oauth_revocation_url: str = ""     # custom, optional
    oauth_token_auth: str = "body"     # custom: body | basic
    oauth_client_id: str | None = None      # custom, or mcp without self-registration; omitted = keep
    oauth_client_secret: str | None = None  # omitted = keep; "" = remove
    user_help: str = ""        # shown in Kryex Code when a sign-in stalls or fails
    admin_setup: str = ""      # provider-side steps for each org's admin


_LOGO_MAX = 200_000   # characters of data: URL (~150 KB image)
_LOGO_PREFIXES = ("data:image/png;base64,", "data:image/jpeg;base64,", "data:image/webp;base64,",
                  "data:image/svg+xml;base64,")


def _check_logo(v: str | None):
    """Only inline image data URLs of known types, size-capped. Shown only
    via <img> (never inlined as markup), where SVG scripts cannot run."""
    if not v:
        return
    if not v.startswith(_LOGO_PREFIXES):
        raise HTTPException(400, "logo must be a PNG, JPEG, WebP or SVG image")
    if len(v) > _LOGO_MAX:
        raise HTTPException(400, "logo is too large — keep it under about 150 KB")
    import base64 as _b64, binascii as _ba
    try:
        _b64.b64decode(v.split(",", 1)[1], validate=True)
    except (_ba.Error, ValueError):
        raise HTTPException(400, "logo data is not valid base64")


def _check_url(u: str, field: str):
    if u and not re.match(r"^https://[^\s]+$", u):
        raise HTTPException(400, f"{field} must be an https:// URL")


@router.post("/platform/connectors")
def platform_upsert_connector(body: PlatformConnectorBody, admin: dict = Depends(platform_admin_auth)):
    slug = body.slug.strip().lower()
    if not _SLUG_RE.match(slug):
        raise HTTPException(400, "slug must be 2-40 chars: lowercase letters, digits, '-'")
    kind = body.provider if body.provider in oauth_broker.CALLBACK_KINDS else "provider"
    if kind == "provider" and body.provider not in oauth_broker.OAUTH_PROVIDERS:
        raise HTTPException(400, f"unknown provider '{body.provider}'")
    if body.status not in ("draft", "published"):
        raise HTTPException(400, "status must be draft|published")
    if not body.name.strip():
        raise HTTPException(400, "name is required")
    err = mcp_client.check_endpoint(body.endpoint, False)
    if err:
        raise HTTPException(400, err["error"])
    _check_logo(body.logo)
    for f in ("made_by_url", "docs_url", "support_url", "privacy_url", "install_url"):
        _check_url((getattr(body, f) or "").strip(), f)
    oauth_config, sign_in = {}, None
    if kind == "custom":
        au, tu, ru = body.oauth_authorize_url.strip(), body.oauth_token_url.strip(), body.oauth_revocation_url.strip()
        if not au or not tu:
            raise HTTPException(400, "custom sign-in needs an authorize URL and a token URL")
        for u, f in ((au, "authorize URL"), (tu, "token URL"), (ru, "revocation URL")):
            _check_url(u, f)
        for u, f in ((tu, "token URL"), (ru, "revocation URL")):
            bad = mcp_client.check_endpoint(u, False) if u else None
            if bad:
                raise HTTPException(400, f"{f}: {bad['error']}")
        if body.oauth_token_auth not in ("body", "basic"):
            raise HTTPException(400, "oauth_token_auth must be body|basic")
        oauth_config = {"authorize_url": au, "token_url": tu, "revocation_url": ru, "token_auth_style": body.oauth_token_auth}
    elif kind == "mcp":
        d = mcp_oauth.discover(body.endpoint.strip())
        if d["ok"]:
            oauth_config = d["config"]
        else:
            sign_in = {"ok": False, "code": d["code"], "message": d["error"]}
    vals = dict(slug=slug, name=body.name.strip(), tagline=body.tagline.strip(), description=body.description.strip(),
                provider=body.provider, endpoint=body.endpoint.strip(), scopes=body.scopes.strip(),
                category=body.category.strip(), made_by=body.made_by.strip(), made_by_url=body.made_by_url.strip(),
                docs_url=body.docs_url.strip(), support_url=body.support_url.strip(),
                privacy_url=body.privacy_url.strip(),
                install_url=None if body.install_url is None else body.install_url.strip(),
                logo=body.logo, status=body.status, auth_kind=kind, oauth_config=json.dumps(oauth_config),
                user_help=body.user_help.strip()[:4000], admin_setup=body.admin_setup.strip()[:4000],
                oauth_client_id=("" if kind == "provider" else
                                 None if body.oauth_client_id is None else body.oauth_client_id.strip()))
    with db() as con:
        clash = con.run("select id from kryex.connector_catalog where slug = :s", s=slug)
        if clash and str(clash[0][0]) != (body.id or ""):
            raise HTTPException(409, f"a connector with slug '{slug}' already exists")
        prev = None
        if body.id:
            p = con.run("select auth_kind, provider, endpoint, oauth_config->>'issuer', oauth_client_id from kryex.connector_catalog "
                        "where id = cast(:c as uuid)", c=body.id)
            prev = p[0] if p else None
            row = con.run(
                """update kryex.connector_catalog
                      set slug=:slug, name=:name, tagline=:tagline, description=:description, provider=:provider,
                          endpoint=:endpoint, scopes=:scopes, category=:category, made_by=:made_by,
                          made_by_url=:made_by_url, docs_url=:docs_url, support_url=:support_url,
                          privacy_url=:privacy_url, install_url=coalesce(cast(:install_url as text), install_url),
                          logo=coalesce(cast(:logo as text), logo),
                          auth_kind=:auth_kind, oauth_config=cast(:oauth_config as jsonb),
                          oauth_client_id=coalesce(cast(:oauth_client_id as text), oauth_client_id),
                          user_help=:user_help, admin_setup=:admin_setup,
                          status=:status, updated_at=now()
                    where id = cast(:id as uuid) returning id""", id=body.id, **vals)
            if not row:
                raise HTTPException(404, "connector not found")
        else:
            row = con.run(
                """insert into kryex.connector_catalog
                       (slug, name, tagline, description, provider, endpoint, scopes, category, made_by,
                        made_by_url, docs_url, support_url, privacy_url, install_url, logo, status, created_by,
                        auth_kind, oauth_config, oauth_client_id, user_help, admin_setup)
                   values (:slug, :name, :tagline, :description, :provider, :endpoint, :scopes, :category,
                           :made_by, :made_by_url, :docs_url, :support_url, :privacy_url, coalesce(cast(:install_url as text), ''),
                           coalesce(cast(:logo as text), ''), :status, :by,
                           :auth_kind, cast(:oauth_config as jsonb), coalesce(cast(:oauth_client_id as text), ''),
                           :user_help, :admin_setup)
                   returning id""", by=admin.get("email", "platform"), **vals)
        cid = str(row[0][0])
        if kind == "provider":
            con.run("update kryex.connector_catalog set oauth_client_secret_enc = null, oauth_client_secret_wrap_key_id = null "
                    "where id = cast(:c as uuid)", c=cid)
        elif body.oauth_client_secret is not None:
            sec = body.oauth_client_secret.strip()
            blob, wrap = crypto_vault.encrypt_secret(con, oauth_broker.PLATFORM_ORG_ID, {"value": sec}) if sec else (None, None)
            con.run("update kryex.connector_catalog set oauth_client_secret_enc = :b, oauth_client_secret_wrap_key_id = :w "
                    "where id = cast(:c as uuid)", b=blob, w=wrap, c=cid)
        cat = _catalog_dict(con.run(f"select {_CATALOG_COLS} from kryex.connector_catalog where id = cast(:c as uuid)", c=cid)[0])
        reconnect = 0
        if prev and (prev[0] != kind or prev[1] != cat["provider"]
                     or (kind == "mcp" and (prev[3] or "") != ((cat.get("oauth_config") or {}).get("issuer") or "") and prev[3])
                     or (kind != "provider" and (prev[4] or "") != (cat.get("oauth_client_id") or ""))):
            # A different sign-in (provider, sign-in server or client) can't
            # use tokens issued by the old one: everyone signed in through
            # Kryex's app reconnects. Company-app tokens aren't affected
            # unless the provider itself changed.
            rows = con.run("""update kryex.user_connector_tokens
                                 set status = 'reauth_required', last_error = 'sign-in for this connector changed — reconnect',
                                     updated_at = now()
                               where connector_id = cast(:c as uuid) and status = 'active'
                                 and (auth_ref <> 'org' or :all) returning id""",
                           c=cid, all=(prev[0] != kind or prev[1] != cat["provider"]))
            reconnect = len(rows)
        if kind == "custom" and not cat.get("oauth_client_id"):
            sign_in = {"ok": False, "code": "no_client", "message": "Enter the client ID of the app you registered with the provider."}
        if kind == "mcp" and oauth_config:
            if cat.get("oauth_client_id"):
                sign_in = {"ok": True, "message": "Sign-in found — using the client you entered.",
                           **mcp_oauth.summary(oauth_config)}
            else:
                # Register Kryex with the server now, so the first person to
                # click Connect doesn't wait for it (and problems show here).
                reg = mcp_oauth.ensure_client(con, oauth_config)
                sign_in = ({"ok": True, "message": ("Kryex registered with " if reg["registered"] else "Kryex is registered with ")
                            + (oauth_config.get("issuer") or "the server") + ".",
                            **mcp_oauth.summary(oauth_config, reg["client"])} if reg["ok"]
                           else {"ok": False, "code": reg["code"], "message": reg["error"],
                                 **mcp_oauth.summary(oauth_config)})
        if not cat["tools"]:
            # Public MCP servers list tools without sign-in -- fill the
            # catalog right away. Servers that need sign-in (GitHub) get
            # their list on the first real connect or "Refresh tools".
            init = mcp_client.initialize(cat["endpoint"], {})
            lt = mcp_client.list_tools(cat["endpoint"], {}, init.get("session_id")) if init["ok"] else init
            if lt.get("ok"):
                _merge_tools(con, cat, lt["tools"])
        policy.audit_event(con, "admin", admin.get("email", "platform"), "platform.connector.upserted",
                           {"connector_id": cid, "slug": slug, "status": body.status, "auth_kind": kind,
                            "reconnect_needed": reconnect},
                           org_id=oauth_broker.PLATFORM_ORG_ID)
    return {"ok": True, "id": cid, "sign_in": sign_in, "reconnect_needed": reconnect}


@router.post("/platform/connectors/{connector_id}/test")
def platform_test_connector(connector_id: str, admin: dict = Depends(platform_admin_auth)):
    """'Test connection': reachability + sign-in setup, and -- when the
    platform admin has connected this connector themselves in Kryex Code --
    a real session, tools/list and one argument-free READ tool with their
    own sign-in. Stores the result as the connector's health."""
    with db() as con:
        crow = con.run(f"select {_CATALOG_COLS} from kryex.connector_catalog where id = cast(:c as uuid)", c=connector_id)
        if not crow:
            raise HTTPException(404, "connector not found")
        cat = _catalog_dict(crow[0])
        apps = oauth_broker.platform_app_providers(con)
        token, note = None, ""
        tok = _token_row(con, admin["user_id"], cat["id"]) if admin.get("user_id") else None
        if tok:
            fresh = _fresh_access_token(con, cat, tok)
            if fresh["ok"]:
                token = fresh
            else:
                note = "Your own connection needs to be reconnected in Kryex Code, so the live call was skipped."
        else:
            note = "Connect it yourself in Kryex Code (Settings → Connectors) to also test a real call."
        res = connector_health.check_connector(con, cat, apps, token=token)
        res["note"] = note
        con.run("update kryex.connector_catalog set health = cast(:h as jsonb) where id = cast(:c as uuid)",
                h=json.dumps(res), c=cat["id"])
        if res["ok"]:
            connector_health.resolve_incidents(con, cat["id"], ("health_check_failed",), by=admin.get("email", "platform"))
    return res


@router.post("/platform/connectors/{connector_id}/incidents/{incident_id}/resolve")
def platform_resolve_incident(connector_id: str, incident_id: int, admin: dict = Depends(platform_admin_auth)):
    with db() as con:
        rows = con.run("""update kryex.connector_incidents set status = 'resolved', resolved_at = now(), resolved_by = :b
                           where id = :i and connector_id = cast(:c as uuid) and status = 'open' returning id""",
                       i=incident_id, c=connector_id, b=admin.get("email", "platform"))
        if not rows:
            raise HTTPException(404, "no open incident with that id")
        policy.audit_event(con, "admin", admin.get("email", "platform"), "platform.connector.incident_resolved",
                           {"connector_id": connector_id, "incident_id": incident_id}, org_id=oauth_broker.PLATFORM_ORG_ID)
    return {"ok": True}


class DiscoverBody(BaseModel):
    endpoint: str


@router.post("/platform/connectors/discover")
def platform_discover_sign_in(body: DiscoverBody, admin: dict = Depends(platform_admin_auth)):
    """'Check sign-in' in the catalog editor: what the MCP server publishes,
    without saving or registering anything."""
    d = mcp_oauth.discover(body.endpoint)
    if not d["ok"]:
        return {"ok": False, "code": d["code"], "message": d["error"]}
    with db() as con:
        client = mcp_oauth.get_client(con, d["config"]["issuer"])
    return {"ok": True, **mcp_oauth.summary(d["config"], client)}


@router.post("/platform/connectors/{connector_id}/delete")
def platform_delete_connector(connector_id: str, admin: dict = Depends(platform_admin_auth)):
    with db() as con:
        row = con.run("delete from kryex.connector_catalog where id = cast(:c as uuid) returning slug", c=connector_id)
        if not row:
            raise HTTPException(404, "connector not found")
        policy.audit_event(con, "admin", admin.get("email", "platform"), "platform.connector.deleted",
                           {"connector_id": connector_id, "slug": row[0][0]}, org_id=oauth_broker.PLATFORM_ORG_ID)
    return {"ok": True}


class PlatformToolTiersBody(BaseModel):
    tiers: dict[str, str] = {}


@router.post("/platform/connectors/{connector_id}/tool-tiers")
def platform_set_tool_tiers(connector_id: str, body: PlatformToolTiersBody, admin: dict = Depends(platform_admin_auth)):
    """Correct a tool's READ/WRITE/ADMIN class. The desktop uses it to decide
    which calls need an approval card in Auto mode."""
    for n, op in body.tiers.items():
        if op not in _OP_CLASSES:
            raise HTTPException(400, f"tiers['{n}'] must be read|write|admin")
    with db() as con:
        row = con.run("select tools from kryex.connector_catalog where id = cast(:c as uuid)", c=connector_id)
        if not row:
            raise HTTPException(404, "connector not found")
        tools = _jsonv(row[0][0], [])
        for t in tools:
            if t.get("name") in body.tiers:
                t["op_class"] = body.tiers[t["name"]]
        con.run("update kryex.connector_catalog set tools = cast(:t as jsonb), updated_at = now() where id = cast(:c as uuid)",
                t=json.dumps(tools), c=connector_id)
        policy.audit_event(con, "admin", admin.get("email", "platform"), "platform.connector.tool_tiers",
                           {"connector_id": connector_id, "tiers": body.tiers}, org_id=oauth_broker.PLATFORM_ORG_ID)
    return {"ok": True, "tools": tools}


@router.post("/platform/connectors/{connector_id}/refresh-tools")
def platform_refresh_tools(connector_id: str, admin: dict = Depends(platform_admin_auth)):
    """Re-lists tools using the CALLING platform admin's own personal
    connection (they connect from Kryex Code like any user). Tools are also
    refreshed automatically on every user's successful connect."""
    if not admin.get("user_id"):
        raise HTTPException(400, "sign in to the console as a person (not the platform token) to refresh tools")
    with db() as con:
        crow = con.run(f"select {_CATALOG_COLS} from kryex.connector_catalog where id = cast(:c as uuid)", c=connector_id)
        if not crow:
            raise HTTPException(404, "connector not found")
        cat = _catalog_dict(crow[0])
        tok = _token_row(con, admin["user_id"], cat["id"])
        if not tok:
            raise HTTPException(409, f"Connect {cat['name']} from Kryex Code (Settings → Connectors) with this account first — its sign-in is used to list the tools.")
        fresh = _fresh_access_token(con, cat, tok)
        if not fresh["ok"]:
            raise HTTPException(409, fresh["error"])
        lst = _list_server_tools(cat, fresh["access_token"], fresh["token_type"])
        if not lst["ok"]:
            raise HTTPException(502, f"tools/list failed: {lst['error']}")
        tools = _merge_tools(con, cat, lst["tools"])
    return {"ok": True, "tools_found": len(tools)}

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
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

from .main import db
from .gateway import license_user
from .admin_api import admin_auth, _caller_org, get_current_admin_email
from .platform_api import platform_admin_auth
from . import policy, crypto_vault, mcp_client, oauth_broker, tool_classifier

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


def _revoke_at_provider(provider: str, client_id: str, client_secret: str, access_token: str) -> bool:
    """Best effort: withdraw the user's authorization at the provider on
    Disconnect, so the next Connect shows the provider's approval screen
    again instead of silently re-using the old consent."""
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
                 "tools, tools_updated_at, created_by, created_at, updated_at")


def _catalog_dict(r) -> dict:
    keys = [k.strip() for k in _CATALOG_COLS.split(",")]
    d = dict(zip(keys, r))
    d["id"] = str(d["id"])
    d["tools"] = _jsonv(d["tools"], [])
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


def _published(con, slug: str) -> dict:
    row = con.run(f"select {_CATALOG_COLS} from kryex.connector_catalog where slug = :s and status = 'published'", s=slug)
    if not row:
        raise HTTPException(404, "connector not found")
    return _catalog_dict(row[0])


def _token_row(con, user_id: str, connector_id: str) -> dict | None:
    row = con.run(
        """select id, org_id, token_enc, account_label, status, last_error, connected_at, last_used_at
             from kryex.user_connector_tokens
            where user_id = cast(:u as uuid) and connector_id = cast(:c as uuid)""",
        u=user_id, c=connector_id)
    if not row:
        return None
    r = row[0]
    return {"id": str(r[0]), "org_id": str(r[1]), "token_enc": r[2], "account_label": r[3],
            "status": r[4], "last_error": r[5],
            "connected_at": r[6].isoformat() if r[6] else None,
            "last_used_at": r[7].isoformat() if r[7] else None}


def _connection_public(tok: dict | None) -> dict:
    if not tok:
        return {"status": "not_connected"}
    return {"status": "connected" if tok["status"] == "active" else "reauth_required",
            "account_label": tok["account_label"], "connected_at": tok["connected_at"],
            "last_used_at": tok["last_used_at"],
            "error": tok["last_error"] if tok["status"] != "active" else None}


def _store_token(con, user_id: str, org_id: str, connector_id: str, token: dict, account_label: str | None):
    blob, wrap = crypto_vault.encrypt_secret(con, org_id, {
        "access_token": token["access_token"], "refresh_token": token.get("refresh_token"),
        "token_type": token.get("token_type") or "Bearer", "expires_at": token.get("expires_at")})
    con.run(
        """insert into kryex.user_connector_tokens
               (user_id, org_id, connector_id, token_enc, token_wrap_key_id, account_label, status, last_error)
           values (cast(:u as uuid), cast(:o as uuid), cast(:c as uuid), :b, :w, coalesce(cast(:al as text), ''), 'active', null)
           on conflict (user_id, connector_id) do update
              set org_id = excluded.org_id, token_enc = excluded.token_enc,
                  token_wrap_key_id = excluded.token_wrap_key_id,
                  account_label = case when cast(:al as text) is null then kryex.user_connector_tokens.account_label
                                       else excluded.account_label end,
                  status = 'active', last_error = null, updated_at = now()""",
        u=user_id, o=org_id, c=connector_id, b=blob, w=wrap, al=account_label)


def _mark_reauth(con, token_id: str, error: str):
    con.run("""update kryex.user_connector_tokens set status = 'reauth_required', last_error = :e, updated_at = now()
               where id = cast(:t as uuid)""", e=(error or "")[:500], t=token_id)


def _fresh_access_token(con, cat: dict, tok: dict) -> dict:
    """{"ok": True, "access_token", "token_type"} or {"ok": False, "error"}.
    Refreshes when the token expires within _REFRESH_SKEW_S and the provider
    gave a refresh_token. GitHub OAuth-app tokens don't expire."""
    if tok["status"] != "active":
        return {"ok": False, "error": "reconnect required"}
    try:
        secret = crypto_vault.decrypt_secret(con, tok["org_id"], tok["token_enc"])
    except crypto_vault.VaultError as e:
        return {"ok": False, "error": f"stored token unreadable: {e}"}
    exp = secret.get("expires_at")
    if exp is None or float(exp) - time.time() > _REFRESH_SKEW_S:
        return {"ok": True, "access_token": secret["access_token"], "token_type": secret.get("token_type") or "Bearer"}
    if not secret.get("refresh_token"):
        _mark_reauth(con, tok["id"], "access token expired and the provider issued no refresh token")
        return {"ok": False, "error": "reconnect required"}
    creds = oauth_broker._kryex_identity_creds(con, cat["provider"])
    if not creds:
        return {"ok": False, "error": "Kryex's app registration for this provider is missing"}
    res = oauth_broker.refresh_token(cat["provider"], creds[0], creds[1], secret["refresh_token"])
    if not res["ok"]:
        _mark_reauth(con, tok["id"], res["error"])
        return {"ok": False, "error": "reconnect required"}
    if not res.get("refresh_token"):
        res["refresh_token"] = secret["refresh_token"]
    _store_token(con, _token_owner(con, tok["id"]), tok["org_id"], cat["id"], res, None)
    return {"ok": True, "access_token": res["access_token"], "token_type": res.get("token_type") or "Bearer"}


def _token_owner(con, token_id: str) -> str:
    return str(con.run("select user_id from kryex.user_connector_tokens where id = cast(:t as uuid)", t=token_id)[0][0])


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
    headers = {"Authorization": f"{token_type} {access_token}"}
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
        "connection": _connection_public(tok),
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
        toks = {str(r[0]): r for r in con.run(
            """select connector_id, id, org_id, token_enc, account_label, status, last_error, connected_at, last_used_at
                 from kryex.user_connector_tokens where user_id = cast(:u as uuid)""", u=uid)}
        ready = {r[0] for r in con.run("select provider from kryex.oauth_platform_apps")}
    out = []
    for c in cats:
        r = toks.get(c["id"])
        tok = None if not r else {
            "id": str(r[1]), "org_id": str(r[2]), "token_enc": r[3], "account_label": r[4], "status": r[5],
            "last_error": r[6], "connected_at": r[7].isoformat() if r[7] else None,
            "last_used_at": r[8].isoformat() if r[8] else None}
        enabled, denied = pol.get(c["id"], (True, []))
        out.append(_user_view(c, enabled, denied, tok, c["provider"] in ready))
    return {"connectors": out}


@router.get("/v1/connectors/{slug}/status")
def my_connector_status(slug: str, user: dict = Depends(license_user)):
    with db() as con:
        cat = _published(con, slug)
        return {"slug": slug, "connection": _connection_public(_token_row(con, user["sub"], cat["id"]))}


@router.post("/v1/connectors/{slug}/connect")
def connect_my_connector(slug: str, user: dict = Depends(license_user)):
    uid = user["sub"]
    with db() as con:
        cat = _published(con, slug)
        org = _user_org(con, uid)
        enabled, _ = _org_policy(con, org, cat["id"])
        if not enabled:
            raise HTTPException(403, {"code": "connector_disabled", "message": f"Your organization has turned off {cat['name']}."})
        creds = oauth_broker._kryex_identity_creds(con, cat["provider"])
        if not creds:
            raise HTTPException(409, {"code": "connector_not_ready", "message": f"{cat['name']} isn't set up yet — contact Kryex support."})
        con.run("delete from kryex.connector_oauth_states where created_at < now() - make_interval(mins => :m)", m=_STATE_TTL_MIN)
        verifier, challenge = oauth_broker._new_pkce_pair()
        state = _STATE_PREFIX + secrets.token_urlsafe(32)
        con.run("""insert into kryex.connector_oauth_states (state, user_id, org_id, connector_id, code_verifier)
                   values (:s, cast(:u as uuid), cast(:o as uuid), cast(:c as uuid), :v)""",
                s=state, u=uid, o=org, c=cat["id"], v=verifier)
        policy.audit_event(con, "user", user.get("email") or uid, "connector.connect_started",
                           {"connector": slug, "user_id": uid}, org_id=org)
    url = oauth_broker.build_authorize_url(cat["provider"], creds[0], state, challenge, cat["scopes"],
                                           extra=_AUTHORIZE_EXTRA.get(cat["provider"]))
    return {"ok": True, "authorize_url": url}


@router.post("/v1/connectors/{slug}/disconnect")
def disconnect_my_connector(slug: str, user: dict = Depends(license_user)):
    uid = user["sub"]
    with db() as con:
        cat = _published(con, slug)
        revoked = False
        tok = _token_row(con, uid, cat["id"])
        creds = oauth_broker._kryex_identity_creds(con, cat["provider"]) if tok else None
        if tok and creds:
            try:
                secret = crypto_vault.decrypt_secret(con, tok["org_id"], tok["token_enc"])
                revoked = _revoke_at_provider(cat["provider"], creds[0], creds[1], secret["access_token"])
            except crypto_vault.VaultError:
                pass
        rows = con.run("""delete from kryex.user_connector_tokens
                          where user_id = cast(:u as uuid) and connector_id = cast(:c as uuid) returning id""",
                       u=uid, c=cat["id"])
        if rows:
            policy.audit_event(con, "user", user.get("email") or uid, "connector.disconnected",
                               {"connector": slug, "user_id": uid, "revoked_at_provider": revoked}, org_id=_user_org(con, uid))
    return {"ok": True, "removed": bool(rows), "revoked_at_provider": revoked}


class ConnectorCallBody(BaseModel):
    tool: str
    arguments: dict = {}
    session_id: str | None = None


@router.post("/v1/connectors/{slug}/call")
def call_my_connector(slug: str, body: ConnectorCallBody, user: dict = Depends(license_user)):
    """Runs one tool as the calling user. Decision order (fail closed):
    published -> org enabled -> user connected -> tool exists -> tool not
    blocked by the org -> fresh token -> execute. Every outcome is audited."""
    uid = user["sub"]
    actor = user.get("email") or uid
    args_hash = hashlib.sha256(json.dumps(body.arguments, sort_keys=True, default=str).encode()).hexdigest()[:16]
    with db() as con:
        cat = _published(con, slug)
        org = _user_org(con, uid)

        def _deny(code: str, reason: str, op_class: str | None = None):
            policy.audit_event(con, "user", actor, "connector.call",
                               {"connector": slug, "tool": body.tool, "decision": "deny", "code": code,
                                "reason": reason, "op_class": op_class, "args_hash": args_hash},
                               org_id=org, session_id=body.session_id)
            return {"decision": "denied", "code": code, "reason": reason}

        enabled, denied = _org_policy(con, org, cat["id"])
        if not enabled:
            return _deny("connector_disabled", f"Your organization has turned off {cat['name']}.")
        tok = _token_row(con, uid, cat["id"])
        if not tok:
            return _deny("not_connected", f"You haven't connected {cat['name']} yet — open Settings → Connectors in Kryex Code and click Connect.")
        fresh = _fresh_access_token(con, cat, tok)
        if not fresh["ok"]:
            return _deny("reauth_required", f"Your {cat['name']} connection needs to be reconnected (Settings → Connectors → Reconnect).")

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
            return _deny("tool_blocked", f"Your organization has blocked '{body.tool}' on {cat['name']}.", op_class)

        headers = {"Authorization": f"{fresh['token_type']} {fresh['access_token']}"}
        started = time.time()
        init = mcp_client.initialize(cat["endpoint"], headers)
        out = (mcp_client.call_tool(cat["endpoint"], headers, init.get("session_id"), body.tool, body.arguments)
               if init["ok"] else init)
        latency_ms = int((time.time() - started) * 1000)
        # A rejected token can come back as a transport 401 (GitHub) or as a
        # JSON-RPC error body -- either way it means "reconnect", never a
        # silent retry and never a generic tool failure.
        if not out["ok"] and _AUTH_REJECTED.search(str(out.get("error", ""))):
            _mark_reauth(con, tok["id"], str(out.get("error"))[:300])
            return _deny("reauth_required", f"{cat['name']} rejected your saved sign-in — reconnect it in Settings → Connectors.", op_class)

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


# ── OAuth callback (dispatched from oauth_broker's shared route) ──────────
def handle_callback(provider: str, code: str, state: str) -> tuple[str, str, bool, int]:
    """(title, message, ok, http_status). Called by
    oauth_broker.oauth_connection_callback for "pc_" states."""
    with db() as con:
        row = con.run(
            """delete from kryex.connector_oauth_states
                where state = :s and created_at > now() - make_interval(mins => :m)
            returning user_id, org_id, connector_id, code_verifier""",
            s=state, m=_STATE_TTL_MIN)
        if not row:
            return ("Link expired", "This sign-in link expired or was already used. Go back to Kryex Code and click Connect again.", False, 400)
        uid, org, cid, verifier = str(row[0][0]), str(row[0][1]), str(row[0][2]), row[0][3]
        crow = con.run(f"select {_CATALOG_COLS} from kryex.connector_catalog where id = cast(:c as uuid)", c=cid)
        if not crow:
            return ("Connector removed", "This connector is no longer available.", False, 404)
        cat = _catalog_dict(crow[0])
        if cat["provider"] != provider:
            return ("Wrong provider", "This sign-in came back from a different provider than expected.", False, 400)
        creds = oauth_broker._kryex_identity_creds(con, provider)
        if not creds:
            return ("Setup error", "Kryex's app registration for this provider is not configured.", False, 500)
        token = oauth_broker.exchange_code(provider, creds[0], creds[1], code, verifier)
        if not token["ok"]:
            return ("Couldn't finish connecting", token["error"], False, 502)
        label = _account_label(provider, token["access_token"])
        _store_token(con, uid, org, cid, token, label)
        # Best effort: refresh the catalog's tool list with this real sign-in
        # so the detail page and agent describe what the server exposes now.
        lst = _list_server_tools(cat, token["access_token"], token.get("token_type") or "Bearer")
        if lst["ok"]:
            _merge_tools(con, cat, lst["tools"])
        email = (con.run("select email from kryex.profiles where user_id = cast(:u as uuid)", u=uid) or [[uid]])[0][0]
        policy.audit_event(con, "user", email, "connector.connected",
                           {"connector": cat["slug"], "user_id": uid, "account_label": label}, org_id=org)
    who = f" as {label}" if label else ""
    return ("Connected", f"{cat['name']} is connected{who}. You can close this tab and return to Kryex Code.", True, 200)


# ── org admins: /admin/connectors ─────────────────────────────────────────
@router.get("/admin/connectors")
def admin_list_connectors(admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)
        cats = [_catalog_dict(r) for r in con.run(
            f"select {_CATALOG_COLS} from kryex.connector_catalog where status = 'published' order by name")]
        pol = {str(r[0]): (bool(r[1]), list(r[2] or [])) for r in con.run(
            "select connector_id, enabled, denied_tools from kryex.org_connector_policy where org_id = cast(:o as uuid)", o=oid)}
        users = {str(r[0]): r[1] for r in con.run(
            """select connector_id, count(*) from kryex.user_connector_tokens
                where org_id = cast(:o as uuid) group by connector_id""", o=oid)}
    return {"connectors": [{
        "id": c["id"], "slug": c["slug"], "name": c["name"], "tagline": c["tagline"], "provider": c["provider"],
        "endpoint": c["endpoint"], "made_by": c["made_by"],
        "tools": [{"name": t["name"], "description": t.get("description", ""), "op_class": t.get("op_class", "admin")} for t in c["tools"]],
        "enabled": pol.get(c["id"], (True, []))[0], "denied_tools": pol.get(c["id"], (True, []))[1],
        "connected_users": users.get(c["id"], 0),
    } for c in cats]}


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


# ── platform admins (Kryex staff): /platform/connectors ───────────────────
@router.get("/platform/connectors")
def platform_list_connectors(admin: dict = Depends(platform_admin_auth)):
    with db() as con:
        cats = [_catalog_dict(r) for r in con.run(f"select {_CATALOG_COLS} from kryex.connector_catalog order by name")]
        ready = {r[0] for r in con.run("select provider from kryex.oauth_platform_apps")}
        users = {str(r[0]): r[1] for r in con.run(
            "select connector_id, count(*) from kryex.user_connector_tokens group by connector_id")}
    for c in cats:
        c["provider_app_configured"] = c["provider"] in ready
        c["connected_users"] = users.get(c["id"], 0)
    providers = [{"id": k, "label": v["label"], "app_configured": k in ready,
                  "callback_url": oauth_broker.redirect_uri_for(k)} for k, v in oauth_broker.OAUTH_PROVIDERS.items()]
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
    status: str = "draft"


def _check_url(u: str, field: str):
    if u and not re.match(r"^https://[^\s]+$", u):
        raise HTTPException(400, f"{field} must be an https:// URL")


@router.post("/platform/connectors")
def platform_upsert_connector(body: PlatformConnectorBody, admin: dict = Depends(platform_admin_auth)):
    slug = body.slug.strip().lower()
    if not _SLUG_RE.match(slug):
        raise HTTPException(400, "slug must be 2-40 chars: lowercase letters, digits, '-'")
    if body.provider not in oauth_broker.OAUTH_PROVIDERS:
        raise HTTPException(400, f"unknown provider '{body.provider}'")
    if body.status not in ("draft", "published"):
        raise HTTPException(400, "status must be draft|published")
    if not body.name.strip():
        raise HTTPException(400, "name is required")
    err = mcp_client.check_endpoint(body.endpoint, False)
    if err:
        raise HTTPException(400, err["error"])
    for f in ("made_by_url", "docs_url", "support_url", "privacy_url"):
        _check_url(getattr(body, f).strip(), f)
    vals = dict(slug=slug, name=body.name.strip(), tagline=body.tagline.strip(), description=body.description.strip(),
                provider=body.provider, endpoint=body.endpoint.strip(), scopes=body.scopes.strip(),
                category=body.category.strip(), made_by=body.made_by.strip(), made_by_url=body.made_by_url.strip(),
                docs_url=body.docs_url.strip(), support_url=body.support_url.strip(),
                privacy_url=body.privacy_url.strip(), status=body.status)
    with db() as con:
        clash = con.run("select id from kryex.connector_catalog where slug = :s", s=slug)
        if clash and str(clash[0][0]) != (body.id or ""):
            raise HTTPException(409, f"a connector with slug '{slug}' already exists")
        if body.id:
            row = con.run(
                """update kryex.connector_catalog
                      set slug=:slug, name=:name, tagline=:tagline, description=:description, provider=:provider,
                          endpoint=:endpoint, scopes=:scopes, category=:category, made_by=:made_by,
                          made_by_url=:made_by_url, docs_url=:docs_url, support_url=:support_url,
                          privacy_url=:privacy_url, status=:status, updated_at=now()
                    where id = cast(:id as uuid) returning id""", id=body.id, **vals)
            if not row:
                raise HTTPException(404, "connector not found")
        else:
            row = con.run(
                """insert into kryex.connector_catalog
                       (slug, name, tagline, description, provider, endpoint, scopes, category, made_by,
                        made_by_url, docs_url, support_url, privacy_url, status, created_by)
                   values (:slug, :name, :tagline, :description, :provider, :endpoint, :scopes, :category,
                           :made_by, :made_by_url, :docs_url, :support_url, :privacy_url, :status, :by)
                   returning id""", by=admin.get("email", "platform"), **vals)
        cid = str(row[0][0])
        cat = _catalog_dict(con.run(f"select {_CATALOG_COLS} from kryex.connector_catalog where id = cast(:c as uuid)", c=cid)[0])
        if not cat["tools"]:
            # Public MCP servers list tools without sign-in -- fill the
            # catalog right away. Servers that need sign-in (GitHub) get
            # their list on the first real connect or "Refresh tools".
            init = mcp_client.initialize(cat["endpoint"], {})
            lt = mcp_client.list_tools(cat["endpoint"], {}, init.get("session_id")) if init["ok"] else init
            if lt.get("ok"):
                _merge_tools(con, cat, lt["tools"])
        policy.audit_event(con, "admin", admin.get("email", "platform"), "platform.connector.upserted",
                           {"connector_id": cid, "slug": slug, "status": body.status}, org_id=oauth_broker.PLATFORM_ORG_ID)
    return {"ok": True, "id": cid}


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

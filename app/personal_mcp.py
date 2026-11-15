"""Personal MCP servers: remote MCP servers a person adds for themselves (individual edition, docs/EDITIONS.md).

  GET    /v1/me/mcp-servers                 the person's servers (never a credential), and whether they may add any
  POST   /v1/me/mcp-servers                 add one {name, url, header_name?, header_value?}; its tools are listed
  PATCH  /v1/me/mcp-servers/{id}            change name / url / credential / status
  POST   /v1/me/mcp-servers/{id}/refresh    list its tools again
  DELETE /v1/me/mcp-servers/{id}            remove it (and its credential)
  POST   /v1/me/mcp-servers/{id}/call       call one of its tools {tool, arguments}

Kept on the server, not the laptop, so the same servers work in Kryex Code and in the web version (like Claude's
connectors). The credential is a header value (an API key or token), encrypted with the person's own data key
(crypto_vault.encrypt_user_secret) and decrypted only for the call; it is never returned by any endpoint.

Only the individual edition (app/editions.py): in an enterprise org every endpoint answers 403 `edition_governed` --
there, admins register MCP servers and grant them (org_api /admin/mcp-connections).

Safety that holds in every case: https only, and every call goes through mcp_client's SSRF check (the address the name
resolves to NOW, so a re-pointed DNS name can't reach Kryex's own network) with redirects refused; at most
MAX_SERVERS servers and CALLS_PER_MINUTE calls a minute per person; the audit log records which tool was called and
whether it worked -- never the arguments or the result.
"""
import json
import re
import time
import uuid
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from .main import db
from .gateway import license_user

router = APIRouter()

MAX_SERVERS = 25
MAX_TOOLS = 300
CALLS_PER_MINUTE = 120
_HEADER_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,99}$")
_FORBIDDEN_HEADERS = {"host", "content-length", "content-type", "accept", "mcp-session-id", "connection",
                      "transfer-encoding", "te", "upgrade", "proxy-authorization", "cookie"}
GOVERNED = {"code": "edition_governed",
            "message": "Your organization's admins manage MCP servers. Ask them to add this one for you."}


class ServerBody(BaseModel):
    name: str | None = None
    url: str | None = None
    header_name: str | None = None
    header_value: str | None = None
    status: str | None = None


class CallBody(BaseModel):
    tool: str
    arguments: dict | None = None


# ── who is asking ─────────────────────────────────────────────────────────────
def _me(con, user: dict) -> tuple[str, str, str]:
    """(user id, email, org id) of the signed-in person."""
    from . import policy as _policy
    uid = str(user["sub"])
    r = con.run("select coalesce(email, ''), coalesce(org_id::text, '') from kryex.profiles where user_id = cast(:u as uuid)",
                u=uid)
    email, org = (r[0][0], r[0][1] or _policy.DEFAULT_ORG) if r else (str(user.get("email") or ""), _policy.DEFAULT_ORG)
    return uid, email, org


def _require_self_serve(con, org_id: str) -> None:
    from . import editions as _editions
    if not _editions.allows(con, org_id, "personal_mcp_servers"):
        raise HTTPException(403, GOVERNED)


# ── validation ────────────────────────────────────────────────────────────────
def _clean_name(v) -> str:
    name = " ".join(str(v or "").split())
    if not 1 <= len(name) <= 60 or any(ord(ch) < 32 for ch in name):
        raise HTTPException(422, "name must be 1-60 characters")
    return name


def _clean_url(v) -> str:
    from . import mcp_client
    url = str(v or "").strip()
    p = urlparse(url)
    if p.scheme != "https" or not p.hostname or len(url) > 2000 or p.username or p.password:
        raise HTTPException(422, "url must be an https:// address (no user name or password in it)")
    bad = mcp_client.check_endpoint(url, allow_insecure=False)
    if bad:
        raise HTTPException(422, f"this address can't be used: {bad['error']}")
    return url


def _clean_header(name, value) -> tuple[str, str]:
    """('', '') for no credential, else a safe header name and value."""
    name, value = str(name or "").strip(), str(value or "")
    if not name and not value:
        return "", ""
    if not _HEADER_NAME.match(name) or name.lower() in _FORBIDDEN_HEADERS:
        raise HTTPException(422, "header_name must be a plain header name such as Authorization or X-API-Key")
    if not value.strip() or len(value) > 4000 or "\r" in value or "\n" in value:
        raise HTTPException(422, "header_value must be 1-4000 characters on one line")
    return name, value


def _host(url: str) -> str:
    try:
        return urlparse(url).hostname or ""
    except Exception:
        return ""


# ── storage ───────────────────────────────────────────────────────────────────
_COLS = "id::text, name, url, auth_kind, header_name, status, tools, tools_fetched_at, last_error, created_at, updated_at"


def _view(r) -> dict:
    tools = r[6] if isinstance(r[6], list) else json.loads(r[6] or "[]")
    return {"id": r[0], "name": r[1], "url": r[2], "has_credential": r[3] == "header", "header_name": r[4],
            # "schema": what the agent needs to call the tool (same field name as personal connectors' tools)
            "status": r[5], "tools": [{"name": t.get("name"), "description": t.get("description", ""),
                                       "schema": t.get("inputSchema") or {"type": "object"}} for t in tools],
            "tool_count": len(tools), "tools_fetched_at": r[7].isoformat() if r[7] else None,
            "last_error": r[8], "created_at": r[9].isoformat() if r[9] else None}


def _row(con, uid: str, sid: str):
    try:
        sid = str(uuid.UUID(str(sid)))
    except ValueError:
        raise HTTPException(404, "No such MCP server")
    r = con.run(f"select {_COLS}, enc_blob from kryex.personal_mcp_servers where id = cast(:i as uuid) and user_id = cast(:u as uuid)",
                i=sid, u=uid)
    if not r:
        raise HTTPException(404, "No such MCP server")
    return r[0]


def _headers(con, uid: str, row) -> dict:
    if row[3] != "header":
        return {}
    from . import crypto_vault
    try:
        secret = crypto_vault.decrypt_user_secret(con, uid, row[11])
    except crypto_vault.VaultError:
        raise HTTPException(409, "This server's saved credential can no longer be read. Enter it again.")
    return {row[4]: secret.get("value", "")}


def _discover(uid: str, sid: str) -> dict:
    """List the server's tools and remember them (or the error). Returns the server's view.
    The network calls run with NO database connection held (the pool is small, and the server is the user's choice:
    a slow one must not tie up connections everyone needs) -- read, let go, call, then a short write."""
    from . import mcp_client
    with db() as con:
        row = _row(con, uid, sid)
        url, headers = row[2], _headers(con, uid, row)
    init = mcp_client.initialize(url, headers, timeout=15)
    out = mcp_client.list_tools(url, headers, init.get("session_id"), timeout=20) if init.get("ok") else init
    with db() as con:
        if out.get("ok"):
            tools = [{"name": str(t.get("name") or "")[:200], "description": str(t.get("description") or "")[:2000],
                      "inputSchema": t.get("inputSchema") if isinstance(t.get("inputSchema"), dict) else {"type": "object"}}
                     for t in (out.get("tools") or [])[:MAX_TOOLS] if t.get("name")]
            con.run("""update kryex.personal_mcp_servers set tools = cast(:t as jsonb), tools_fetched_at = now(),
                              last_error = '', updated_at = now() where id = cast(:i as uuid)""", t=json.dumps(tools), i=row[0])
        else:
            con.run("update kryex.personal_mcp_servers set last_error = :e, updated_at = now() where id = cast(:i as uuid)",
                    e=str(out.get("error") or "could not reach the server")[:500], i=row[0])
        return _view(_row(con, uid, row[0]))


def _audit(con, email: str, org: str, kind: str, payload: dict) -> None:
    from . import policy as _policy
    try:
        _policy.audit_event(con, "user", email, kind, payload, org_id=org)
    except Exception:
        pass


# ── endpoints ─────────────────────────────────────────────────────────────────
@router.get("/v1/me/mcp-servers")
def list_servers(user: dict = Depends(license_user)):
    from . import editions as _editions
    with db() as con:
        uid, _, org = _me(con, user)
        allowed = _editions.allows(con, org, "personal_mcp_servers")
        rows = con.run(f"select {_COLS} from kryex.personal_mcp_servers where user_id = cast(:u as uuid) order by lower(name)",
                       u=uid) if allowed else []
        return {"allowed": allowed, "edition": _editions.for_org(con, org), "max_servers": MAX_SERVERS,
                "servers": [_view(r) for r in rows], **({} if allowed else {"message": GOVERNED["message"]})}


@router.post("/v1/me/mcp-servers")
def add_server(body: ServerBody, user: dict = Depends(license_user)):
    from . import crypto_vault
    with db() as con:
        uid, email, org = _me(con, user)
        _require_self_serve(con, org)
        name, url = _clean_name(body.name), _clean_url(body.url)
        hname, hval = _clean_header(body.header_name, body.header_value)
        n = con.run("select count(*) from kryex.personal_mcp_servers where user_id = cast(:u as uuid)", u=uid)[0][0]
        if int(n) >= MAX_SERVERS:
            raise HTTPException(409, f"You can add up to {MAX_SERVERS} MCP servers. Remove one first.")
        if con.run("select 1 from kryex.personal_mcp_servers where user_id = cast(:u as uuid) and lower(name) = lower(:n)",
                   u=uid, n=name):
            raise HTTPException(409, "You already have an MCP server with that name.")
        blob, key_id = (crypto_vault.encrypt_user_secret(con, uid, {"value": hval}) if hname else (None, ""))
        sid = con.run("""insert into kryex.personal_mcp_servers (user_id, name, url, auth_kind, header_name, enc_blob, wrap_key_id)
                         values (cast(:u as uuid), :n, :url, :k, :h, :b, :w) returning id::text""",
                      u=uid, n=name, url=url, k="header" if hname else "none", h=hname, b=blob, w=key_id)[0][0]
        _audit(con, email, org, "personal_mcp.added", {"server_id": sid, "name": name, "host": _host(url),
                                                       "has_credential": bool(hname)})
    return _discover(uid, sid)                          # network: no connection held


@router.patch("/v1/me/mcp-servers/{sid}")
def update_server(sid: str, body: ServerBody, user: dict = Depends(license_user)):
    from . import crypto_vault
    with db() as con:
        uid, email, org = _me(con, user)
        _require_self_serve(con, org)
        row = _row(con, uid, sid)
        sets, params = [], {"i": row[0]}
        if body.name is not None:
            name = _clean_name(body.name)
            if con.run("""select 1 from kryex.personal_mcp_servers where user_id = cast(:u as uuid) and lower(name) = lower(:n)
                           and id <> cast(:i as uuid)""", u=uid, n=name, i=row[0]):
                raise HTTPException(409, "You already have an MCP server with that name.")
            sets.append("name = :n"); params["n"] = name
        if body.url is not None:
            sets.append("url = :url"); params["url"] = _clean_url(body.url)
        if body.header_name is not None or body.header_value is not None:
            hname, hval = _clean_header(body.header_name, body.header_value)
            if hname:
                blob, key_id = crypto_vault.encrypt_user_secret(con, uid, {"value": hval})
                sets += ["auth_kind = 'header'", "header_name = :h", "enc_blob = :b", "wrap_key_id = :w"]
                params.update(h=hname, b=blob, w=key_id)
            else:
                sets += ["auth_kind = 'none'", "header_name = ''", "enc_blob = null", "wrap_key_id = ''"]
        if body.status is not None:
            if body.status not in ("active", "disabled"):
                raise HTTPException(422, "status must be active or disabled")
            sets.append("status = :s"); params["s"] = body.status
        if sets:
            con.run(f"update kryex.personal_mcp_servers set {', '.join(sets)}, updated_at = now() where id = cast(:i as uuid)",
                    **params)
            _audit(con, email, org, "personal_mcp.changed", {"server_id": row[0], "fields": sorted(
                k for k, v in body.model_dump().items() if v is not None and k != "header_value")})
        row = _row(con, uid, sid)
        if not (body.url is not None or body.header_name is not None or body.header_value is not None):
            return _view(row)
    return _discover(uid, row[0])                       # network: no connection held


@router.post("/v1/me/mcp-servers/{sid}/refresh")
def refresh_server(sid: str, user: dict = Depends(license_user)):
    with db() as con:
        uid, _, org = _me(con, user)
        _require_self_serve(con, org)
        sid = _row(con, uid, sid)[0]
    return _discover(uid, sid)                          # network: no connection held


@router.delete("/v1/me/mcp-servers/{sid}")
def remove_server(sid: str, user: dict = Depends(license_user)):
    with db() as con:
        uid, email, org = _me(con, user)
        row = _row(con, uid, sid)                       # anyone may remove their own, whatever their edition
        con.run("delete from kryex.personal_mcp_servers where id = cast(:i as uuid)", i=row[0])
        _audit(con, email, org, "personal_mcp.removed", {"server_id": row[0], "name": row[1], "host": _host(row[2])})
        return {"ok": True}


@router.post("/v1/me/mcp-servers/{sid}/call")
def call_server_tool(sid: str, body: CallBody, user: dict = Depends(license_user)):
    from . import mcp_client
    from .free_guard import _bump, _MIN
    with db() as con:
        uid, email, org = _me(con, user)
        _require_self_serve(con, org)
        row = _row(con, uid, sid)
        if row[5] != "active":
            raise HTTPException(409, "This MCP server is switched off. Switch it on in Settings > Connectors.")
        tools = row[6] if isinstance(row[6], list) else json.loads(row[6] or "[]")
        if body.tool not in {t.get("name") for t in tools}:
            raise HTTPException(404, f"'{body.tool}' isn't one of this server's tools. Refresh its tools and try again.")
        n = _bump(con, [(f"pmcp:{uid}", _MIN)]).get(f"pmcp:{uid}", 0)
        if n > CALLS_PER_MINUTE:
            raise HTTPException(429, {"code": "rate_limited", "message": "Too many MCP calls this minute. Please wait a moment."})
        headers = _headers(con, uid, row)
    # The call itself runs with NO database connection held (a slow server must not tie up the small pool).
    started = time.monotonic()
    init = mcp_client.initialize(row[2], headers, timeout=15)
    out = (mcp_client.call_tool(row[2], headers, init.get("session_id"), body.tool, body.arguments or {}, timeout=60)
           if init.get("ok") else init)
    ms = int((time.monotonic() - started) * 1000)
    with db() as con:
        _audit(con, email, org, "personal_mcp.call", {"server_id": row[0], "server": row[1], "tool": body.tool,
                                                      "ok": bool(out.get("ok")), "is_error": bool(out.get("is_error")),
                                                      "ms": ms})
    if not out.get("ok"):
        return {"ok": False, "error": str(out.get("error") or "the MCP server could not be reached")[:1000]}
    return {"ok": True, "content": out.get("content") or [], "is_error": bool(out.get("is_error"))}

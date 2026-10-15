"""Each person signs in with their own account to a data source registered on
the Connections page. Two kinds, chosen by the admin per connection:

  oauth        Databricks (auth_method "user_oauth"): the person signs in to
               the workspace in the browser through the org's OAuth app.
  credentials  any database (Postgres / MySQL family) and Datadog
               (auth_method "per_person"): the person types their OWN login
               (database user + password, or their Datadog API + application
               key) on a Kryex page; it is tested, then stored encrypted.

People manage these in Kryex Code > Settings > Connectors ("From your
organization": /v1/connection-signins); a call made before signing in also
returns the one-time link.

The admin still registers the connection, grants access and sets the rules;
what changes is WHOSE identity runs each call: the person's own, so the data
platform's own permissions apply on top of Kryex's grants and rules.

  1. A governed call from someone not signed in yet is answered with
     decision "denied", code "signin_required" and a one-time link
     (/connections/signin/start?s=...), valid 15 minutes, bound to that
     person and that connection.
  2. The link sends them to the workspace's own sign-in (OAuth authorization
     code + PKCE) with the org's OAuth app (client id + secret, stored
     encrypted on the connection).
  3. The callback (/connections/signin/callback) stores their token
     encrypted under the org's data key; the next call runs as them.
     Tokens refresh by themselves; a refused refresh asks them to sign in again.

Admins see who is signed in and can sign a person out (org_api).
"""
import base64
import hashlib
import html as _html
import json
import secrets
import time

import requests
from fastapi import APIRouter, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse

from .main import db
from . import crypto_vault, oauth_broker

router = APIRouter()

# What each person supplies, by connection type, for auth_method "per_person".
PERSON_FIELDS = {
    "datadog": (("api_key", "Datadog API key", True), ("app_key", "Datadog application key", True)),
    "_db": (("user", "Database user", False), ("password", "Password", True)),
}


def person_mode(ctype: str, creds: dict) -> str | None:
    """'oauth' | 'credentials' | None (a shared, org-level login)."""
    from . import policy
    m = (creds or {}).get("auth_method")
    if ctype == "databricks":
        return "oauth" if m == "user_oauth" else None
    if m == "per_person" and (ctype == "datadog" or ctype in policy.DB_FAMILIES):
        return "credentials"
    return None


def person_fields(ctype: str):
    return PERSON_FIELDS["datadog"] if ctype == "datadog" else PERSON_FIELDS["_db"]

_TTL_MIN = 15
_SKEW_S = 120
_SCOPES = "all-apis offline_access"


def redirect_uri() -> str:
    return f"{oauth_broker.redirect_base_url()}/connections/signin/callback"


def _start_url(state: str) -> str:
    return f"{oauth_broker.redirect_base_url()}/connections/signin/start?s={state}"


def _pkce() -> tuple[str, str]:
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(40)).decode().rstrip("=")
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    return verifier, challenge


def _token_row(con, cid: str, uid: str):
    r = con.run("""select token_enc, status, expires_at, org_id::text, account_label
                     from kryex.user_connection_tokens
                    where connection_id = cast(:c as uuid) and user_id = cast(:u as uuid)""", c=cid, u=uid)
    return r[0] if r else None


def new_signin_link(con, cid: str, uid: str, org_id: str) -> str:
    con.run("delete from kryex.connection_signin_states where created_at < now() - interval '15 minutes'")
    state = "cs_" + secrets.token_urlsafe(32)
    verifier, _ = _pkce()
    con.run("""insert into kryex.connection_signin_states (state, connection_id, user_id, org_id, code_verifier)
               values (:s, cast(:c as uuid), cast(:u as uuid), cast(:o as uuid), :v)""",
            s=state, c=cid, u=uid, o=org_id, v=verifier)
    return _start_url(state)


def _refresh(creds: dict, refresh_token: str) -> dict:
    try:
        r = requests.post(f"https://{creds['host']}/oidc/v1/token",
                          auth=(creds.get("client_id", ""), creds.get("client_secret", "")),
                          data={"grant_type": "refresh_token", "refresh_token": refresh_token},
                          timeout=20)
    except Exception as e:
        return {"ok": False, "error": f"could not reach {creds.get('host')}: {type(e).__name__}", "transient": True}
    if r.status_code != 200:
        return {"ok": False, "error": f"sign-in refresh refused (HTTP {r.status_code})"}
    try:
        b = r.json()
        return {"ok": True, "access_token": b["access_token"],
                "refresh_token": b.get("refresh_token") or refresh_token,
                "expires_in": int(b.get("expires_in") or 3600)}
    except Exception:
        return {"ok": False, "error": "sign-in refresh returned no token"}


def _store(con, cid: str, uid: str, org_id: str, tok: dict, label: str | None = None):
    blob, _ = crypto_vault.encrypt_secret(con, org_id, {"access_token": tok["access_token"],
                                                       "refresh_token": tok.get("refresh_token") or ""})
    con.run("""insert into kryex.user_connection_tokens
                   (user_id, connection_id, org_id, token_enc, account_label, expires_at, status, last_error)
               values (cast(:u as uuid), cast(:c as uuid), cast(:o as uuid), :b, :l,
                       now() + make_interval(secs => :ttl), 'active', '')
               on conflict (user_id, connection_id) do update
                  set token_enc = excluded.token_enc, expires_at = excluded.expires_at, status = 'active',
                      last_error = '', updated_at = now(),
                      account_label = case when :l = '' then kryex.user_connection_tokens.account_label
                                           else excluded.account_label end""",
            u=uid, c=cid, o=org_id, b=blob, l=label or "", ttl=int(tok.get("expires_in") or 3600))


def _store_login(con, cid: str, uid: str, org_id: str, values: dict, label: str):
    blob, _ = crypto_vault.encrypt_secret(con, org_id, {"login": values})
    con.run("""insert into kryex.user_connection_tokens
                   (user_id, connection_id, org_id, token_enc, account_label, expires_at, status, last_error)
               values (cast(:u as uuid), cast(:c as uuid), cast(:o as uuid), :b, :l, null, 'active', '')
               on conflict (user_id, connection_id) do update
                  set token_enc = excluded.token_enc, expires_at = null, status = 'active', last_error = '',
                      account_label = excluded.account_label, updated_at = now()""",
            u=uid, c=cid, o=org_id, b=blob, l=label[:200])


def _need_signin(con, cid, uid, org_id, again: bool) -> dict:
    return {"ok": False, "signin_url": new_signin_link(con, cid, uid, org_id),
            "reason": ("your sign-in to this connection expired or was refused; sign in again" if again
                       else "this connection runs as each person's own account; sign in first")}


def user_creds(con, cid: str, uid: str, org_id: str, creds: dict, ctype: str = "databricks") -> dict:
    """The connection's credentials as this person: {"ok": True, "creds": {...}}
    (an access token in place of the org app), or {"ok": False, "signin_url",
    "reason"} when they need to sign in (first use, or a refused refresh)."""
    row = _token_row(con, cid, uid)
    if person_mode(ctype, creds) == "credentials":
        if row and row[1] == "active":
            try:
                login = crypto_vault.decrypt_secret(con, org_id, row[0]).get("login") or {}
            except crypto_vault.VaultError:
                login = {}
            if login:
                return {"ok": True, "creds": {**creds, **login}}
        return _need_signin(con, cid, uid, org_id, bool(row))
    if row and row[1] == "active":
        try:
            tok = crypto_vault.decrypt_secret(con, org_id, row[0])
        except crypto_vault.VaultError:
            tok = None
        if tok:
            fresh = row[2] is not None and row[2].timestamp() > time.time() + _SKEW_S
            if not fresh and tok.get("refresh_token"):
                rr = _refresh(creds, tok["refresh_token"])
                if rr["ok"]:
                    _store(con, cid, uid, org_id, rr)
                    tok = rr
                    fresh = True
                elif rr.get("transient"):
                    return {"ok": False, "error": rr["error"]}
                else:
                    con.run("""update kryex.user_connection_tokens set status = 'reauth', last_error = :e, updated_at = now()
                                where connection_id = cast(:c as uuid) and user_id = cast(:u as uuid)""",
                            e=rr["error"], c=cid, u=uid)
            if fresh:
                return {"ok": True, "creds": {**creds, "auth_method": "pat", "token": tok["access_token"]}}
    return _need_signin(con, cid, uid, org_id, bool(row))


def peek_creds(con, cid: str, uid: str, org_id: str, creds: dict, ctype: str):
    """The person's own login, if they have one saved -- no sign-in link, no
    refresh (used only to read the database catalog, e.g. view definitions)."""
    if person_mode(ctype, creds) != "credentials":
        return None
    row = _token_row(con, cid, uid)
    if not row or row[1] != "active":
        return None
    try:
        login = crypto_vault.decrypt_secret(con, org_id, row[0]).get("login") or {}
    except crypto_vault.VaultError:
        return None
    return {**creds, **login} if login else None


def mark_rejected(con, cid: str, uid: str, error: str):
    """The platform refused the person's token (revoked, user removed): ask them to sign in again."""
    con.run("""update kryex.user_connection_tokens set status = 'reauth', last_error = :e, updated_at = now()
                where connection_id = cast(:c as uuid) and user_id = cast(:u as uuid)""",
            e=error[:300], c=cid, u=uid)


# ── Browser side ─────────────────────────────────────────────────────────────
def _page(title: str, message: str, ok: bool, status: int = 200) -> HTMLResponse:
    color = "#3ecf8e" if ok else "#ff6b6b"
    return HTMLResponse(f"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{_html.escape(title)} · Kryex</title><style>
body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0b0f17;color:#e6ebf5;font:15px/1.5 system-ui,sans-serif;padding:16px;box-sizing:border-box}}
.c{{max-width:440px;text-align:center;background:#10151f;border:1px solid #1a2233;border-radius:14px;padding:32px 28px}}
.d{{width:44px;height:44px;border-radius:50%;margin:0 auto 14px;display:flex;align-items:center;justify-content:center;font-size:22px;background:{color}22;color:{color}}}
h1{{font-size:19px;margin:0 0 8px}}p{{margin:0;color:#aab4c6}}</style></head>
<body><div class="c"><div class="d">{"&#10003;" if ok else "&#10005;"}</div><h1>{_html.escape(title)}</h1><p>{_html.escape(message)}</p></div></body></html>""",
                        status_code=status)


@router.get("/connections/signin/start")
def signin_start(s: str = Query(default="")):
    with db() as con:
        row = con.run("""select st.connection_id::text, st.org_id::text, st.code_verifier, c.credentials, c.name, c.status, c.type
                           from kryex.connection_signin_states st
                           join kryex.connections c on c.id = st.connection_id
                          where st.state = :s and st.created_at > now() - interval '15 minutes'""", s=s)
        if not row:
            return _page("Link expired", "This sign-in link expired or was already used. Open Settings → Connectors in Kryex Code and click Connect again.", False, 400)
        cid, oid, verifier, creds, name, status, ctype = row[0]
        if status != "active":
            return _page("Connection disabled", f"{name} is disabled by your admin.", False, 400)
        creds = crypto_vault.open_creds(con, oid, creds or {})
        if person_mode(ctype, creds) == "credentials":
            return _login_form(s, name, ctype, creds)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    from urllib.parse import urlencode
    url = f"https://{creds.get('host')}/oidc/v1/authorize?" + urlencode({
        "client_id": creds.get("client_id", ""), "redirect_uri": redirect_uri(), "response_type": "code",
        "scope": _SCOPES, "state": s, "code_challenge": challenge, "code_challenge_method": "S256"})
    return RedirectResponse(url, status_code=302)


def _login_form(state: str, name: str, ctype: str, creds: dict, error: str = "", values: dict | None = None,
                status: int = 200) -> HTMLResponse:
    values = values or {}
    where = (f"api.{creds.get('site') or 'datadoghq.com'}" if ctype == "datadog"
             else f"{creds.get('host')}{'/' + creds['database'] if creds.get('database') else ''}")
    fields = "".join(
        f"""<label>{_html.escape(label)}<input name="{k}" type="{'password' if secret else 'text'}" required
               autocomplete="{'off' if secret else 'username'}" value="{'' if secret else _html.escape(str(values.get(k, '')))}"></label>"""
        for k, label, secret in person_fields(ctype))
    err = f'<div class="e">{_html.escape(error)}</div>' if error else ""
    return HTMLResponse(f"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in to {_html.escape(name)} · Kryex</title><style>
body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0b0f17;color:#e6ebf5;font:15px/1.5 system-ui,sans-serif;padding:16px;box-sizing:border-box}}
form{{width:100%;max-width:420px;background:#10151f;border:1px solid #1a2233;border-radius:14px;padding:28px 26px;display:flex;flex-direction:column;gap:14px}}
h1{{font-size:19px;margin:0}}p{{margin:0;color:#aab4c6;font-size:13.5px}}label{{display:flex;flex-direction:column;gap:6px;font-size:13px;color:#aab4c6}}
input{{background:#0b0f17;border:1px solid #2a3448;border-radius:9px;color:#e6ebf5;padding:10px 12px;font:inherit}}input:focus{{outline:none;border-color:#7aa7ff}}
button{{background:#7aa7ff;color:#0b0f17;border:0;border-radius:9px;padding:11px;font:inherit;font-weight:600;cursor:pointer}}
.e{{background:#ff6b6b1f;color:#ff8a8f;border-radius:9px;padding:9px 12px;font-size:13px}}code{{color:#e6ebf5}}</style></head>
<body><form method="post" action="/connections/signin/submit"><h1>Sign in to {_html.escape(name)}</h1>
<p>Your organization set this connection to use each person's own login for <code>{_html.escape(where)}</code>. Kryex tests it, stores it encrypted, and your agent's queries then run as you. Your admin's access rules still apply.</p>
{err}<input type="hidden" name="s" value="{_html.escape(state)}">{fields}<button type="submit">Sign in</button></form></body></html>""",
                        status_code=status)


@router.post("/connections/signin/submit")
async def signin_submit(request: Request):
    # A plain urlencoded form, parsed here (no python-multipart dependency);
    # the database and the login test run off the event loop.
    from urllib.parse import parse_qs
    from starlette.concurrency import run_in_threadpool
    raw = (await request.body())[:20000].decode("utf-8", "replace")
    form = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
    return await run_in_threadpool(_submit, form)


def _submit(form: dict) -> HTMLResponse:
    state = str(form.get("s") or "")
    with db() as con:
        row = con.run("""select st.connection_id::text, st.user_id::text, st.org_id::text, st.attempts,
                                c.credentials, c.name, c.type, c.status
                           from kryex.connection_signin_states st join kryex.connections c on c.id = st.connection_id
                          where st.state = :s and st.created_at > now() - interval '15 minutes'""", s=state)
        if not row:
            return _page("Link expired", "This sign-in link expired or was already used. Open Settings → Connectors in Kryex Code and click Connect again.", False, 400)
        cid, uid, oid, attempts, creds, name, ctype, status = row[0]
        creds = crypto_vault.open_creds(con, oid, creds or {})
        if status != "active" or person_mode(ctype, creds) != "credentials":
            return _page("Not available", f"{name} doesn't take a personal login right now.", False, 400)
        if attempts >= 5:
            con.run("delete from kryex.connection_signin_states where state = :s", s=state)
            return _page("Too many attempts", "Open Settings → Connectors in Kryex Code and click Connect to try again.", False, 429)
        values = {k: str(form.get(k) or "").strip() for k, _l, _s in person_fields(ctype)}
        if not all(values.values()):
            return _login_form(state, name, ctype, creds, "Fill in every field.", values, 400)
        con.run("update kryex.connection_signin_states set attempts = attempts + 1 where state = :s", s=state)
    trial = {**creds, **values}
    if ctype == "datadog":
        from . import data_sources
        t = data_sources.datadog_test(trial)
        label = f"API key …{values['api_key'][-4:]}"
    else:
        from . import policy
        t = policy.db_test(ctype, trial)
        label = values["user"]
    if not t.get("ok"):
        return _login_form(state, name, ctype, creds, f"That login didn't work: {str(t.get('error') or 'refused')[:200]}", values, 400)
    with db() as con:
        gone = con.run("delete from kryex.connection_signin_states where state = :s returning 1", s=state)
        if not gone:
            return _page("Link expired", "This sign-in link was already used.", False, 400)
        _store_login(con, cid, uid, oid, values, label)
        from . import policy as _policy
        email = (con.run("select email from kryex.profiles where user_id = cast(:u as uuid)", u=uid) or [[""]])[0][0]
        _policy.audit_event(con, "user", email or uid, "connection.signed_in",
                            {"connection_id": cid, "connection": name, "account": label}, org_id=oid)
    return _page("Signed in", f"You're signed in to {name} as {label}. Go back to Kryex Code; it updates by itself.", True)


def _account_label(host: str, access_token: str) -> str:
    try:
        r = requests.get(f"https://{host}/api/2.0/preview/scim/v2/Me",
                         headers={"Authorization": f"Bearer {access_token}"}, timeout=10)
        if r.status_code == 200:
            return str(r.json().get("userName") or "")[:200]
    except Exception:
        pass
    return ""


@router.get("/connections/signin/callback")
def signin_callback(code: str = Query(default=""), state: str = Query(default=""),
                    error: str = Query(default=""), error_description: str = Query(default="")):
    if error:
        return _page("Sign-in cancelled", error_description or error, False, 400)
    if not code or not state:
        return _page("Missing information", "The sign-in didn't send back an authorization code.", False, 400)
    with db() as con:
        row = con.run("""delete from kryex.connection_signin_states
                          where state = :s and created_at > now() - interval '15 minutes'
                          returning connection_id::text, user_id::text, org_id::text, code_verifier""", s=state)
        if not row:
            return _page("Link expired", "This sign-in link expired or was already used. Ask your agent to try again.", False, 400)
        cid, uid, oid, verifier = row[0]
        c = con.run("select credentials, name from kryex.connections where id = cast(:c as uuid)", c=cid)
        if not c:
            return _page("Connection not found", "This connection no longer exists.", False, 404)
        creds = crypto_vault.open_creds(con, oid, c[0][0] or {})
        name = c[0][1]
        try:
            r = requests.post(f"https://{creds['host']}/oidc/v1/token",
                              auth=(creds.get("client_id", ""), creds.get("client_secret", "")),
                              data={"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri(),
                                    "code_verifier": verifier}, timeout=20)
        except Exception as e:
            return _page("Couldn't finish signing in", f"Could not reach the workspace ({type(e).__name__}).", False, 502)
        if r.status_code != 200:
            detail = ""
            try:
                detail = r.json().get("error_description") or r.json().get("error") or ""
            except Exception:
                pass
            return _page("Couldn't finish signing in", f"The workspace refused the sign-in (HTTP {r.status_code}){': ' + detail if detail else ''}.", False, 502)
        try:
            b = r.json()
            tok = {"access_token": b["access_token"], "refresh_token": b.get("refresh_token") or "",
                   "expires_in": int(b.get("expires_in") or 3600)}
        except Exception:
            return _page("Couldn't finish signing in", "The workspace returned no token.", False, 502)
        label = _account_label(creds["host"], tok["access_token"])
        _store(con, cid, uid, oid, tok, label)
        from . import policy as _policy
        email = (con.run("select email from kryex.profiles where user_id = cast(:u as uuid)", u=uid) or [[""]])[0][0]
        _policy.audit_event(con, "user", email or uid, "connection.signed_in",
                            {"connection_id": cid, "connection": name, "account": label}, org_id=oid)
    return _page("Signed in", f"You're signed in to {name}{' as ' + label if label else ''}. Go back to Kryex Code and ask your agent to continue.", True)


def signins(con, cid: str) -> list:
    rows = con.run("""select t.user_id::text, p.email, t.account_label, t.status, t.updated_at::text, t.last_error
                        from kryex.user_connection_tokens t join kryex.profiles p on p.user_id = t.user_id
                       where t.connection_id = cast(:c as uuid) order by p.email""", c=cid)
    return [{"user_id": r[0], "email": r[1], "account": r[2], "status": r[3], "updated_at": r[4],
             "error": r[5]} for r in rows]


def sign_out(con, cid: str, uid: str) -> bool:
    return bool(con.run("""delete from kryex.user_connection_tokens
                            where connection_id = cast(:c as uuid) and user_id = cast(:u as uuid) returning 1""",
                        c=cid, u=uid))


def sign_out_all(con, cid: str) -> int:
    return len(con.run("delete from kryex.user_connection_tokens where connection_id = cast(:c as uuid) returning 1", c=cid))


def _target(ctype: str, creds: dict) -> str:
    if ctype == "datadog":
        return f"api.{creds.get('site') or 'datadoghq.com'}"
    host = creds.get("host") or ""
    return f"{host}{'/' + creds['database'] if creds.get('database') else ''}"


def my_signins(con, uid: str, only_cid: str | None = None) -> list:
    """Connections in the person's org that run as each person's own account and
    that they have access to, with their own sign-in status."""
    from . import policy
    org = con.run("select org_id::text from kryex.profiles where user_id = cast(:u as uuid)", u=uid)
    if not org or not org[0][0]:
        return []
    oid = org[0][0]
    rows = con.run("""select c.id::text, c.name, c.description, c.type, c.credentials, c.created_at::text
                        from kryex.connections c
                       where c.org_id = cast(:o as uuid) and c.status = 'active'
                         and c.credentials->>'auth_method' in ('user_oauth', 'per_person')
                         and (:only = '' or c.id = cast(nullif(:only, '') as uuid))
                       order by c.name""", o=oid, only=only_cid or "")
    out = []
    for cid, name, desc, ctype, creds, created in rows:
        creds = creds or {}
        mode = person_mode(ctype, creds)
        if not mode:
            continue
        if policy._resolve_from_rows(policy._grants_for(con, uid, cid), "read")["capability"] == "none":
            continue
        tok = con.run("""select status, account_label, updated_at::text from kryex.user_connection_tokens
                          where connection_id = cast(:c as uuid) and user_id = cast(:u as uuid)""", c=cid, u=uid)
        st = "not_connected" if not tok else ("connected" if tok[0][0] == "active" else "reauth_required")
        tools = con.run("""select tool_name, description, op_class, org_policy from kryex.connection_tools
                            where connection_id = cast(:c as uuid) and status = 'active' order by tool_name""", c=cid)
        out.append({
            "id": cid, "name": name, "description": desc or "", "type": ctype, "mode": mode,
            "target": _target(ctype, creds), "added_at": created,
            "tools": [{"name": t[0], "description": t[1], "op_class": t[2] if t[2] in ("read", "write", "admin") else "read",
                       "blocked": t[3] == "blocked"} for t in tools],
            "connection": {"status": st, "account_label": tok[0][1] if tok else "",
                           "connected_at": tok[0][2] if tok else None},
        })
    return out


# ── Kryex Code: Settings > Connectors, "From your organization" ─────────────
from fastapi import Depends, HTTPException  # noqa: E402
from .gateway import license_user  # noqa: E402


def _uuid_or_404(cid: str) -> str:
    import uuid as _uuid
    try:
        return str(_uuid.UUID(cid))
    except ValueError:
        raise HTTPException(404, "connection not found")


@router.get("/v1/connection-signins")
def list_my_signins(user: dict = Depends(license_user)):
    with db() as con:
        return {"connections": my_signins(con, user["sub"])}


@router.get("/v1/connection-signins/{cid}")
def my_signin_status(cid: str, user: dict = Depends(license_user)):
    cid = _uuid_or_404(cid)
    with db() as con:
        rows = my_signins(con, user["sub"], cid)
    if not rows:
        raise HTTPException(404, "connection not found")
    return rows[0]


@router.post("/v1/connection-signins/{cid}/connect")
def connect_my_signin(cid: str, user: dict = Depends(license_user)):
    cid = _uuid_or_404(cid)
    with db() as con:
        if not my_signins(con, user["sub"], cid):
            # not an each-person connection, not active, or no access
            raise HTTPException(404, "connection not found")
        org = con.run("select org_id::text from kryex.connections where id = cast(:c as uuid)", c=cid)[0][0]
        return {"ok": True, "signin_url": new_signin_link(con, cid, user["sub"], org)}


@router.post("/v1/connection-signins/{cid}/disconnect")
def disconnect_my_signin(cid: str, user: dict = Depends(license_user)):
    cid = _uuid_or_404(cid)
    with db() as con:
        row = con.run("""delete from kryex.user_connection_tokens
                          where connection_id = cast(:c as uuid) and user_id = cast(:u as uuid)
                          returning org_id::text""", c=cid, u=user["sub"])
        if row:
            from . import policy as _policy
            name = (con.run("select name from kryex.connections where id = cast(:c as uuid)", c=cid) or [[""]])[0][0]
            _policy.audit_event(con, "user", user.get("email", user["sub"]), "connection.signed_out",
                                {"connection_id": cid, "connection": name, "by": "self"}, org_id=row[0][0])
    return {"ok": True}

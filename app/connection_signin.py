"""Each person signs in with their own account to a data source registered on
the Connections page (auth_method "user_oauth"; Databricks today).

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
from fastapi import APIRouter, Query
from fastapi.responses import HTMLResponse, RedirectResponse

from .main import db
from . import crypto_vault, oauth_broker

router = APIRouter()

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


def user_creds(con, cid: str, uid: str, org_id: str, creds: dict) -> dict:
    """The connection's credentials as this person: {"ok": True, "creds": {...}}
    (an access token in place of the org app), or {"ok": False, "signin_url",
    "reason"} when they need to sign in (first use, or a refused refresh)."""
    row = _token_row(con, cid, uid)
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
    again = bool(row)
    return {"ok": False, "signin_url": new_signin_link(con, cid, uid, org_id),
            "reason": ("your sign-in to this connection expired; sign in again" if again
                       else "this connection runs as each person's own account; sign in first")}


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
        row = con.run("""select st.connection_id::text, st.org_id::text, st.code_verifier, c.credentials, c.name, c.status
                           from kryex.connection_signin_states st
                           join kryex.connections c on c.id = st.connection_id
                          where st.state = :s and st.created_at > now() - interval '15 minutes'""", s=s)
        if not row:
            return _page("Link expired", "This sign-in link expired or was already used. Ask your agent to try again; it will give you a new link.", False, 400)
        cid, oid, verifier, creds, name, status = row[0]
        if status != "active":
            return _page("Connection disabled", f"{name} is disabled by your admin.", False, 400)
        creds = crypto_vault.open_creds(con, oid, creds or {})
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    from urllib.parse import urlencode
    url = f"https://{creds.get('host')}/oidc/v1/authorize?" + urlencode({
        "client_id": creds.get("client_id", ""), "redirect_uri": redirect_uri(), "response_type": "code",
        "scope": _SCOPES, "state": s, "code_challenge": challenge, "code_challenge_method": "S256"})
    return RedirectResponse(url, status_code=302)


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
